package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// GroupV2Wire — strict codecs (docs/relay-groups-wire.md 3.1, 3.2). Pure byte
// logic, no crypto bridge needed: runs on every target.
// ---------------------------------------------------------------------------

class GroupV2WireTest {

    private val pubA = ByteArray(32) { 1 }
    private val pubB = ByteArray(32) { 2 }
    private val pubC = ByteArray(32) { 3 }

    private fun body(
        adminSlot: Int = 0,
        name: String = "Group",
        members: List<GroupV2Member> = listOf(GroupV2Member(0, pubA), GroupV2Member(5, pubB)),
        cap: ByteArray? = null,
        handoffs: List<GroupV2HandoffRecord> = emptyList(),
        ts: Long = 1L,
    ) = GroupV2RosterBody(adminSlot, name, ByteArray(32) { 9 }, members, cap, handoffs, ts)

    private fun record(version: Int, from: Int = 0, to: Int = 5, tagSlots: List<Int> = listOf(5)) =
        GroupV2HandoffRecord(version, from, pubA, to, pubB, tagSlots.map { GroupV2SlotTag(it, ByteArray(16) { 7 }) })

    // ------------------------------------------------------------- roster body

    @Test
    fun body_roundTrip() {
        val b = body(cap = ByteArray(71) { 4 }, handoffs = listOf(record(2), record(3)))
        val enc = GroupV2Wire.encodeRosterBody(b)!!
        val d = GroupV2Wire.decodeRosterBody(enc)!!
        assertEquals("Group", d.name)
        assertEquals(listOf(0, 5), d.members.map { it.slot })
        assertTrue(d.members[0].pub.contentEquals(pubA)); assertTrue(d.members[1].pub.contentEquals(pubB))
        assertEquals(71, d.adminCapWrap!!.size)
        assertEquals(listOf(2, 3), d.handoffs.map { it.version })
        assertTrue(enc.contentEquals(GroupV2Wire.encodeRosterBody(d)!!))
        // Exact layout of the fixed prefix: fmt (2, contract 6.1), adminSlot, nameLen, name.
        assertEquals(2, enc[0].toInt()); assertEquals(0, enc[1].toInt())
        assertEquals(0, enc[2].toInt()); assertEquals(5, enc[3].toInt())
        assertEquals("Group", enc.copyOfRange(4, 9).decodeToString())
    }

    @Test
    fun body_encodeRefusesContractViolations() {
        assertNull(GroupV2Wire.encodeRosterBody(body(name = "")))
        assertNull(GroupV2Wire.encodeRosterBody(body(name = "x".repeat(257))))
        assertNotNull(GroupV2Wire.encodeRosterBody(body(name = "x".repeat(256))))
        assertNull(GroupV2Wire.encodeRosterBody(body(name = "\uD800"))) // lone surrogate
        assertNull(GroupV2Wire.encodeRosterBody(body(members = emptyList())))
        assertNull(GroupV2Wire.encodeRosterBody(body(members = listOf(GroupV2Member(64, pubA)))))
        assertNull(GroupV2Wire.encodeRosterBody(body(members = listOf(GroupV2Member(5, pubA), GroupV2Member(0, pubB)))))
        assertNull(GroupV2Wire.encodeRosterBody(body(members = listOf(GroupV2Member(0, pubA), GroupV2Member(0, pubB)))))
        assertNull(GroupV2Wire.encodeRosterBody(body(members = listOf(GroupV2Member(0, pubA), GroupV2Member(1, pubA)))))
        assertNotNull(GroupV2Wire.encodeRosterBody(body(members = listOf(GroupV2Member(0, pubA)))))
        assertNull(GroupV2Wire.encodeRosterBody(body(members = listOf(GroupV2Member(0, ByteArray(31))))))
        assertNull(GroupV2Wire.encodeRosterBody(body(cap = ByteArray(70))))
        assertNull(GroupV2Wire.encodeRosterBody(body(handoffs = (2..10).map { record(it) })))
        assertNull(GroupV2Wire.encodeRosterBody(body(handoffs = listOf(record(3), record(2)))))
        assertNull(GroupV2Wire.encodeRosterBody(body(handoffs = listOf(record(3), record(3)))))
        assertNull(GroupV2Wire.encodeRosterBody(body(handoffs = listOf(record(2, tagSlots = listOf(0))))))
        assertNull(GroupV2Wire.encodeRosterBody(body(handoffs = listOf(record(2, tagSlots = listOf(5, 3))))))
        assertNull(GroupV2Wire.encodeRosterBody(body(adminSlot = 64)))
        assertNull(GroupV2Wire.encodeRosterBody(body(ts = -1)))
        val all64 = (0 until 64).map { GroupV2Member(it, ByteArray(32) { b -> (it * 3 + b).toByte() }) }
        assertNotNull(GroupV2Wire.encodeRosterBody(body(members = all64)))
    }

    /** Hand-edits one byte of a valid encoding and expects the decoder to refuse it. */
    private fun bodyMutation(at: Int, value: Int): GroupV2RosterBody? {
        val enc = GroupV2Wire.encodeRosterBody(body())!!.copyOf()
        enc[at] = value.toByte()
        return GroupV2Wire.decodeRosterBody(enc)
    }

    @Test
    fun body_decodeRejectsEveryFieldViolation() {
        // Layout of body(): fmt(0) admin(1) nameLen(2,3) "Group"(4..8) secret(9..40) count(41)
        // m0: slot(42) pub(43..74) m1: slot(75) pub(76..107) hasCap(108) hoCount(109) ts(110..117)
        assertNotNull(GroupV2Wire.decodeRosterBody(GroupV2Wire.encodeRosterBody(body())!!))
        assertNull(bodyMutation(0, 1))       // fmt 1 (the nickname layout, contract 6.1): rejected
        assertNull(bodyMutation(0, 3))       // unknown fmt
        assertNull(bodyMutation(1, 64))      // admin slot > 63
        assertNull(bodyMutation(3, 0))       // name length 0
        assertNull(bodyMutation(2, 1))       // name length 261 > 256 (and truncation)
        assertNull(bodyMutation(4, 0xFF))    // invalid UTF-8 in name
        assertNull(bodyMutation(41, 0))      // member count 0
        assertNull(bodyMutation(41, 65))     // member count 65
        assertNull(bodyMutation(42, 64))     // slot > 63
        assertNull(bodyMutation(75, 0))      // duplicate slot
        assertNull(bodyMutation(42, 6))      // descending slots (6, 5)
        assertNull(bodyMutation(108, 2))     // hasAdminCap not 0/1
        assertNull(bodyMutation(109, 9))     // hand-off count 9
        assertNull(bodyMutation(110, 0x80))  // timestamp above 2^63
        val enc = GroupV2Wire.encodeRosterBody(body())!!
        assertNull(GroupV2Wire.decodeRosterBody(enc + byteArrayOf(0)))
        for (n in 0 until enc.size) assertNull(GroupV2Wire.decodeRosterBody(enc.copyOf(n)))
        // Admin capability wrap of the wrong length.
        val withCap = GroupV2Wire.encodeRosterBody(body(cap = ByteArray(71)))!!.copyOf()
        withCap[109] = 70
        assertNull(GroupV2Wire.decodeRosterBody(withCap))
        // Same pub on two slots.
        val dup = GroupV2Wire.encodeRosterBody(body())!!.copyOf()
        for (i in 0 until 32) dup[76 + i] = pubA[i]
        assertNull(GroupV2Wire.decodeRosterBody(dup))
    }

    @Test
    fun body_handoffRecordDecodeRules() {
        val enc = GroupV2Wire.encodeRosterBody(body(handoffs = listOf(record(2))))!!
        assertNotNull(GroupV2Wire.decodeRosterBody(enc))
        // record starts at 110: version(110..113) from(114) fromPub(115..146) to(147) toPub(148..179) tagCount(180) slot(181)
        fun mut(at: Int, v: Int) = enc.copyOf().also { it[at] = v.toByte() }
        assertNull(GroupV2Wire.decodeRosterBody(mut(113, 0)))   // version 0
        assertNull(GroupV2Wire.decodeRosterBody(mut(110, 0x80))) // version > 2^31-1
        assertNull(GroupV2Wire.decodeRosterBody(mut(114, 64)))   // from slot
        assertNull(GroupV2Wire.decodeRosterBody(mut(147, 64)))   // to slot
        assertNull(GroupV2Wire.decodeRosterBody(mut(180, 64)))   // tag count
        assertNull(GroupV2Wire.decodeRosterBody(mut(181, 0)))    // tag for the outgoing admin itself
        assertNull(GroupV2Wire.decodeRosterBody(mut(181, 64)))   // tag slot > 63
    }

    // ------------------------------------------------------------- roster blob

    private fun blob(wraps: List<GroupV2Wrap> = listOf(GroupV2Wrap(0, ByteArray(60)), GroupV2Wrap(5, ByteArray(60))), bodyLen: Int = 200) =
        GroupV2RosterBlob(3, 0, pubA, GroupV2Wire.encodeRosterHeader(3, 0, pubA)!!, wraps, ByteArray(bodyLen) { 6 })

    @Test
    fun rosterBlob_roundTrip_andLayout() {
        val enc = GroupV2Wire.encodeRosterBlob(blob())!!
        assertEquals("RG2R", enc.copyOfRange(0, 4).decodeToString())
        assertEquals(GroupV2Wire.ROSTER_FMT_V3, enc[4].toInt())
        assertEquals(42 + 1 + 2 * 61 + 4 + 200, enc.size)
        val d = GroupV2Wire.decodeRosterBlob(enc)!!
        assertEquals(3, d.version); assertEquals(0, d.authorSlot)
        assertTrue(d.authorPub.contentEquals(pubA))
        assertEquals(listOf(0, 5), d.wraps.map { it.slot })
        assertEquals(200, d.bodyCiphertext.size)
        assertTrue(d.headerBytes.contentEquals(enc.copyOf(42)))
    }

    @Test
    fun rosterBlob_rejections() {
        val enc = GroupV2Wire.encodeRosterBlob(blob())!!
        fun mut(at: Int, v: Int) = enc.copyOf().also { it[at] = v.toByte() }
        assertNull(GroupV2Wire.decodeRosterBlob(mut(0, 'X'.code)))
        assertNull(GroupV2Wire.decodeRosterBlob(mut(4, 2)))       // fmt
        assertNull(GroupV2Wire.decodeRosterBlob(mut(5, 0x80)))    // version > 2^31-1
        val v0 = enc.copyOf(); for (i in 5..8) v0[i] = 0
        assertNull(GroupV2Wire.decodeRosterBlob(v0))              // version 0
        assertNull(GroupV2Wire.decodeRosterBlob(mut(9, 64)))      // author slot
        assertNull(GroupV2Wire.decodeRosterBlob(mut(42, 0)))      // wrap count 0
        assertNull(GroupV2Wire.decodeRosterBlob(mut(42, 65)))     // wrap count 65
        assertNull(GroupV2Wire.decodeRosterBlob(mut(43, 5)))      // duplicate wrap slot
        assertNull(GroupV2Wire.decodeRosterBlob(mut(43, 9)))      // descending wrap slots
        assertNull(GroupV2Wire.decodeRosterBlob(mut(104, 64)))    // wrap slot > 63
        assertNull(GroupV2Wire.decodeRosterBlob(enc + byteArrayOf(0)))
        for (n in 0 until enc.size) assertNull(GroupV2Wire.decodeRosterBlob(enc.copyOf(n)))
        // Body shorter than the smallest possible body.
        assertNull(GroupV2Wire.encodeRosterBlob(blob(bodyLen = 28 + GroupV2Wire.MIN_BODY_PLAIN_BYTES - 1)))
        assertNotNull(GroupV2Wire.encodeRosterBlob(blob(bodyLen = 28 + GroupV2Wire.MIN_BODY_PLAIN_BYTES)))
        // Over the 49 152-byte roster limit.
        assertNull(GroupV2Wire.encodeRosterBlob(blob(bodyLen = 49_152)))
        assertNull(GroupV2Wire.decodeRosterBlob(ByteArray(49_153)))
        // Wrong wrap size.
        assertNull(GroupV2Wire.encodeRosterBlob(blob(wraps = listOf(GroupV2Wrap(0, ByteArray(59))))))
    }

    // ------------------------------------------------------------ message blob

    private fun msg(tags: List<Int> = listOf(1, 2), sender: Int = 0, ctLen: Int = 284, counter: Long = 7L) =
        GroupV2MessageBlob(4, sender, counter, tags.map { GroupV2SlotTag(it, ByteArray(16) { 3 }) }, ByteArray(ctLen) { 5 })

    @Test
    fun messageBlob_roundTrip_andLayout() {
        val enc = GroupV2Wire.encodeMessageBlob(msg())!!
        assertEquals("RG2M", enc.copyOfRange(0, 4).decodeToString())
        assertEquals(14 + 1 + 2 * 17 + 284, enc.size)
        val d = GroupV2Wire.decodeMessageBlob(enc)!!
        assertEquals(4, d.version); assertEquals(0, d.senderSlot); assertEquals(7L, d.counter)
        assertEquals(listOf(1, 2), d.tags.map { it.slot })
        assertEquals(284, d.ciphertext.size)
        val maxCounter = GroupV2Wire.decodeMessageBlob(GroupV2Wire.encodeMessageBlob(msg(counter = 0xFFFFFFFFL))!!)!!
        assertEquals(0xFFFFFFFFL, maxCounter.counter)
        // Zero tags (a lone member) is well formed.
        assertNotNull(GroupV2Wire.decodeMessageBlob(GroupV2Wire.encodeMessageBlob(msg(tags = emptyList()))!!))
    }

    @Test
    fun messageBlob_rejections() {
        val enc = GroupV2Wire.encodeMessageBlob(msg())!!
        fun mut(at: Int, v: Int) = enc.copyOf().also { it[at] = v.toByte() }
        assertNull(GroupV2Wire.decodeMessageBlob(mut(3, 'X'.code)))
        assertNull(GroupV2Wire.decodeMessageBlob(mut(4, 0)))      // fmt
        assertNull(GroupV2Wire.decodeMessageBlob(mut(5, 0x80)))   // version > 2^31-1
        assertNull(GroupV2Wire.decodeMessageBlob(mut(9, 64)))     // sender slot
        assertNull(GroupV2Wire.decodeMessageBlob(mut(14, 64)))    // tag count
        assertNull(GroupV2Wire.decodeMessageBlob(mut(15, 0)))     // tag for the sender
        assertNull(GroupV2Wire.decodeMessageBlob(mut(32, 1)))     // duplicate tag slot
        assertNull(GroupV2Wire.decodeMessageBlob(mut(15, 3)))     // descending tag slots
        assertNull(GroupV2Wire.decodeMessageBlob(enc + byteArrayOf(0)))
        for (n in 0 until enc.size) assertNull(GroupV2Wire.decodeMessageBlob(enc.copyOf(n)))
        // Ciphertext must be GCM overhead + a power-of-two bucket of at least 256.
        assertNull(GroupV2Wire.encodeMessageBlob(msg(ctLen = 283)))
        assertNull(GroupV2Wire.encodeMessageBlob(msg(ctLen = 28 + 300)))
        assertNotNull(GroupV2Wire.encodeMessageBlob(msg(ctLen = 28 + 512)))
        assertNull(GroupV2Wire.encodeMessageBlob(msg(ctLen = 28 + 16_384)))   // over 16 384 total
        assertNull(GroupV2Wire.encodeMessageBlob(msg(counter = 0x1_0000_0000L)))
        assertNull(GroupV2Wire.encodeMessageBlob(msg(sender = 1)))            // tag for the sender
        assertNull(GroupV2Wire.decodeMessageBlob(ByteArray(16_385)))
    }

    @Test
    fun messagePlain_codec() {
        val p = GroupV2Wire.encodeMessagePlain(1, 0x0102030405060708L, "hi".encodeToByteArray())!!
        assertEquals("01" + "0102030405060708" + "6869", p.gv2ToHex())
        val d = GroupV2Wire.decodeMessagePlain(p)!!
        assertEquals(1, d.kind); assertEquals(0x0102030405060708L, d.timestampMs)
        assertEquals("hi", d.payload.decodeToString())
        assertNull(GroupV2Wire.decodeMessagePlain(ByteArray(8)))
        assertNull(GroupV2Wire.decodeMessagePlain(ByteArray(9).also { it[1] = 0x80.toByte() }))
        assertNull(GroupV2Wire.encodeMessagePlain(1, -1L, ByteArray(0)))
    }

    // ---------------------------------------------------------------- helpers

    @Test
    fun utf8Validator() {
        assertTrue(GroupV2Wire.isValidUtf8("Rún ✓ 😀".encodeToByteArray()))
        assertTrue(GroupV2Wire.isValidUtf8(ByteArray(0)))
        val bad = listOf(
            "c0af", "e080af", "f08080af",      // overlong
            "eda080", "edbfbf",                // surrogates
            "f4908080", "f5808080",            // > U+10FFFF
            "80", "bf", "c3", "e282", "f09f98", // stray continuation / truncated
            "ff", "fe",
        )
        for (h in bad) assertFalse(GroupV2Wire.isValidUtf8(gv2Hex(h)), h)
        assertTrue(GroupV2Wire.isValidUtf8(gv2Hex("f48fbfbf"))) // U+10FFFF
        assertTrue(GroupV2Wire.isValidUtf8(gv2Hex("ed9fbf")))   // U+D7FF
    }

    @Test
    fun base64urlStrict() {
        val gid = ByteArray(24) { it.toByte() }
        val s = encodeBase64Url(gid)
        assertEquals(32, s.length)
        assertTrue(GroupV2Wire.groupIdBytes(s)!!.contentEquals(gid))
        assertNull(GroupV2Wire.groupIdBytes(s.dropLast(1)))
        assertNull(GroupV2Wire.groupIdBytes(s + "A"))
        assertNull(GroupV2Wire.groupIdBytes(s.replaceRange(0, 1, "+")))
        assertTrue(GroupV2Wire.isCapability(GV2_CAP))
        assertTrue(GroupV2Wire.decodeBase64UrlStrict(GV2_CAP, 32)!!.contentEquals(ByteArray(32) { it.toByte() }))
        // Same 43 chars with non-zero unused trailing bits: a second spelling, refused.
        assertFalse(GroupV2Wire.isCapability(GV2_CAP.dropLast(1) + "9"))
        assertFalse(GroupV2Wire.isCapability(GV2_CAP + "="))
        assertFalse(GroupV2Wire.isCapability(GV2_CAP.dropLast(1)))
        repeat(50) {
            val b = generateSecureRandom(32)
            assertTrue(GroupV2Wire.decodeBase64UrlStrict(encodeBase64Url(b), 32)!!.contentEquals(b))
        }
    }

    @Test
    fun randomGarbage_neverThrows() {
        repeat(300) {
            val g = generateSecureRandom(it * 7 % 1500)
            GroupV2Wire.decodeRosterBlob(g)
            GroupV2Wire.decodeRosterBody(g)
            GroupV2Wire.decodeMessageBlob(g)
            GroupV2Wire.decodeMessagePlain(g)
        }
        // Valid prefixes followed by garbage.
        val r = GroupV2Wire.encodeRosterBlob(blob())!!
        val m = GroupV2Wire.encodeMessageBlob(msg())!!
        repeat(100) {
            GroupV2Wire.decodeRosterBlob(r.copyOf(it * 3 % r.size) + generateSecureRandom(it))
            GroupV2Wire.decodeMessageBlob(m.copyOf(it * 3 % m.size) + generateSecureRandom(it))
        }
        assertEquals(pubC.size, 32)
    }
}
