package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

// ---------------------------------------------------------------------------
// GroupV2Chains — the per-sender chain state machine (docs/relay-groups-wire.md
// 3.1 step 5, 3.2 Receiving): in-order, out-of-order within 256, gap 257..65 536
// advanced without storing, gap > 65 536 refused, replay refused, failed decrypt
// changes nothing, previous-version keys for 48 h, skipped-key TTL, bounded
// store, and the strict serialization.
// ---------------------------------------------------------------------------

class GroupV2ChainsTest {

    private val gs = ByteArray(32) { (0x40 + it).toByte() }
    private val hour = 60L * 60 * 1000

    /** Sender (slot 0) and receiver (slot 1) of one roster version, with blobs crafted from the raw chain. */
    private inner class World(val version: Int = 1, peersIn: List<Gv2Peer>? = null) {
        val peers = peersIn ?: gv2Peers(2)
        val sender = peers[0]
        val receiver = peers[1]
        /** The installed roster of [version] as the receiver holds it: chain starts from the known secret [gs]. */
        val chains: GroupV2ChainState = gv2Chains(receiver, GroupV2AcceptedRoster(
            version, 0, sender.pub, 0, sender.pub, "G", peers.map { it.member() },
            peers.associate { it.slot to GroupV2Crypto.chainStart(gs, version, it.slot) }, null, emptyList(), 1L,
        ))
        val cache = receiver.cache()
        val tagKey = sender.cache().get(receiver.pub)!!.tagKey
        private var walkPos = 0L
        private var walkCk = GroupV2Crypto.chainStart(gs, version, 0)

        fun mkAt(counter: Long): ByteArray {
            if (counter < walkPos) { walkPos = 0L; walkCk = GroupV2Crypto.chainStart(gs, version, 0) }
            while (walkPos < counter) { walkCk = GroupV2Crypto.nextChainKey(walkCk); walkPos++ }
            return GroupV2Crypto.messageKey(walkCk)
        }

        fun blob(counter: Long, text: String = "m$counter", wrongKey: Boolean = false): ByteArray {
            val mk = if (wrongKey) ByteArray(32) { 1 } else mkAt(counter)
            val aad = "RG2M".encodeToByteArray() + GV2_GID + byteArrayOf(1) + GroupV2Wire.u32(version) + byteArrayOf(0) + GroupV2Wire.u32(counter)
            val ct = aesGcmEncrypt(padMessage(GroupV2Wire.encodeMessagePlain(1, 5L, text.encodeToByteArray())!!), mk, aad)
            val tag = GroupV2Crypto.messageTag(tagKey, GV2_GID, version, 0, counter, ct)!!
            return GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(version, 0, counter, listOf(GroupV2SlotTag(1, tag)), ct))!!
        }

        fun open(b: ByteArray, now: Long = 0L) = GroupV2Crypto.openMessage(GV2_GID, b, chains, cache, now)

        fun expectText(b: ByteArray, text: String, now: Long = 0L) {
            val r = open(b, now)
            r as? GroupV2OpenResult.Message ?: fail("expected message, got ${(r as? GroupV2OpenResult.Drop)?.reason ?: r}")
            assertEquals(text, r.payload.decodeToString())
        }

        fun expectDrop(b: ByteArray, reason: GroupV2DropReason, now: Long = 0L) {
            val r = open(b, now)
            assertEquals(reason, (r as? GroupV2OpenResult.Drop ?: fail("expected drop, got $r")).reason)
        }

        fun pos() = chains.chainPosition(version, 0)
        fun skipped() = chains.skippedCount(version, 0)
    }

    @Test
    fun inOrder() {
        if (!gv2Up()) return
        val w = World()
        for (c in 0L until 10L) w.expectText(w.blob(c), "m$c")
        assertEquals(10L, w.pos())
        assertEquals(0, w.skipped())
    }

    @Test
    fun outOfOrder_withinWindow_andReplay() {
        if (!gv2Up()) return
        val w = World()
        w.expectText(w.blob(5), "m5")
        assertEquals(6L, w.pos())
        assertEquals(5, w.skipped())
        for (c in 4L downTo 0L) w.expectText(w.blob(c), "m$c")
        assertEquals(0, w.skipped())
        w.expectDrop(w.blob(3), GroupV2DropReason.REPLAY)
        w.expectDrop(w.blob(5), GroupV2DropReason.REPLAY)
    }

    @Test
    fun gap256_storesAll() {
        if (!gv2Up()) return
        val w = World()
        w.expectText(w.blob(256), "m256")
        assertEquals(256, w.skipped())
        w.expectText(w.blob(0), "m0")
        w.expectText(w.blob(255), "m255")
        assertEquals(254, w.skipped())
    }

    @Test
    fun gap257_advancesWithoutStoring() {
        if (!gv2Up()) return
        val w = World()
        w.expectText(w.blob(257), "m257")
        assertEquals(258L, w.pos())
        assertEquals(0, w.skipped())
        w.expectDrop(w.blob(0), GroupV2DropReason.REPLAY)
        w.expectText(w.blob(258), "m258")
    }

    @Test
    fun gap65536_advances_gap65537_refused() {
        if (!gv2Up()) return
        val w = World()
        val before = w.chains.serialize()
        w.expectDrop(w.blob(65_537), GroupV2DropReason.GAP_TOO_LARGE)
        assertTrue(before.contentEquals(w.chains.serialize()))
        w.expectText(w.blob(65_536), "m65536")
        assertEquals(65_537L, w.pos())
        assertEquals(0, w.skipped())
        // From the new position the same rule applies again.
        w.expectDrop(w.blob(65_537L + 65_537L), GroupV2DropReason.GAP_TOO_LARGE)
    }

    @Test
    fun sameBlobTwice_secondIsReplay() {
        if (!gv2Up()) return
        val w = World()
        val b = w.blob(0)
        w.expectText(b, "m0")
        w.expectDrop(b, GroupV2DropReason.REPLAY)
    }

    @Test
    fun failedDecrypt_leavesStateUnchanged() {
        if (!gv2Up()) return
        val w = World()
        // Valid tag over an undecryptable ciphertext (wrong message key), ahead of the chain.
        val before = w.chains.serialize()
        w.expectDrop(w.blob(3, wrongKey = true), GroupV2DropReason.DECRYPT_FAILED)
        assertTrue(before.contentEquals(w.chains.serialize()), "a failed decrypt moved the chain")
        // Same for a stored skipped key.
        w.expectText(w.blob(3), "m3")
        val mid = w.chains.serialize()
        w.expectDrop(w.blob(1, wrongKey = true), GroupV2DropReason.DECRYPT_FAILED)
        assertTrue(mid.contentEquals(w.chains.serialize()))
        w.expectText(w.blob(1), "m1")
    }

    @Test
    fun skippedStore_isBounded_oldestEvicted() {
        if (!gv2Up()) return
        val w = World()
        w.expectText(w.blob(200), "m200")
        w.expectText(w.blob(400), "m400")
        assertEquals(256, w.skipped())
        w.expectDrop(w.blob(0), GroupV2DropReason.REPLAY) // evicted
        w.expectText(w.blob(399), "m399")
    }

    @Test
    fun skippedKeys_expireAfterTtl() {
        if (!gv2Up()) return
        val w = World()
        w.expectText(w.blob(2), "m2", now = 1_000L)
        assertEquals(2, w.skipped())
        w.expectText(w.blob(0), "m0", now = 1_000L + 47 * hour)
        assertFalse(w.chains.prune(1_000L + 47 * hour))
        assertTrue(w.chains.prune(1_000L + 48 * hour))
        assertEquals(0, w.skipped())
        w.expectDrop(w.blob(1), GroupV2DropReason.REPLAY, now = 1_000L + 48 * hour)
        // A stamp in the future (clock moved back) is brought back to now and expires one window later,
        // never only once the clock has caught up with it.
        val w2 = World()
        w2.expectText(w2.blob(1), "m1", now = 10 * hour)
        assertTrue(w2.chains.prune(0L), "re-stamped: the caller persists")
        assertEquals(1, w2.skipped())
        assertFalse(w2.chains.prune(0L), "idempotent")
        assertFalse(w2.chains.prune(48 * hour - 1))
        assertEquals(1, w2.skipped())
        assertTrue(w2.chains.prune(48 * hour))
        assertEquals(0, w2.skipped())
    }

    @Test
    fun previousVersion_usableFor48h_thenErased() {
        if (!gv2Up()) return
        val w = World()
        val v1a = w.blob(0)
        val v1b = w.blob(1)
        // Install version 2 at t = 1 000.
        val v2 = gv2SealOrNull(GV2_GID, 2, w.sender.priv, w.sender.pub, 0, 0, "G",
            w.peers.map { it.member() }, null, emptyList(), 2L)!!
        val acc = gv2Accepted(gv2Accept(w.receiver, v2.blob, w.sender.pub, 1))
        assertTrue(acc.installInto(w.chains, 1_000L))
        assertEquals(listOf(1, 2), w.chains.heldVersions())
        assertEquals(-1L, w.chains.chainPosition(1, 1), "own send chain of the superseded version must be erased")
        w.expectText(v1a, "m0", now = 1_000L + 48 * hour - 1)
        w.expectDrop(v1b, GroupV2DropReason.VERSION_NOT_HELD, now = 1_000L + 48 * hour)
        assertEquals(listOf(2), w.chains.heldVersions())
    }

    @Test
    fun supersededVersion_stampedAheadOfTheClock_isErasedWithin48hOfTheFirstPrune() {
        if (!gv2Up()) return
        val w = World()
        val year = 365L * 24 * hour
        val v2 = gv2SealOrNull(GV2_GID, 2, w.sender.priv, w.sender.pub, 0, 0, "G",
            w.peers.map { it.member() }, null, emptyList(), 2L)!!
        // Version 1 is superseded while the clock is a year ahead.
        assertTrue(gv2Accepted(gv2Accept(w.receiver, v2.blob, w.sender.pub, 1)).installInto(w.chains, 1_000L + year))
        assertEquals(listOf(1, 2), w.chains.heldVersions())
        // The clock is corrected: the stamp is brought back to now, then the 48-hour window runs.
        assertTrue(w.chains.prune(1_000L), "re-stamped: the caller persists")
        assertEquals(1_000L, w.chains.supersededAtOf(1))
        assertFalse(w.chains.prune(1_000L + 48 * hour - 1))
        assertEquals(listOf(1, 2), w.chains.heldVersions())
        assertTrue(w.chains.prune(1_000L + 48 * hour))
        assertEquals(listOf(2), w.chains.heldVersions())
    }

    @Test
    fun previousVersions_boundedCount() {
        if (!gv2Up()) return
        val w = World()
        // The current version plus at most 32 superseded ones.
        for (v in 2..35) {
            val s = gv2SealOrNull(GV2_GID, v, w.sender.priv, w.sender.pub, 0, 0, "G",
                w.peers.map { it.member() }, null, emptyList(), 2L)!!
            assertTrue(gv2Accepted(gv2Accept(w.receiver, s.blob, w.sender.pub, v - 1)).installInto(w.chains, 0L))
        }
        assertEquals((3..35).toList(), w.chains.heldVersions())
        assertEquals(GroupV2VersionClass.NOT_HELD, w.chains.classify(2))
        assertEquals(GroupV2VersionClass.HELD, w.chains.classify(3))
        assertEquals(GroupV2VersionClass.NEWER, w.chains.classify(36))
    }

    @Test
    fun install_refusesStaleOrForeign() {
        if (!gv2Up()) return
        val w = World()
        val members = w.peers.map { it.slot to it.pub }
        val starts = mapOf(0 to ByteArray(32), 1 to ByteArray(32))
        assertFalse(w.chains.install(1, members, starts, 0L))  // not newer
        assertFalse(w.chains.install(2, listOf(0 to w.sender.pub), mapOf(0 to ByteArray(32)), 0L)) // own slot missing
        assertFalse(w.chains.install(2, members, mapOf(0 to ByteArray(32)), 0L)) // missing chain start
        assertFalse(w.chains.install(2, members.reversed(), starts, 0L)) // not ascending
        assertEquals(listOf(1), w.chains.heldVersions())
        assertNull(GroupV2ChainState.empty(64))
    }

    @Test
    fun verifiedTokenForOtherSlot_isRefused() {
        if (!gv2Up()) return
        val peers = gv2Peers(3)
        val w = World(peersIn = peers)
        val mb = GroupV2Wire.decodeMessageBlob(w.blob(0))!!
        // A token verified for slot 2 cannot drive slot 1's state.
        val forged = GroupV2MessageBlob(mb.version, 0, 0L, listOf(GroupV2SlotTag(2, ByteArray(16))), mb.ciphertext)
        val tk2 = peers[2].cache().get(peers[0].pub)!!.tagKey
        val good = GroupV2Crypto.messageTag(tk2, GV2_GID, 1, 0, 0L, mb.ciphertext)!!
        val token = GroupV2VerifiedMessage.verify(GV2_GID,
            GroupV2MessageBlob(mb.version, 0, 0L, listOf(GroupV2SlotTag(2, good)), mb.ciphertext), 2, peers[0].pub, tk2)
        assertNotNull(token)
        assertNull(GroupV2VerifiedMessage.verify(GV2_GID, forged, 2, peers[0].pub, tk2))
        val before = w.chains.serialize()
        assertTrue(w.chains.receive(token, 0L) { ByteArray(1) } is GroupV2ChainReceive.Mismatch)
        assertTrue(before.contentEquals(w.chains.serialize()))
    }

    @Test
    fun nextSend_advancesFirst_andStopsAtCounterSpaceEnd() {
        if (!gv2Up()) return
        val solo = gv2Peers(1)[0]
        val s = gv2Seal(solo, 1, listOf(solo))
        val c = gv2Chains(solo, gv2Accepted(gv2Accept(solo, s.blob, solo.pub, 0)))
        val k0 = c.nextSend()!!
        assertEquals(0L, k0.counter)
        assertEquals(GroupV2Crypto.messageKey(s.chainStarts[0]!!).gv2ToHex(), k0.mk.gv2ToHex())
        assertEquals(1L, c.chainPosition(1, 0))
        val ser = c.serialize()
        // Layout offset of the own chain's pos field (see GroupV2ChainState.serialize).
        val posOff = 4 + 1 + 1 + 1 + 4 + 8 + 1 + 1 + 32 + 1
        val patched = ser.copyOf()
        for (i in 0 until 8) patched[posOff + i] = (0xFFFFFFFFL ushr (56 - 8 * i)).toByte()
        val end = GroupV2ChainState.deserialize(patched)!!
        assertEquals(0xFFFFFFFFL, end.nextSend()!!.counter)
        assertNull(end.nextSend())
    }

    // ------------------------------------------------------------ serialization

    private fun richState(): World {
        val w = World()
        w.expectText(w.blob(5), "m5", now = 7L)
        val v2 = gv2SealOrNull(GV2_GID, 2, w.sender.priv, w.sender.pub, 0, 0, "G",
            w.peers.map { it.member() }, null, emptyList(), 2L)!!
        assertTrue(gv2Accepted(gv2Accept(w.receiver, v2.blob, w.sender.pub, 1)).installInto(w.chains, 100L))
        w.chains.nextSend()
        return w
    }

    @Test
    fun serialization_roundTrip() {
        if (!gv2Up()) return
        val w = richState()
        val bytes = w.chains.serialize()
        val back = GroupV2ChainState.deserialize(bytes)!!
        assertTrue(bytes.contentEquals(back.serialize()))
        assertEquals(w.chains.heldVersions(), back.heldVersions())
        assertEquals(5, back.skippedCount(1, 0))
        assertEquals(1L, back.chainPosition(2, 1))
        // The restored state opens a skipped message.
        val r = GroupV2Crypto.openMessage(GV2_GID, w.blob(2), back, w.cache, 8L)
        assertEquals("m2", (r as GroupV2OpenResult.Message).payload.decodeToString())
        // Empty state round trip.
        val e = GroupV2ChainState.empty(3)!!
        assertTrue(e.serialize().contentEquals(GroupV2ChainState.deserialize(e.serialize())!!.serialize()))
        assertEquals(0, GroupV2ChainState.deserialize(e.serialize())!!.currentVersion)
    }

    @Test
    fun deepCopy_holdsTheSameKeys_andSharesNothing() {
        if (!gv2Up()) return
        val w = richState()
        val before = w.chains.serialize()
        val copy = w.chains.deepCopy()!!
        assertTrue(before.contentEquals(copy.serialize()), "the copy differs from the original")
        // Work on the copy leaves the original where it was (a drain runs on a copy and only
        // a commit moves the live state).
        val r = GroupV2Crypto.openMessage(GV2_GID, w.blob(2), copy, w.cache, 8L)
        assertEquals("m2", (r as GroupV2OpenResult.Message).payload.decodeToString())
        assertFalse(before.contentEquals(copy.serialize()), "the copy did not move")
        assertTrue(before.contentEquals(w.chains.serialize()), "work on the copy moved the original")
        // Wiping the copy takes nothing from the original.
        copy.wipe()
        assertTrue(before.contentEquals(w.chains.serialize()), "wiping the copy reached the original")
        assertEquals(5, w.chains.skippedCount(1, 0))
    }

    @Test
    fun serialization_hostileInput_rejected_neverThrows() {
        if (!gv2Up()) return
        val bytes = richState().chains.serialize()
        for (n in 0 until bytes.size) assertNull(GroupV2ChainState.deserialize(bytes.copyOf(n)), "prefix $n")
        assertNull(GroupV2ChainState.deserialize(bytes + byteArrayOf(0)))
        fun patched(off: Int, v: Int) = bytes.copyOf().also { it[off] = v.toByte() }
        assertNull(GroupV2ChainState.deserialize(patched(0, 'X'.code)))  // magic
        assertNull(GroupV2ChainState.deserialize(patched(4, 2)))         // fmt
        assertNull(GroupV2ChainState.deserialize(patched(5, 64)))        // own slot
        assertNull(GroupV2ChainState.deserialize(patched(6, 5)))         // version count
        assertNull(GroupV2ChainState.deserialize(patched(5, 9)))         // own slot not a member
        // First version number 0.
        val v0 = bytes.copyOf(); for (i in 7..10) v0[i] = 0
        assertNull(GroupV2ChainState.deserialize(v0))
        // Every single-byte flip: never throws (may or may not parse — keys are opaque bytes).
        for (i in bytes.indices) {
            val t = bytes.copyOf(); t[i] = (t[i].toInt() xor 0x80).toByte()
            GroupV2ChainState.deserialize(t)
        }
        // Random garbage.
        repeat(200) { GroupV2ChainState.deserialize(generateSecureRandom(it * 3)) }
    }
}
