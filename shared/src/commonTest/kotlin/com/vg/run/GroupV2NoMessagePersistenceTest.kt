package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Message content is never persisted, sealed or not (owner directive 2026-12-09).
// A relay-group send commits its chain advance and an in-flight MARK (the
// `undelivered` count, raised before the post and lowered after it) — never the
// sealed bytes. A session that ends between the two commits leaves exactly one
// "may not have been delivered"; nothing is ever posted by a later session.
// A record an older build wrote with the bytes of a post in flight still reads,
// loses the bytes at the first unlock, and counts the post once.
// ---------------------------------------------------------------------------

class GroupV2NoMessagePersistenceTest {

    private fun key(gid: String) = GroupV2MetaKeys.stateKey(gid)

    private fun raw(p: GroupV2Phone, gid: String): ByteArray = decodeBase64(p.vault.meta[key(gid)]!!)

    private fun state(p: GroupV2Phone, gid: String): GroupV2State = GroupV2Store.decodeState(gid, p.vault.meta[key(gid)]!!)!!

    private fun posts(w: GroupV2World) = w.relay.log.count { it == "POST post" }

    private fun notDelivered(p: GroupV2Phone, gid: String): Int {
        val d = p.mgr.drainPending(gid)
        val n = d.result.events.count { it.kind == GroupV2EventKind.SEND_NOT_DELIVERED }
        d.commit()
        return n
    }

    private fun ByteArray.containsBytes(needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > size) return false
        outer@ for (i in 0..size - needle.size) {
            for (j in needle.indices) if (this[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    /** A text post's sealed bytes, as the relay received them (tag posts carry `X-No-Push`). */
    private fun captureTextPosts(w: GroupV2World, fault: FakeFault? = null, into: (ByteArray) -> Unit) {
        w.relay.faults = { r ->
            if (r.op == "POST post" && r.headers["x-no-push"] == null) {
                into(r.body.copyOf())
                fault
            } else null
        }
    }

    /**
     * [current] (a record as this build writes it) turned into the record a build before 2026-12-09
     * wrote while a post was in flight: the same fields, plus one entry WITH its sealed bytes in the
     * "pending posts" slot. The slot is the byte right before the lost-member list, found by encoding
     * the same state once more with one lost member added (the first differing byte is that list's count).
     */
    private fun withLegacyPost(gid: String, current: ByteArray, version: Int, createdAt: Long, blob: ByteArray): ByteArray {
        val st = assertNotNull(GroupV2Store.decodeState(gid, encodeBase64(current)))
        val plain = decodeBase64(GroupV2Store.encodeState(st))
        assertContentEquals(current, plain, "the record round-trips")
        st.lost.add(GroupV2Lost(ByteArray(32) { 0x55 }, 9))
        val marked = decodeBase64(GroupV2Store.encodeState(st))
        var i = 0
        while (plain[i] == marked[i]) i++
        val at = i - 1
        assertEquals(0, plain[at].toInt(), "this build writes the pending-posts slot empty")
        val pw = GroupV2Wire.Writer()
        pw.u8(1); pw.u32(version); pw.u64(createdAt); pw.u32(blob.size); pw.bytes(blob)
        return plain.copyOfRange(0, at) + pw.toByteArray() + plain.copyOfRange(at + 1, plain.size)
    }

    @Test
    fun aSendCutOffAfterItsPost_leftNoSealedBytesAndNoPlaintextInTheRecord() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val text = "in-flight-" + "Q".repeat(200)
        var sealed: ByteArray? = null
        captureTextPosts(w) { sealed = it }
        // The relay took the post; the process died before the commit after it. Nothing was written
        // after the commit BEFORE the post, so the record is exactly what that commit wrote.
        assertTrue(b.runKilledAt("send.posted") { b.mgr.sendDetailed(gid, text) })
        w.relay.faults = { null }
        val blob = assertNotNull(sealed, "the relay saw the sealed bytes")
        val rec = raw(b, gid)
        assertFalse(rec.containsBytes(blob), "the sealed bytes are not in the record")
        assertFalse(rec.containsBytes(blob.copyOfRange(blob.size / 2, blob.size / 2 + 32)), "nor any part of them")
        assertFalse(rec.containsBytes(text.encodeToByteArray()), "nor the text")
        assertEquals(1, state(b, gid).undelivered, "only the in-flight mark")
        // It arrived once; the next session posts nothing again.
        val before = posts(w)
        b.mgr.unlock(); b.mgr.resumePending()
        assertEquals(before, posts(w))
        a.drain(gid); c.drain(gid)
        assertEquals(1, a.textList(gid).count { it == text })
        assertEquals(1, c.textList(gid).count { it == text })
    }

    @Test
    fun aSendCutOffBeforeItsPost_theRecordDoesNotGrowWithTheText() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        assertTrue(b.runKilledAt("send.sealed") { b.mgr.sendDetailed(gid, "x") })
        val short = raw(b, gid).size
        val long = "L".repeat(3_988) + "-marker-0123"
        assertEquals(4_000, long.length)
        assertTrue(b.runKilledAt("send.sealed") { b.mgr.sendDetailed(gid, long) })
        val rec = raw(b, gid)
        assertEquals(short, rec.size, "a 4 000-character text adds nothing to the record (the mark is a count)")
        assertFalse(rec.containsBytes("L".repeat(64).encodeToByteArray()))
        assertFalse(rec.containsBytes("-marker-0123".encodeToByteArray()))
        assertEquals(2, state(b, gid).undelivered)
    }

    @Test
    fun atTheNextSession_theMarkIsOneNotice_nothingIsPosted_andNobodyGetsTheText() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertTrue(b.runKilledAt("send.sealed") { b.mgr.sendDetailed(gid, "cut-off") })
        b.mgr.scrubInMemory(); b.kill()
        val before = posts(w)
        b.mgr.unlock(); b.mgr.resumePending()
        assertEquals(before, posts(w), "no post at unlock or resume")
        val loud = w.relay.loudPostsApplied
        b.mgr.sweepAll(); b.mgr.refresh(gid)
        assertEquals(loud, w.relay.loudPostsApplied, "the sweep posts no text either")
        assertEquals(1, notDelivered(b, gid), "exactly one 'may not have been delivered'")
        assertEquals(0, notDelivered(b, gid), "shown once")
        assertEquals(0, state(b, gid).undelivered)
        a.drain(gid); c.drain(gid)
        assertFalse("cut-off" in a.texts(gid))
        assertFalse("cut-off" in c.texts(gid))
    }

    @Test
    fun aPostThatLanded_whoseMarkTheVaultWouldNotClear_givesNoNoticeInThatSession() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        b.mgr.checkpoint = { p -> if (p == "send.posted") b.vault.failPuts = 1 }
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "landed").status)
        b.mgr.checkpoint = {}
        assertEquals(1, state(b, gid).undelivered, "the mark the vault would not clear")
        // The next send in the same session settles it before its own mark.
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "next").status)
        assertEquals(0, state(b, gid).undelivered)
        assertEquals(0, notDelivered(b, gid), "no false notice")
        a.drain(gid)
        assertTrue(a.texts(gid).containsAll(listOf("landed", "next")))
    }

    @Test
    fun anOldRecordWithTheBytesOfAPostInFlight_reads_losesTheBytesAtTheFirstUnlock_countsOnce_postsNothing() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // Real sealed bytes that never reached anyone: the relay refuses B's post before taking it.
        var sealed: ByteArray? = null
        captureTextPosts(w, FakeFault.FAIL_BEFORE) { sealed = it }
        assertNotEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "legacy-held").status)
        w.relay.faults = { null }
        val blob = assertNotNull(sealed)
        assertEquals(0, state(b, gid).undelivered, "a refused post was reported to the sender, not counted")
        // The record as an older build wrote it while that post was in flight (current version, just now:
        // the old resume would have posted it).
        val current = raw(b, gid)
        val legacy = withLegacyPost(gid, current, state(b, gid).version, w.now, blob)
        assertTrue(legacy.containsBytes(blob))
        b.vault.meta[key(gid)] = encodeBase64(legacy)
        // It reads: never a dropped group. The bytes are discarded, the post is counted.
        val read = assertNotNull(GroupV2Store.decodeState(gid, encodeBase64(legacy)), "an old record still reads")
        assertEquals(1, read.undelivered)
        assertEquals(1, read.legacyPosts)
        assertFalse(decodeBase64(GroupV2Store.encodeState(read)).containsBytes(blob), "a re-encode carries no bytes")

        // A new session of this build: the first unlock rewrites the record without the bytes.
        b.mgr.scrubInMemory(); b.kill()
        var lost = 0
        b.mgr.onPendingPostLost = { lost++ }
        val before = posts(w)
        b.mgr.unlock()
        assertEquals(before, posts(w), "never posted")
        val after = raw(b, gid)
        assertFalse(after.containsBytes(blob), "the bytes left the vault at the first unlock")
        assertTrue(after.size < legacy.size)
        assertEquals(1, state(b, gid).undelivered)
        assertEquals(0, state(b, gid).legacyPosts)
        assertEquals(1, lost)
        // Resume and the sweep post nothing either; the receivers never get the text.
        b.mgr.resumePending()
        assertEquals(before, posts(w))
        val loud = w.relay.loudPostsApplied
        b.mgr.sweepAll()
        assertEquals(loud, w.relay.loudPostsApplied)
        a.drain(gid); c.drain(gid)
        assertFalse("legacy-held" in a.texts(gid))
        assertFalse("legacy-held" in c.texts(gid))
        assertEquals(1, notDelivered(b, gid))
        assertEquals(0, notDelivered(b, gid))
    }

    @Test
    fun theRecordFormatCarriesNoPostBytes_andAnOlderReaderSeesNothingPending() {
        // Pure codec, no crypto: a state with a raised mark encodes with an EMPTY pending-posts slot in
        // the same layout and format number an older build reads (it sees "nothing pending" and the count).
        val gid = "B".repeat(32)
        val cap = encodeBase64Url(ByteArray(32) { 7 })
        val st = GroupV2State(
            gid, GroupV2Status.ACTIVE, 3, ByteArray(32) { 1 }, ByteArray(32) { 2 }, cap, "C".repeat(32), cap, 0, ByteArray(32) { 4 },
            cap, null, null, "relay", 0, emptyList(), emptyList(), null, 5L, 0L, null, GroupV2State.JOIN_ANNOUNCED,
            ArrayList(), null, ArrayList(), ArrayList(), null, 0, false, GroupV2ChainState.empty(3)!!.serialize(),
            undelivered = 1, v3 = GroupV3Record(),
        )
        val enc = decodeBase64(GroupV2Store.encodeState(st))
        assertEquals(GroupV2Store.STATE_FMT_V8, enc[4].toInt(), "no new format number")
        val blob = ByteArray(300) { 0x2A }
        val legacy = withLegacyPost(gid, enc, 1, 7L, blob)
        val back = assertNotNull(GroupV2Store.decodeState(gid, encodeBase64(legacy)))
        assertEquals(2, back.undelivered, "the old post is counted with the mark")
        assertEquals(1, back.legacyPosts)
        assertFalse(decodeBase64(GroupV2Store.encodeState(back)).containsBytes(blob))
        assertEquals(enc.size, decodeBase64(GroupV2Store.encodeState(back)).size, "rewritten at the size of a record without posts")
    }
}
