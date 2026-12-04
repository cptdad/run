package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Contract 6.3 (owner decision 2026-11-30, "random wait"): the tag re-sends a
// gained contact owes go out ONE GROUP AT A TIME, a random 10 to 60 minutes
// apart, so a member of two of this phone's groups does not see two tag posts
// at the same instant. Join-time tags and ask answers are not delayed.
// ---------------------------------------------------------------------------

/** A random source whose 8-byte draws are always [x] (big-endian); other sizes stay random. */
private fun fixedRandom(x: Long): (Int) -> ByteArray = { n ->
    if (n == 8) ByteArray(8) { i -> (x shr (8 * (7 - i))).toByte() } else generateSecureRandom(n)
}

private fun GroupV2Phone.st(gid: String): GroupV2State =
    GroupV2Store.decodeState(gid, vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

private class TwoGroups(val w: GroupV2World, val b: GroupV2Phone, val g1: String, val g2: String, val c: GroupV2Phone, val d: GroupV2Phone) {
    val groups get() = listOf(g1, g2)
    val last = HashMap<String, Long>()
    fun snap() { for (g in groups) last[g] = b.st(g).lastTagsAt }
    fun sentSinceSnap(): List<String> = groups.filter { b.st(it).lastTagsAt > last[it]!! }
}

/** B is a member of two relay groups (A's with C, D's), tags settled; B then gains contact E. */
private fun twoGroupsOwing(random: (Int) -> ByteArray): TwoGroups {
    val w = GroupV2World()
    val (a, b, c, d, e) = w.phones("A", "B", "C", "D", "E")
    val g1 = w.formGroup(a, listOf(b, c)); w.settleTags(g1)
    val g2 = w.formGroup(d, listOf(b)); w.settleTags(g2)
    w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS
    b.random = random
    val t = TwoGroups(w, b, g1, g2, c, d)
    t.snap()
    w.pair(b, e)
    GroupV2ContactGain.mark(b.vault)
    return t
}

class GroupV2TagSpacingTest {

    @Test
    fun twoOwedGroups_exactlyOnePostAtOnce_theSecondOnlyAfterTheGap() {
        if (!gv2Up()) return
        val t = twoGroupsOwing(fixedRandom(0))
        val (w, b) = t.w to t.b
        val posts = w.relay.postsApplied
        b.mgr.sweepAll()
        assertEquals(1, w.relay.postsApplied - posts, "one tag post, not one per group")
        val first = t.sentSinceSnap().single()
        val second = t.groups.single { it != first }
        assertEquals(t.groups.sorted()[0], first, "the pick follows the secure random draw (0 -> the first owed group)")
        assertFalse(b.st(first).tagsOwed)
        assertTrue(b.st(second).tagsOwed, "the other group still owes its re-send")
        assertNull(b.vault.meta[GroupV2MetaKeys.CONTACTS_GAINED], "the mark became per-group owed marks")
        assertEquals((w.now + GroupV2Manager.TAG_GAP_MIN_MS).toString(), b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
        // Not before the gap has passed.
        t.snap()
        w.now += GroupV2Manager.TAG_GAP_MIN_MS - 1
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty(), "nothing while the gap runs")
        w.now += 1
        b.mgr.sweepAll()
        assertEquals(listOf(second), t.sentSinceSnap())
        assertFalse(b.st(second).tagsOwed)
        // Nothing owed any more: once the last gap is spent its time is not kept.
        assertNotNull(b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
        t.snap()
        w.now += GroupV2Manager.TAG_GAP_MAX_MS
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty(), "never the same tags twice")
        assertNull(b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
    }

    @Test
    fun thePickAndTheGap_followTheSecureRandomDraw() {
        if (!gv2Up()) return
        // Draw 1: owed[1 % 2] goes first, the gap is MIN + 1.
        val t = twoGroupsOwing(fixedRandom(1))
        t.b.mgr.sweepAll()
        assertEquals(listOf(t.groups.sorted()[1]), t.sentSinceSnap())
        assertEquals((t.w.now + GroupV2Manager.TAG_GAP_MIN_MS + 1).toString(), t.b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
        // The largest draw that is not reduced gives the longest gap (60 minutes, inclusive).
        val u = twoGroupsOwing(fixedRandom(GroupV2Manager.TAG_GAP_MAX_MS - GroupV2Manager.TAG_GAP_MIN_MS))
        u.b.mgr.sweepAll()
        assertEquals((u.w.now + GroupV2Manager.TAG_GAP_MAX_MS).toString(), u.b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
    }

    @Test
    fun theGap_survivesARestart() {
        if (!gv2Up()) return
        val t = twoGroupsOwing(fixedRandom(0))
        val (w, b) = t.w to t.b
        b.mgr.sweepAll()
        val first = t.sentSinceSnap().single()
        val second = t.groups.single { it != first }
        // The app is closed and opened again: the gap and the owed mark are in the vault.
        b.kill()
        t.snap()
        w.now += GroupV2Manager.TAG_GAP_MIN_MS - 1
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty(), "a new session does not reset the gap")
        assertTrue(b.st(second).tagsOwed)
        w.now += 1
        b.kill()
        b.mgr.sweepAll()
        assertEquals(listOf(second), t.sentSinceSnap())
    }

    @Test
    fun aFailedSend_keepsTheGroupOwed_andStartsNoGap() {
        if (!gv2Up()) return
        val t = twoGroupsOwing(fixedRandom(0))
        val (w, b) = t.w to t.b
        w.relay.faults = { if (it.op == "POST post") FakeFault.FAIL_BEFORE else null }
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty())
        assertTrue(t.groups.all { b.st(it).tagsOwed }, "both still owed")
        assertNull(b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL], "no gap after a failed send")
        // A refused post (429) is a failed send too.
        w.relay.faults = { if (it.op == "POST post") FakeFault.RATE_LIMIT else null }
        b.mgr.sweepAll()
        assertNull(b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
        // The transport is back: the next sweep sends one at once.
        w.relay.faults = { null }
        b.mgr.sweepAll()
        assertEquals(1, t.sentSinceSnap().size)
        assertNotNull(b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
    }

    @Test
    fun joinTags_areNotDelayedByTheGap_butAskAnswersWaitForIt() {
        if (!gv2Up()) return
        val t = twoGroupsOwing(fixedRandom(GroupV2Manager.TAG_GAP_MAX_MS - GroupV2Manager.TAG_GAP_MIN_MS))
        val (w, b) = t.w to t.b
        b.mgr.sweepAll()
        val first = t.sentSinceSnap().single()
        val other = t.groups.single { it != first }
        val gapUntil = b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL]!!
        assertEquals((w.now + GroupV2Manager.TAG_GAP_MAX_MS).toString(), gapUntil)
        // An ask in the owed group, well inside the 60-minute gap: it waits for the gap like the
        // owed re-send (review 2026-11-30, finding 6); one answer then settles both.
        w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS
        val asker = if (other == t.g1) t.c else t.d
        assertTrue(asker.mgr.postSilentForTest(other, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        b.drain(other)
        t.snap()
        b.mgr.refresh(other); b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty(), "the answer waits for the gap")
        // A group B joins during the gap sends its first-membership tags at once.
        val e = w.phone("E")
        val g3 = w.formGroup(e, listOf(b))
        assertEquals(w.now, b.st(g3).lastTagsAt, "join-time tags are not delayed")
        assertEquals(gapUntil, b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL], "and start no gap")
        // After the gap: one post in the other group answers the ask and settles the owed re-send.
        w.now = gapUntil.toLong()
        b.mgr.sweepAll()
        assertEquals(listOf(other), t.sentSinceSnap())
        assertFalse(b.st(other).tagsOwed)
        assertEquals(0L, b.st(other).tagsDueAt)
        val before = (t.groups + g3).associateWith { b.st(it).lastTagsAt }
        w.now += GroupV2Manager.TAG_GAP_MAX_MS
        b.mgr.sweepAll()
        assertEquals(before, (t.groups + g3).associateWith { b.st(it).lastTagsAt }, "nothing is owed any more")
    }

    /** Finding 2 (review 2026-11-30): a contact gained through a group introduction re-sends in THAT group first. */
    @Test
    fun theIntroductionsGroup_isTheFirstOwedGroupServed() {
        if (!gv2Up()) return
        // The draw 0 would pick the first owed group in sorted order; the introduction names the other.
        val t = twoGroupsOwing(fixedRandom(0))
        val (w, b) = t.w to t.b
        val intro = t.groups.sorted()[1]
        val cid = w.contactId("B", "E")
        b.mgr.introductionFinished(intro, ByteArray(32) { 7 }, cid)
        b.mgr.sweepAll()
        assertEquals(listOf(intro), t.sentSinceSnap(), "the introduction's group goes first")
        // The other still waits for the gap.
        t.snap()
        w.now += GroupV2Manager.TAG_GAP_MIN_MS - 1
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty())
        w.now += 1
        b.mgr.sweepAll()
        assertEquals(listOf(t.groups.sorted()[0]), t.sentSinceSnap())
    }

    /**
     * Finding 6 (review 2026-11-30): a member could defeat the spacing by asking in two groups at
     * once — both answers left in the same sweep. An ask now owes a re-send that goes through the
     * same one-group-per-gap pass.
     */
    @Test
    fun asksInTwoGroups_inTheSameSweep_oneAnswerNow_theOtherAfterTheGap() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val g1 = w.formGroup(a, listOf(b, c)); w.settleTags(g1)
        val g2 = w.formGroup(d, listOf(b)); w.settleTags(g2)
        w.now += GroupV2Manager.TAG_GAP_MAX_MS + 1
        b.random = fixedRandom(0)
        b.mgr.sweepAll()   // nothing owed: nothing sent, no gap
        val t = TwoGroups(w, b, g1, g2, c, d)
        t.snap()
        assertTrue(c.mgr.postSilentForTest(g1, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertTrue(d.mgr.postSilentForTest(g2, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        b.drain(g1); b.drain(g2)
        b.mgr.refresh(g1); b.mgr.refresh(g2)   // a screen's refresh answers nothing on its own
        assertTrue(t.sentSinceSnap().isEmpty())
        b.mgr.sweepAll()
        assertEquals(1, t.sentSinceSnap().size, "one answer now")
        val first = t.sentSinceSnap().single()
        t.snap()
        w.now += GroupV2Manager.TAG_GAP_MIN_MS - 1
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty(), "not while the gap runs")
        w.now += 1
        b.mgr.sweepAll()
        assertEquals(listOf(t.groups.single { it != first }), t.sentSinceSnap(), "the other after the gap")
    }

    // ---- Same-group posts during a gap (coordinator refinement 2026-11-30): the gap holds back the
    // OTHER groups only. Posts of one member key in one group link nothing, so a joiner's ask (or an
    // introduction's tags) in the group served last is answered at once.

    /** B in g1 (A, B, C) and g2 (D, B), tags settled, no gap running, [random] for B's draws. */
    private fun settledTwoGroups(random: (Int) -> ByteArray): TwoGroups {
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val g1 = w.formGroup(a, listOf(b, c)); w.settleTags(g1)
        val g2 = w.formGroup(d, listOf(b)); w.settleTags(g2)
        w.now += GroupV2Manager.TAG_GAP_MAX_MS + 1
        b.random = random
        b.mgr.sweepAll()
        assertNull(b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL], "nothing owed, no gap")
        return TwoGroups(w, b, g1, g2, c, d).also { it.snap() }
    }

    /** [asker] asks in [gid]; B reads it. */
    private fun TwoGroups.ask(asker: GroupV2Phone, gid: String) {
        assertTrue(asker.mgr.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        b.drain(gid)
    }

    @Test
    fun twoAsksInOneGroup_tenMinutesApart_areBothAnswered_whileTheGapRuns_andAnotherGroupWaits() {
        if (!gv2Up()) return
        val t = settledTwoGroups(fixedRandom(GroupV2Manager.TAG_GAP_MAX_MS - GroupV2Manager.TAG_GAP_MIN_MS))
        val (w, b) = t.w to t.b
        val a = w.phone("A")
        // The first joiner's ask in g1: answered at once, a 60-minute gap starts.
        t.ask(t.c, t.g1)
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap())
        val gapEnd = b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL]!!.toLong()
        // Ten minutes later the next joiner asks in g1, and D asks in g2.
        t.snap()
        w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS
        t.ask(a, t.g1)
        t.ask(t.d, t.g2)
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap(), "the group served last answers at once; g2 waits")
        t.snap()
        w.now = gapEnd - 1
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty(), "g2 still waits for the gap")
        w.now = b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL]!!.toLong()
        b.mgr.sweepAll()
        assertEquals(listOf(t.g2), t.sentSinceSnap(), "g2 after the gap")
    }

    @Test
    fun theTagsAfterAFinishedIntroduction_goAtOnce_whenItsGroupWasServedLast() {
        if (!gv2Up()) return
        val t = settledTwoGroups(fixedRandom(GroupV2Manager.TAG_GAP_MAX_MS - GroupV2Manager.TAG_GAP_MIN_MS))
        val (w, b) = t.w to t.b
        // The newcomer's ask in g1 is answered: g1 is the last-served group, a gap runs.
        t.ask(t.c, t.g1)
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap())
        // The introduction (in g1) finishes a minute later: B gained E.
        t.snap()
        w.now += 60_000
        w.pair(b, w.phone("E"))
        GroupV2ContactGain.mark(b.vault)
        b.mgr.introductionFinished(t.g1, ByteArray(32) { 7 }, w.contactId("B", "E"))
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap(), "the introduction's tags go at once in the last-served group")
        assertFalse(b.st(t.g1).tagsOwed)
        assertTrue(b.st(t.g2).tagsOwed, "the other group's re-send waits for the gap")
    }

    @Test
    fun afterARestart_theLastServedGroupIsUnknown_soItsPostWaitsForTheGapToo() {
        if (!gv2Up()) return
        val t = settledTwoGroups(fixedRandom(GroupV2Manager.TAG_GAP_MAX_MS - GroupV2Manager.TAG_GAP_MIN_MS))
        val (w, b) = t.w to t.b
        t.ask(t.c, t.g1)
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap())
        val gapEnd = b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL]!!.toLong()
        b.kill()
        t.snap()
        w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS
        t.ask(w.phone("A"), t.g1)
        b.mgr.sweepAll()
        assertTrue(t.sentSinceSnap().isEmpty(), "after a restart the gap holds every group")
        w.now = gapEnd
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap())
    }

    @Test
    fun aSameGroupPost_neverShortensTheGapForOtherGroups() {
        if (!gv2Up()) return
        // B's gap draws: first 50 minutes, then 10 minutes.
        val draws = ArrayDeque(listOf(40L * 60 * 1000, 0L))
        val t = settledTwoGroups { n ->
            if (n == 8) { val x = draws.removeFirstOrNull() ?: 0L; ByteArray(8) { i -> (x shr (8 * (7 - i))).toByte() } }
            else generateSecureRandom(n)
        }
        val (w, b) = t.w to t.b
        t.ask(t.c, t.g1)
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap())
        val first = w.now + 50L * 60 * 1000
        assertEquals(first.toString(), b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL])
        // A second post in g1 ten minutes later draws a 10-minute gap (ending at +20 min): the end stays +50.
        t.snap()
        w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS
        t.ask(w.phone("A"), t.g1)
        b.mgr.sweepAll()
        assertEquals(listOf(t.g1), t.sentSinceSnap())
        assertEquals(first.toString(), b.vault.meta[GroupV2MetaKeys.TAG_GAP_UNTIL], "the later end wins")
    }

    /** Finding 11: a group whose record cannot be read just now has not taken the contact-gain mark. */
    @Test
    fun aRecordThatCannotBeRead_keepsTheContactGainMark() {
        if (!gv2Up()) return
        val t = twoGroupsOwing(fixedRandom(0))
        val (w, b) = t.w to t.b
        b.kill()   // nothing about the groups in RAM: the next touch reads the record
        val k1 = GroupV2MetaKeys.stateKey(t.g1)
        b.vault.failGets = { it == k1 }
        b.mgr.sweepAll()
        assertNotNull(b.vault.meta[GroupV2MetaKeys.CONTACTS_GAINED], "the unreadable group did not take it")
        b.vault.failGets = { false }
        w.now += GroupV2Manager.TAG_GAP_MAX_MS
        b.mgr.sweepAll()
        assertNull(b.vault.meta[GroupV2MetaKeys.CONTACTS_GAINED])
        assertTrue(b.st(t.g1).tagsOwed || b.st(t.g1).lastTagsAt > t.last[t.g1]!!, "g1 owes (or already sent) its re-send")
    }

    /** Finding 11: a contact gained while the sweep turns the mark into owed marks is not lost. */
    @Test
    fun aMarkWrittenDuringTheSweep_isNotDeletedWithTheOldOne() {
        if (!gv2Up()) return
        val t = twoGroupsOwing(fixedRandom(0))
        val b = t.b
        var fired = false
        b.vault.onPut = { key ->
            if (!fired && key.startsWith(GroupV2MetaKeys.STATE_PREFIX)) { fired = true; GroupV2ContactGain.mark(b.vault) }
        }
        b.mgr.sweepAll()
        b.vault.onPut = {}
        assertTrue(fired)
        assertNotNull(b.vault.meta[GroupV2MetaKeys.CONTACTS_GAINED], "the newer gain is still marked")
    }

    @Test
    fun aFormatFourRecord_stillReads_notOwed_andIsRewrittenAsFormatFive() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b)); w.settleTags(gid)
        val key = GroupV2MetaKeys.stateKey(gid)
        // A record from before contract revisions 7 and 8 (no renewal state, no wrap secret) is format 5.
        b.vault.meta[key] = GroupV2Store.encodeState(b.st(gid).also { it.ownSecret = null })
        b.kill()
        val cur = decodeBase64(b.vault.meta[key]!!)
        assertEquals(GroupV2Store.STATE_FMT, cur[4].toInt())
        assertEquals(5, GroupV2Store.STATE_FMT)
        // Format 4 = the same layout without the owed byte just before the chain blob.
        val chainsLen = b.st(gid).chains.size
        val owedAt = cur.size - 4 - chainsLen - 1
        val v4 = cur.copyOfRange(0, owedAt) + cur.copyOfRange(owedAt + 1, cur.size)
        v4[4] = 4
        val legacy = GroupV2Store.decodeState(gid, encodeBase64(v4))
        assertNotNull(legacy, "a format-4 record reads")
        assertFalse(legacy.tagsOwed)
        assertEquals(b.st(gid).version, legacy.version)
        b.vault.meta[key] = encodeBase64(v4)
        b.kill()
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        // A contact gain migrates it on the next commit.
        w.pair(b, w.phone("E")); GroupV2ContactGain.mark(b.vault)
        b.mgr.sweepAll()
        assertEquals(5, decodeBase64(b.vault.meta[key]!!)[4].toInt())
        assertTrue(b.st(gid).lastTagsAt == w.now, "the single owed group went at once")
        // A format-5 record with an out-of-range owed byte is corrupt.
        val bad = decodeBase64(b.vault.meta[key]!!)
        bad[bad.size - 4 - b.st(gid).chains.size - 1] = 2
        assertNull(GroupV2Store.decodeState(gid, encodeBase64(bad)))
    }

    @Test
    fun theGapKey_isARelayGroupKey_carriedByAMove_andNamesNoGroup() {
        val k = GroupV2MetaKeys.TAG_GAP_UNTIL
        assertTrue(isGroupV2MetaKey(k))
        assertTrue(MoveMetaPolicy.allowedPrefixes.any { k.startsWith(it) })
        assertFalse(isGroupV2ResidueForGroup(k, "A".repeat(32)))
        assertFalse(isGroupV2ResidueForContact(k, "c1"))
    }
}
