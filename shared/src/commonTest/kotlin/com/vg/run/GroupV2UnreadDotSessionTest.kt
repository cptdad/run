package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

// ---------------------------------------------------------------------------
// The unread dot of a relay group across SESSIONS (production report, 2.0.3, 2026-12-01:
// "no red dot on the group although there were messages"; Android, a two-person group).
//
// On Android every background ends the session, so every return to the app starts with
// no relay-group dot in memory, and the connect-time prime is the first thing that can
// light one. Before this fix the prime leased the delivery inbox (to take contact tags /
// asks off it) and released it again BEFORE the platform could publish the dot: two more
// round trips over Tor between "the relay said one blob waits" and the dot. A session
// that ended in between showed no dot, and its unreleased lease hid the message from the
// NEXT session's peek for the relay's lease time (which then answered a definite 0).
//
// The rules pinned here:
//  * the prime takes no lease: for a member IN the group its dot is the plain peek;
//  * the sweep's absorb may only LOWER that dot: when it cannot run or gets no answer, a
//    member in the group keeps the plain peek (a phone OUT of the group still shows
//    nothing it has not looked at: dynamic device run 2026-11-30);
//  * the sweep sets the dot before the absorb's first request;
//  * a look whose lease was never seen settled (the session ended inside it) is noted in the
//    vault BEFORE its lease: while that note runs (the relay's default lease plus margin,
//    LOOK_NOTE_MS), a peek of 0 keeps the dot, in every following session, until the relay
//    shows the blobs again or the group is opened.
// ---------------------------------------------------------------------------
class GroupV2UnreadDotSessionTest {

    private class Duo(val w: HookWorld, var a: HookPhone, val b: HookPhone, val gid: String, val ibA: String)

    private fun up(): Boolean = aeadUp() && x25519Up()

    /** A (admin) and B in one relay group, everything settled, both delivery inboxes empty. */
    private fun duo(): Duo {
        val w = HookWorld()
        val a = w.phone("A"); val b = w.phone("B")
        w.pair(a, b); w.exchange(a, b)
        val gid = a.gm.createRelayGroup("Two", listOf(a.cid(b)))
        assertNotNull(gid, "relay group created")
        b.gm.pollAllControls()
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a)))
        val ibA = { a.v2.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId }
        val ibB = { b.v2.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId }
        repeat(3) { w.settle(gid); a.poll(gid); b.poll(gid) }   // join notices, first tags and asks: shown / applied, acknowledged
        assertEquals(setOf("A", "B"), a.names(gid))
        assertEquals(0, w.groupRelay.queued(ibA()), "precondition: nothing waits for A")
        assertEquals(0, w.groupRelay.queued(ibB()), "precondition: nothing waits for B")
        return Duo(w, a, b, gid, ibA())
    }

    /** Lock (what an Android background does), then a new session over the same vault. */
    private fun newSession(w: HookWorld, old: HookPhone): HookPhone {
        old.gm.scrubInMemory()
        return HookPhone(w, old.name, old.vault).also { it.mm = old.mm; w.phones[old.name] = it; it.gm.relayGroupsAtUnlock() }
    }

    private fun leasedNow(d: Duo): Int = d.w.groupRelay.inboxes[d.ibA]!!.blobs.count { it.token != null }

    private fun dot(p: HookPhone, gid: String): Int = p.gm.groupUnreadCounts()[gid] ?: 0

    // ------------------------------------------------------------------ (a) the plain case

    @Test
    fun aMessagePostedWhileTheAppWasClosed_theNextSessionsPrimeShowsTheDot() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.a.gm.scrubInMemory()   // A is in the background
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "while you were away").delivered)
        val a2 = newSession(d.w, d.a)
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a2, d.gid), "the prime lights the group's dot")
        assertEquals(listOf("while you were away"), a2.texts(d.gid))
    }

    // ------------------------------------------------------------------ (b) a session cut in the prime

    /**
     * Phone log 2026-12-01: `POST /ack failed: InterruptedIOException` and `unread prime sweep
     * failed` in the same millisecond, 70 s after unlock: the session ended while the prime sat in
     * the absorb's lease release. The dot was never published, and the lease stayed at the relay.
     */
    @Test
    fun aPrimeCutShortBySessionTeardown_leavesNoLeaseBehind_andTheNextSessionShowsTheDot() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.a.gm.scrubInMemory()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "unseen").delivered)
        val a2 = newSession(d.w, d.a)
        // The session is torn down while a release of A's delivery inbox is in flight: the request
        // never arrives (the transport is gone with the session).
        var acksCut = 0
        d.w.groupRelay.faults = { r ->
            if (r.op == "POST ack" && r.body.decodeToString().contains(d.ibA)) { acksCut++; a2.gm.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        a2.gm.scrubInMemory()
        d.w.groupRelay.faults = { null }
        val leftLeased = leasedNow(d)
        // The owner comes back within the relay's lease time.
        val a3 = newSession(d.w, a2)
        a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a3, d.gid), "the next session shows the dot (leases the cut prime left: $leftLeased, releases cut: $acksCut)")
        assertEquals(0, leftLeased, "the prime leaves no unseen message under a lease")
        assertEquals(listOf("unseen"), a3.texts(d.gid), "and the message was never acknowledged unseen")
    }

    /** The dot must not wait for two more round trips: the prime asks one question (the peek) per inbox. */
    @Test
    fun thePrime_takesNoLeaseOnADeliveryInbox() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.a.gm.scrubInMemory()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "one").delivered)
        val a2 = newSession(d.w, d.a)
        var leases = 0
        d.w.groupRelay.faults = { r -> if (r.op == "GET lease" && r.path.contains(d.ibA)) leases++; null }
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        d.w.groupRelay.faults = { null }
        assertEquals(1, dot(a2, d.gid))
        assertEquals(0, leases, "no leased retrieve between the peek and the dot")
    }

    // ------------------------------------------------------------------ the sweep's absorb may only lower the dot

    @Test
    fun theSweepsAbsorbGetsNoAnswer_aMemberInTheGroupShowsThePlainPeek() {
        if (!up()) return
        val d = duo()
        val a2 = newSession(d.w, d.a)   // a fresh session: there is no "last dot" to keep
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "one").delivered)
        d.w.groupRelay.faults = { r -> if (r.op == "GET lease" && r.path.contains(d.ibA)) FakeFault.FAIL_BEFORE else null }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, dot(a2, d.gid), "in the group: a blob waits, so the row has its dot")
        assertEquals(1, d.w.groupRelay.queued(d.ibA), "nothing was acknowledged")
    }

    @Test
    fun theSweep_setsTheDotBeforeTheAbsorbsFirstRequest() {
        if (!up()) return
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "one").delivered)
        var atLease = -1
        d.w.groupRelay.faults = { r -> if (r.op == "GET lease" && r.path.contains(d.ibA) && atLease < 0) atLease = dot(a2, d.gid); null }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, atLease, "a session that ends inside the absorb has already said what the peek answered")
        assertEquals(1, dot(a2, d.gid))
    }

    /** Dynamic device run 2026-11-30, unchanged: OUT of the group nothing is counted that was not looked at. */
    @Test
    fun outOfTheGroup_anAbsorbWithoutAnAnswer_stillRaisesNoDot() {
        if (!up()) return
        val d = duo()
        assertEquals(1, d.a.gm.sendGroupMessage(d.gid, "before the removal").delivered)
        assertTrue(d.a.gm.removeMember(d.gid, d.a.memberId(d.gid, "B")))
        assertEquals(GroupV2StatusKind.REMOVED, d.b.gm.refreshRelayGroup(d.gid).kind)
        val ibB = d.b.v2.deliveryInboxes().single { it.groupId == d.gid && it.role == GroupV2InboxRole.MEMBER }
        assertTrue(!ibB.active && ibB.absorbable)
        d.w.groupRelay.faults = { r -> if (r.op == "GET lease" && r.path.contains(ibB.inboxId)) FakeFault.FAIL_BEFORE else null }
        d.b.gm.contactUnreadSweep()
        assertEquals(0, dot(d.b, d.gid), "removed and not looked at: never the plain peek")
        d.w.groupRelay.faults = { null }
        d.b.gm.contactUnreadSweep()
        assertEquals(1, dot(d.b, d.gid), "looked at: the message it can still open is unread")
        assertTrue(notes(d.b).isEmpty(), "out of the group the lease fence is the note (grp_v2lf), not this one")
    }

    // ------------------------------------------------------------------ what it costs

    /**
     * The cost: contact tags / asks (contract 6.3, never unread) are counted by a plain peek. With
     * only such a blob queued the prime shows a dot until the first sweep of the session has taken
     * it off (or the group is opened, which shows nothing new and clears it).
     */
    @Test
    fun onlyAnAskQueued_thePrimeShowsADot_theFirstSweepTakesItOff() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.a.gm.scrubInMemory()
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        val a2 = newSession(d.w, d.a)
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a2, d.gid), "the accepted cost: the prime cannot tell an ask from a message")
        a2.gm.contactUnreadSweep()
        assertEquals(0, dot(a2, d.gid), "the sweep's absorb took it off")
        assertEquals(0, d.w.groupRelay.queued(d.ibA))
    }

    // ------------------------------------------------------------------ an unsettled look across sessions

    /**
     * Phone log 2026-12-01: "session torn down", 13 s later a leased `GET /inbox → 200`, then "unread
     * peek sweep cut short by session teardown" and no release: the transport went with the session.
     * The four sessions after that each asked the relay (two peeks), got 0 and showed no dot.
     */
    @Test
    fun aSweepCutBetweenLeaseAndRelease_everySessionUntilTheLeaseLapsesStillShowsTheDot() = runTest {
        if (!up()) return@runTest
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "leased, never released").delivered)
        d.w.groupRelay.faults = { r ->
            if (r.op == "POST ack" && r.body.decodeToString().contains(d.ibA)) { a2.gm.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, leasedNow(d), "precondition: the relay holds the lease, a peek answers 0")
        // The next sessions, all inside the relay's lease time.
        val a3 = newSession(d.w, a2)
        a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a3, d.gid), "the session after the cut shows the dot")
        a3.gm.contactUnreadSweep()
        assertEquals(1, dot(a3, d.gid), "and its sweep keeps it")
        val a4 = newSession(d.w, a3)
        a4.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a4, d.gid), "and the one after that")
        assertEquals(1, d.w.groupRelay.queued(d.ibA), "nothing was acknowledged meanwhile")
        // The relay's lease lapses: the look runs again, settles, and the note is gone.
        d.w.groupRelay.expireLeases()
        a4.gm.contactUnreadSweep()
        assertEquals(1, dot(a4, d.gid))
        assertTrue(notes(a4).isEmpty(), "a settled look leaves no note")
        assertEquals(listOf("leased, never released"), a4.texts(d.gid), "and the message is shown, never acknowledged unseen")
    }

    /** The same cut one step earlier: the relay served the leased retrieve, the answer never arrived. */
    @Test
    fun aSweepCutWhileTheLeasedRetrieveIsInFlight_theNextSessionStillShowsTheDot() = runTest {
        if (!up()) return@runTest
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "leased, answer lost").delivered)
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA)) { a2.gm.scrubInMemory(); FakeFault.DROP_RESPONSE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, leasedNow(d), "precondition: the relay holds the lease")
        val a3 = newSession(d.w, a2)
        a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a3, d.gid), "the session after the cut shows the dot")
        d.w.groupRelay.expireLeases()
        assertEquals(listOf("leased, answer lost"), a3.texts(d.gid))
    }

    /**
     * Dynamic device run 2026-12-02 (three phones of five on one day): the app was closed a few
     * seconds after a join, inside a look that had leased contact tags only, and with the relay's
     * LONGEST lease as the note's time every session of the next 61 minutes showed a dot on a
     * group that had nothing to read. The note now runs for a request's timeout plus the relay's
     * default lease plus margin. Here the cut comes before the lease ANSWER, the one place where
     * the phone still cannot tell hidden tags from a hidden message (a cut after the answer:
     * [aLookCutWhileItsAcknowledgementOfQuietBlobsIsUnderWay_leavesNoDot]); the relay leases for
     * an hour, so nothing but the note decides the dot.
     */
    @Test
    fun aCutLookThatHeldOnlyAnAsk_keepsItsDotForARequestAndTheDefaultLease_notForAnHour() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.w.groupRelay.leaseMs = 3_600_000L
        val a2 = newSession(d.w, d.a)
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA)) { a2.gm.scrubInMemory(); FakeFault.DROP_RESPONSE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, leasedNow(d), "precondition: the relay leased the ask, a peek answers 0")
        // Inside the window the phone cannot tell hidden tags from a hidden message: the dot stays.
        var a = newSession(d.w, a2)
        a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a, d.gid), "right after the cut the dot is kept")
        // Fixed times, not the production constant: a note of 61 minutes must fail here.
        d.w.aheadMs = 120_000
        a = newSession(d.w, a)
        a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a, d.gid), "and until the window's end")
        a.gm.contactUnreadSweep()
        assertEquals(1, dot(a, d.gid), "a sweep inside it keeps it too")
        // Past it: a peek of 0 means nothing waits. In the running session, and in the next.
        d.w.aheadMs = 140_000
        a.gm.contactUnreadSweep()
        assertEquals(0, dot(a, d.gid), "140 s after the cut the dot is gone by itself")
        a = newSession(d.w, a)
        a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(0, dot(a, d.gid), "and the next session shows none")
        assertTrue(notes(a).isEmpty(), "unlock drops the lapsed note")
    }

    /**
     * Production report 2026-12-08: the app was closed while a look that had taken quiet blobs
     * only had its acknowledgement under way. The relay took it, the answer came 0.16 s after the
     * session had ended, the note stayed, and the unlock 55 s later lit a dot on a group with
     * nothing to read. The lease answer had already said that this lease hides nothing that is
     * ever shown, so the note is settled before the acknowledgement goes out, whether or not the
     * relay then gets it.
     */
    @Test
    fun aLookCutWhileItsAcknowledgementOfQuietBlobsIsUnderWay_leavesNoDot() = runTest {
        if (!up()) return@runTest
        for (relayGotIt in listOf(true, false)) {
            val d = duo()
            val a2 = newSession(d.w, d.a)
            assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
            d.w.groupRelay.faults = { r ->
                if (r.op == "POST ack" && r.body.decodeToString().contains(d.ibA)) {
                    a2.gm.scrubInMemory()
                    if (relayGotIt) FakeFault.DROP_RESPONSE else FakeFault.FAIL_BEFORE
                } else null
            }
            a2.gm.contactUnreadSweep()
            d.w.groupRelay.faults = { null }
            assertEquals(if (relayGotIt) 0 else 1, d.w.groupRelay.queued(d.ibA), "precondition (relayGotIt=$relayGotIt)")
            assertEquals(if (relayGotIt) 0 else 1, leasedNow(d), "precondition: the lost acknowledgement leaves the ask leased")
            assertTrue(notes(a2).isEmpty(), "the lease answer settled the note (relayGotIt=$relayGotIt)")
            val a3 = newSession(d.w, a2)
            a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
            assertEquals(0, dot(a3, d.gid), "the next unlock shows no dot (relayGotIt=$relayGotIt)")
            a3.gm.contactUnreadSweep()
            assertEquals(0, dot(a3, d.gid), "and its sweep raises none (relayGotIt=$relayGotIt)")
            // The ask a lost acknowledgement left behind comes back with the lease's end: taken again, never shown.
            d.w.groupRelay.expireLeases()
            a3.gm.contactUnreadSweep()
            assertEquals(0, dot(a3, d.gid), "nor after the lease has lapsed (relayGotIt=$relayGotIt)")
            assertEquals(0, d.w.groupRelay.queued(d.ibA), "the ask is gone (relayGotIt=$relayGotIt)")
            assertTrue(a3.texts(d.gid).isEmpty(), "and nothing was shown (relayGotIt=$relayGotIt)")
        }
    }

    /**
     * The limit of that rule: a look that took an ask and LEFT a message queued does not settle its
     * note early. Its lease hides the message until the relay releases it, so a cut before the
     * relay got the settlement keeps the dot in the next session.
     */
    @Test
    fun aLookCutWhileItsAcknowledgementIsUnderWay_keepsTheDotOfAMessageItLeftQueued() = runTest {
        if (!up()) return@runTest
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "left queued behind an ask").delivered)
        d.w.groupRelay.faults = { r ->
            if (r.op == "POST ack" && r.body.decodeToString().contains(d.ibA)) { a2.gm.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(2, leasedNow(d), "precondition: the relay holds the lease on both, a peek answers 0")
        assertEquals(1, notes(a2).size, "the note stands")
        val a3 = newSession(d.w, a2)
        a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a3, d.gid), "the session after the cut shows the dot")
        d.w.groupRelay.expireLeases()
        assertEquals(listOf("left queued behind an ask"), a3.texts(d.gid))
    }

    /**
     * The other side of the shorter note (review of 93e7c55): a MESSAGE a cut look left leased must
     * have its dot at every moment. The note is written before the request and the relay starts its
     * lease when it serves it, up to the transport's timeout later: the note has to outlast that
     * lease, and once the lease has lapsed the plain peek counts the message again.
     */
    @Test
    fun aMessageACutLookLeftLeased_hasItsDotAtEveryMoment_alsoWhenTheRequestWasSlow() = runTest {
        if (!up()) return@runTest
        val requestTimeoutMs = 60_000L
        assertTrue(GroupV2Manager.LOOK_NOTE_MS >= requestTimeoutMs + d0LeaseMs() + 5_000, "the note outlasts a lease that began a whole request timeout after it was written")
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "leased by a slow request").delivered)
        // The request is under way for most of its timeout: the relay serves it (and starts the
        // lease) 55 s after the note was written, and the session ends before the answer.
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA)) { d.w.aheadMs = 55_000; a2.gm.scrubInMemory(); FakeFault.DROP_RESPONSE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, leasedNow(d), "precondition: the relay holds the lease")
        var a = a2
        // From the cut to past the lease's end (55 s + 60 s) and past the note's end, in every session.
        for (at in listOf(56_000L, 75_000L, 100_000L, 114_000L, 116_000L, 125_000L, 131_000L, 200_000L)) {
            d.w.aheadMs = at
            a = newSession(d.w, a)
            a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
            assertEquals(1, dot(a, d.gid), "a dot ${at / 1000} s after the look began")
        }
        assertEquals(listOf("leased by a slow request"), a.texts(d.gid), "and the message is shown")
    }

    /**
     * Review of 6398d5e: the retrying look (the one an accept uses) may send the leased retrieve
     * three times. The first attempt times out after a minute and the relay never saw it; the
     * second is served at 115 s and its answer is lost with the session. That lease runs until
     * 175 s, past a note counted from the first attempt (130 s).
     */
    @Test
    fun aMessageLeasedByALateRetry_hasItsDotAtEveryMoment() = runTest {
        if (!up()) return@runTest
        val d = duo()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "leased by the second attempt").delivered)
        var attempts = 0
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA)) when (attempts++) {
                0 -> { d.w.aheadMs = 60_000; FakeFault.FAIL_BEFORE }
                1 -> { d.w.aheadMs = 115_000; d.a.gm.scrubInMemory(); FakeFault.DROP_RESPONSE }
                else -> null
            } else null
        }
        d.a.v2.absorbSilent(d.gid)
        d.w.groupRelay.faults = { null }
        assertTrue(attempts >= 2, "precondition: the lease was tried again")
        assertEquals(1, leasedNow(d), "precondition: the second attempt's lease hides the message")
        var a = d.a
        for (at in listOf(116_000L, 131_000L, 140_000L, 174_000L, 176_000L, 240_000L, 300_000L)) {
            d.w.aheadMs = at
            a = newSession(d.w, a)
            a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
            assertEquals(1, dot(a, d.gid), "a dot ${at / 1000} s after the look began")
        }
        assertEquals(listOf("leased by the second attempt"), a.texts(d.gid), "and the message is shown")
    }

    /**
     * Review of 03693b6: when the session ends while the first attempt is under way, the note
     * cannot be renewed, so no further attempt may go out: its lease would outlive the only note.
     */
    @Test
    fun aRetryWhoseNoteCannotBeRenewed_isNotSent() = runTest {
        if (!up()) return@runTest
        val d = duo()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "not leased by a retry nobody covers").delivered)
        var attempts = 0
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA)) {
                attempts++
                d.w.aheadMs = 60_000; d.a.gm.scrubInMemory(); FakeFault.FAIL_BEFORE
            } else null
        }
        d.a.v2.absorbSilent(d.gid)
        d.w.groupRelay.faults = { null }
        assertEquals(1, attempts, "the session ended inside the first attempt: no second one")
        assertEquals(0, leasedNow(d), "nothing is leased")
        var a = d.a
        for (at in listOf(61_000L, 131_000L, 200_000L)) {
            d.w.aheadMs = at
            a = newSession(d.w, a)
            a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
            assertEquals(1, dot(a, d.gid), "a dot ${at / 1000} s after the look began")
        }
    }

    private fun d0LeaseMs(): Long = FakeGroupRelay().leaseMs

    /** A dot held up by an unsettled look is one that opening the group clears. */
    @Test
    fun theDotOfAnUnsettledLook_isClearedByOpeningTheGroup_andComesBackWithTheMessage() = runTest {
        if (!up()) return@runTest
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "hidden for a while").delivered)
        d.w.groupRelay.faults = { r ->
            if (r.op == "POST ack" && r.body.decodeToString().contains(d.ibA)) { a2.gm.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        val a3 = newSession(d.w, a2)
        a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a3, d.gid))
        // The owner opens the group while the relay still hides the message.
        a3.gm.markGroupRead(d.gid)
        assertTrue(a3.texts(d.gid).isEmpty(), "the relay still hides it")
        a3.gm.contactUnreadSweep()
        assertEquals(0, dot(a3, d.gid), "opened: the dot does not come back for nothing")
        assertTrue(notes(a3).isEmpty())
        // The relay shows the message again: the plain peek raises the dot.
        d.w.groupRelay.expireLeases()
        a3.gm.contactUnreadSweep()
        assertEquals(1, dot(a3, d.gid))
        assertEquals(listOf("hidden for a while"), a3.texts(d.gid))
    }

    /** No note without an unsettled lease: a look that settled, an inbox with nothing, a phone out of the group. */
    @Test
    fun aLookThatSettled_leavesNoNote_andAnExpiredNoteRaisesNoDot() {
        if (!up()) return
        val d = duo()
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "one").delivered)
        d.a.gm.contactUnreadSweep()
        assertEquals(1, dot(d.a, d.gid), "the ask was taken off, the message counts")
        assertTrue(notes(d.a).isEmpty(), "settled: no note")
        assertEquals(listOf("one"), d.a.texts(d.gid))
        d.a.gm.contactUnreadSweep()
        assertEquals(0, dot(d.a, d.gid))
        // A note whose time has passed (the relay's default lease plus margin) decides nothing, and unlock drops it.
        d.a.vault.putMeta(NOTE + d.gid + ":" + d.ibA, "1")
        d.a.gm.contactUnreadSweep()
        assertEquals(0, dot(d.a, d.gid), "an expired note raises no dot")
        val a2 = newSession(d.w, d.a)
        assertTrue(notes(a2).isEmpty(), "unlock prunes it")
    }

    /** The purge lists (both vault actuals delete by [isGroupV2ResidueForGroup]) and the store's key table know the note. */
    @Test
    fun theNote_isAGroupKey_purgedWithItsGroupOnly() {
        assertEquals(NOTE, GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX)
        val g = "g".repeat(32); val other = "h".repeat(32)
        val key = GroupV2MetaKeys.unsettledLookKey(g, "i".repeat(32))
        assertTrue(key.startsWith(NOTE))
        assertTrue(isGroupV2MetaKey(key))
        assertTrue(isGroupV2ResidueForGroup(key, g))
        assertTrue(!isGroupV2ResidueForGroup(key, other))
        assertTrue(!isGroupV2ResidueForContact(key, "i".repeat(32)))
    }

    // ------------------------------------------------------------------ review of 36a882e (2026-12-02)

    /**
     * Review comment 1. The note is per inbox, not per look. A cut look leaves a message leased;
     * while the relay still hides it, an ask arrives and the next look leases and acknowledges only
     * that ask. Its settlement says nothing about the earlier lease: the message is still hidden,
     * so the dot has to stay.
     */
    @Test
    fun aLaterLookThatTakesOnlyAnAsk_doesNotForgetTheMessageAnEarlierCutLookStillHides() = runTest {
        if (!up()) return@runTest
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "hidden by the cut look").delivered)
        d.w.groupRelay.faults = { r ->
            if (r.op == "POST ack" && r.body.decodeToString().contains(d.ibA)) { a2.gm.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, leasedNow(d), "precondition: the relay holds the cut look's lease")
        // The next session, inside the relay's lease time: an ask is posted, a peek answers 1.
        val a3 = newSession(d.w, a2)
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        a3.gm.contactUnreadSweep()
        assertEquals(1, d.w.groupRelay.queued(d.ibA), "the look took the ask, the message is still queued")
        assertEquals(1, leasedNow(d), "and still hidden by the earlier lease")
        assertEquals(1, dot(a3, d.gid), "a look that settled its own lease does not clear the earlier look's dot")
        a3.gm.contactUnreadSweep()
        assertEquals(1, dot(a3, d.gid), "nor does the peek of 0 that follows")
        val a4 = newSession(d.w, a3)
        a4.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a4, d.gid), "nor the next session's")
        // The relay shows the message again: the look sees it, settles, and the note is gone.
        d.w.groupRelay.expireLeases()
        a4.gm.contactUnreadSweep()
        assertEquals(1, dot(a4, d.gid))
        assertTrue(notes(a4).isEmpty(), "a settled look that saw a queued blob leaves no note")
        assertEquals(listOf("hidden by the cut look"), a4.texts(d.gid))
    }

    /**
     * The peek lights a dot for a group that holds only a silent blob, and the look that takes the
     * blob corrects the dot in the manager's map. That correction reached the screen only when
     * the whole round had returned, which behind another group's stalled look is the transport's
     * timeout. The hook fires again after a look that changed a dot.
     */
    @Test
    fun aDotTheLookCorrects_isPublishedAtOnce_notWhenTheRoundReturns() = runTest {
        if (!up()) return@runTest
        val d = duo()
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        val inRound = ArrayList<Int>()
        d.a.gm.onRelayGroupUnreadPeeked = { inRound.add(d.a.gm.groupUnreadCounts()[d.gid] ?: 0) }
        d.a.gm.contactUnreadSweep()
        assertEquals(listOf(1, 0), inRound, "the peek's dot, then the look's correction, both inside the round")
    }

    /**
     * One cycle of the platforms' control loop, as both are written (Android
     * `RunViewModel.startControlPoll`, iOS `AppState.startControlPoll`): the group dots on screen
     * are what the loop reads from `groupUnreadCounts()` while its session is the open one: when
     * the sweep says its relay-group peek is set ([GroupManager.onRelayGroupUnreadPeeked], the
     * fix), and when the sweep has returned (all there was before it).
     */
    private fun controlLoopCycle(p: HookPhone, sessionOpen: () -> Boolean, onScreen: MutableList<Map<String, Int>>) {
        p.gm.onRelayGroupUnreadPeeked = {
            val peeked = p.gm.groupUnreadCounts()
            if (sessionOpen()) onScreen.add(peeked)
        }
        p.gm.contactUnreadSweep()
        val swept = p.gm.groupUnreadCounts()
        if (sessionOpen()) onScreen.add(swept)
    }

    /**
     * Review comment 2. The sweep sets its relay-group dots from the peek before the look, but in
     * a map only: the platforms read that map when the sweep has returned. A message that arrived
     * after the prime, a look that stalls, a session that ends inside it: nothing reached the
     * screen in that session.
     */
    @Test
    fun aMessageThatArrivedAfterThePrime_isOnScreenBeforeTheSweepsLook_evenWhenTheSessionEndsInsideIt() = runTest {
        if (!up()) return@runTest
        val d = duo()
        val a2 = newSession(d.w, d.a)
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(0, dot(a2, d.gid), "precondition: nothing waited at the prime")
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "after the prime").delivered)
        var open = true
        val onScreen = ArrayList<Map<String, Int>>()
        var atLook = -1
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA)) {
                // The look's first request: what does the screen show now? Then the session ends
                // while the request is in flight (the relay serves it, the answer never arrives).
                if (atLook < 0) atLook = onScreen.lastOrNull()?.get(d.gid) ?: 0
                open = false
                a2.gm.scrubInMemory()
                FakeFault.DROP_RESPONSE
            } else null
        }
        controlLoopCycle(a2, { open }, onScreen)
        d.w.groupRelay.faults = { null }
        assertEquals(1, atLook, "the dot was on screen before the look's first request")
        assertEquals(1, onScreen.size, "and nothing was published after the session ended")
    }

    /** A platform callback that throws (a vault closed under it at teardown) does not end the sweep. */
    @Test
    fun aThrowingPeekCallback_doesNotStopTheSweep() {
        if (!up()) return
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        a2.gm.onRelayGroupUnreadPeeked = { throw IllegalStateException("vault closed") }
        a2.gm.contactUnreadSweep()
        assertEquals(0, dot(a2, d.gid), "the look still ran and took the ask off")
        assertEquals(0, d.w.groupRelay.queued(d.ibA))
    }

    /** Review comment 2, the plain case: the look answers and the cycle ends with the corrected dots. */
    @Test
    fun theControlLoop_showsThePeekFirst_thenWhatTheLookLeft() {
        if (!up()) return
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        val onScreen = ArrayList<Map<String, Int>>()
        controlLoopCycle(a2, { true }, onScreen)
        assertEquals(
            listOf(1, 0, 0), onScreen.map { it[d.gid] ?: 0 },
            "the peek (an ask counts) first, then the look's correction inside the round, then the round's return",
        )
    }

    /** A second relay group of the same two phones, settled and empty: its id and A's delivery inbox. */
    private fun secondGroup(d: Duo): Pair<String, String> {
        val gid = d.a.gm.createRelayGroup("Other", listOf(d.a.cid(d.b)))
        assertNotNull(gid, "second relay group created")
        d.b.gm.pollAllControls()
        assertTrue(d.b.gm.acceptRelayGroupInvite(gid, d.b.cid(d.a)))
        repeat(3) { d.w.settle(gid); d.a.poll(gid); d.b.poll(gid); d.a.poll(d.gid); d.b.poll(d.gid) }
        val ib = d.a.v2.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId
        assertEquals(0, d.w.groupRelay.queued(ib), "precondition: nothing waits for A in the second group")
        assertEquals(0, d.w.groupRelay.queued(d.ibA), "precondition: nothing waits for A in the first group")
        return gid to ib
    }

    /**
     * Review comment 4. Two groups hold a message each. While the sweep looks at the second one,
     * the owner opens and reads the first (its screen drain acknowledges the message). When the
     * sweep is done, the first group must not get its dot back from the peek taken before the read.
     */
    private fun readDuringTheSweepsSecondLook(firstLookAnswers: Boolean) {
        val d = duo()
        val (gid2, ibA2) = secondGroup(d)
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "in the first").delivered)
        assertEquals(1, d.b.gm.sendGroupMessage(gid2, "in the second").delivered)
        val groupOf = mapOf(d.ibA to d.gid, ibA2 to gid2)
        var first: String? = null
        var read: List<String>? = null
        d.w.groupRelay.faults = { r ->
            val g = if (r.op == "GET lease") groupOf.entries.firstOrNull { r.path.contains(it.key) }?.value else null
            when {
                g == null -> null
                first == null -> { first = g; if (firstLookAnswers) null else FakeFault.FAIL_BEFORE }
                // The sweep's look at the other group is in flight: the owner reads the first one.
                g != first && read == null -> { read = emptyList(); read = a2.texts(first!!); null }
                else -> null
            }
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        val readGroup = assertNotNull(first, "the sweep looked at a group")
        val otherGroup = if (readGroup == d.gid) gid2 else d.gid
        assertEquals(1, read?.size, "the owner read the first group's message during the sweep")
        assertEquals(0, d.w.groupRelay.queued(groupOf.entries.first { it.value == readGroup }.key), "and it was acknowledged")
        assertEquals(0, dot(a2, readGroup), "a group read during the sweep does not get its dot back from the old peek")
        assertEquals(1, dot(a2, otherGroup), "the other group keeps its dot")
    }

    @Test
    fun aGroupReadWhileTheSweepLooksAtAnother_staysRead_whenItsOwnLookGotNoAnswer() {
        if (!up()) return
        readDuringTheSweepsSecondLook(firstLookAnswers = false)
    }

    @Test
    fun aGroupReadWhileTheSweepLooksAtAnother_staysRead_whenItsOwnLookAnswered() {
        if (!up()) return
        readDuringTheSweepsSecondLook(firstLookAnswers = true)
    }

    /**
     * Review comment 3. The retrying form of the look (the one an accept uses): the relay serves
     * the first leased retrieve, the answer is lost, and the retry finds an empty inbox because
     * the message is already leased. "Leased nothing" is true of the retry only.
     */
    @Test
    fun aRetriedLookWhoseFirstAnswerWasLost_keepsTheNote_andThePeekOfZeroKeepsTheDot() {
        if (!up()) return
        val d = duo()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "leased by the lost attempt").delivered)
        var attempts = 0
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA) && attempts++ == 0) FakeFault.DROP_RESPONSE else null
        }
        d.a.v2.absorbSilent(d.gid)
        d.w.groupRelay.faults = { null }
        assertEquals(2, attempts, "precondition: the lease was tried again")
        assertEquals(1, leasedNow(d), "precondition: the lost attempt's lease hides the message")
        assertEquals(1, notes(d.a).size, "an attempt without an answer keeps the note")
        d.a.gm.contactUnreadSweep()
        assertEquals(1, dot(d.a, d.gid), "the peek of 0 keeps the dot")
        d.w.groupRelay.expireLeases()
        assertEquals(listOf("leased by the lost attempt"), d.a.texts(d.gid))
    }

    /**
     * Review comment 5. A leased retrieve that answers blobs with a token this phone cannot use
     * (RelayGroupApi.lease reports it as no token) is not "the relay leased nothing": the blobs came
     * and cannot be released, so the relay may hide them for its lease time.
     */
    @Test
    fun aLookAnsweredWithBlobsAndAnUnusableToken_keepsTheNote_andThePeekOfZeroKeepsTheDot() {
        if (!up()) return
        val d = duo()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "leased, token unusable").delivered)
        d.w.groupRelay.leaseAnswerToken = { "not a token" }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.leaseAnswerToken = { it }
        assertEquals(1, leasedNow(d), "precondition: the relay holds a lease this phone cannot release")
        assertEquals(1, dot(a2, d.gid), "the look saw the message")
        a2.gm.contactUnreadSweep()
        assertEquals(1, dot(a2, d.gid), "the peek of 0 that follows keeps the dot")
        d.w.groupRelay.expireLeases()
        a2.gm.contactUnreadSweep()
        assertEquals(1, dot(a2, d.gid))
        assertTrue(notes(a2).isEmpty(), "a later look that settles drops the note")
        assertEquals(listOf("leased, token unusable"), a2.texts(d.gid))
    }

    private fun notes(p: HookPhone): List<String> = p.vault.metaKeys().filter { it.startsWith(NOTE) }

    // --------------------------------------------- the read-stamp guard (2026-12-06)

    /** The group is opened and read WHILE the round's peek is in flight: the answer predates the read. */
    @Test
    fun aGroupReadWhileTheRoundsPeekIsInFlight_keepsNoDot() {
        if (!up()) return
        val d = duo()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "one").delivered)
        d.w.groupRelay.faults = { r ->
            val ofA = r.body.decodeToString().contains(d.ibA) || r.path.contains(d.ibA)
            if ((r.op == "POST batch peek" || r.op == "GET peek") && ofA) d.a.gm.markGroupRead(d.gid)
            null
        }
        d.a.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(0, dot(d.a, d.gid), "a peek older than the read never writes the dot back")
    }

    @Test
    fun aMessageThatArrivesAfterTheRead_stillLightsTheGroupDot() {
        if (!up()) return
        val d = duo()
        d.a.gm.markGroupRead(d.gid)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "after").delivered)
        d.a.gm.contactUnreadSweep()
        assertEquals(1, dot(d.a, d.gid))
    }

    @Test
    fun anAnsweredZero_stillClearsTheGroupDot() {
        if (!up()) return
        val d = duo()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "one").delivered)
        d.a.gm.contactUnreadSweep()
        assertEquals(1, dot(d.a, d.gid))
        assertEquals(listOf("one"), d.a.poll(d.gid).map { it.text })
        d.a.gm.contactUnreadSweep()
        assertEquals(0, dot(d.a, d.gid))
        val stamp = ReadStamps.current()
        ReadStamps.markGroupRead(d.gid)
        assertTrue(ReadStamps.groupAnswerStillCurrent(d.gid, 0, stamp), "a 0 always stands")
    }

    /** The platforms' whole-map publish (computed before the read, written after it). */
    @Test
    fun theWholeMapPublish_doesNotBringBackAReadGroup_andKeepsTheOthers() {
        if (!up()) return
        val d = duo()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "one").delivered)
        d.a.gm.contactUnreadSweep()
        val stamp = ReadStamps.current()
        val fresh = d.a.gm.groupUnreadCounts() + ("other" to 2)
        assertEquals(1, fresh[d.gid])
        // markGroupRead on the platform: stamp, then the key leaves the shown map.
        ReadStamps.markGroupRead(d.gid)
        val shown = fresh - d.gid
        assertEquals(mapOf("other" to 2), ReadStamps.keepCurrentGroupDots(fresh, shown, stamp))
        // A map computed after the read is written as it is.
        val later = ReadStamps.current()
        assertEquals(fresh, ReadStamps.keepCurrentGroupDots(fresh, shown, later))
    }

    private companion object {
        /** GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX. */
        const val NOTE = "grp_v2ul:"
    }
}
