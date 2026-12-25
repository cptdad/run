package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

// ---------------------------------------------------------------------------
// The relay-group dot from the peek's `"loud"` count (RELAY_SPEC 3.5 / 3.6, 2026-12-03).
//
// Production, 2.0.4, owner's phone: both groups showed a dot at launch, one of them held
// only a friend's automatic post sent with `X-No-Push: 1` (contact tags / ask: never shown,
// never unread). The plain peek was the dot until the first sweep's look took it off.
//
// A relay that says how many of the pending blobs were posted WITHOUT `X-No-Push` gives the
// dot directly: contract 6.3 / 8.2 kinds 4, 5 and 6 are the only group posts sent with
// `X-No-Push` and the only kinds never shown. Pinned here:
//  * only silent blobs queued: no dot at the connect-time prime (no lease) nor at the sweep,
//    and the sweep's look still takes them off (names get linked that way);
//  * one message + one silent blob: the dot is 1 from the prime on, also when the silent
//    blob sits behind the message (where the look alone said 2);
//  * an older relay (no field): exactly today's behaviour;
//  * a malformed loud value (above pending, negative, a string, a fraction, …): not known;
//  * out of the group the loud count never brings a dot back;
//  * a blob an unsettled look still hides holds the dot up (a leased blob is in neither
//    number);
//  * a message that arrives between the peek and the look still counts;
//  * the iOS push wake counts the loud blobs without a lease.
// ---------------------------------------------------------------------------
class GroupV2LoudPeekTest {

    private class Duo(val w: HookWorld, val a: HookPhone, val b: HookPhone, val gid: String, val ibA: String)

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
        repeat(3) { w.settle(gid); a.poll(gid); b.poll(gid) }
        assertEquals(0, w.groupRelay.queued(ibA()), "precondition: nothing waits for A")
        assertEquals(0, w.groupRelay.queued(ibB()), "precondition: nothing waits for B")
        return Duo(w, a, b, gid, ibA())
    }

    /** Lock, then a new session over the same vault (the same manager, as [GroupV2UnreadDotSessionTest] does). */
    private fun newSession(w: HookWorld, old: HookPhone): HookPhone {
        old.gm.scrubInMemory()
        return HookPhone(w, old.name, old.vault).also { it.mm = old.mm; w.phones[old.name] = it; it.gm.relayGroupsAtUnlock() }
    }

    /** A new session with a NEW message manager (a new transport): nothing latched about the batch route. */
    private fun newTransportSession(w: HookWorld, old: HookPhone): HookPhone {
        old.gm.scrubInMemory()
        return HookPhone(w, old.name, old.vault).also { w.phones[old.name] = it; it.gm.relayGroupsAtUnlock() }
    }

    private fun dot(p: HookPhone, gid: String): Int = p.gm.groupUnreadCounts()[gid] ?: 0

    private fun postAsk(d: Duo) = assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)), "ask posted")

    private fun postTags(d: Duo) {
        val payload = assertNotNull(d.b.v2.tagsPayloadForTest(d.gid), "tags payload")
        assertTrue(d.b.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_CONTACT_TAGS, payload), "tags posted")
    }

    /** Runs [block] (inline: it may call suspend functions) and counts the leased retrieves on [ib]. */
    private inline fun leasesOn(d: Duo, ib: String, block: () -> Unit): Int {
        var n = 0
        d.w.groupRelay.faults = { r -> if (r.op == "GET lease" && r.path.contains(ib)) n++; null }
        try { block() } finally { d.w.groupRelay.faults = { null } }
        return n
    }

    private fun notes(p: HookPhone): List<String> = p.vault.metaKeys().filter { it.startsWith(GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX) }

    // ------------------------------------------------------------------ the production report

    @Test
    fun onlySilentBlobsQueued_noDotAtThePrimeNorTheSweep_andTheLookStillTakesThemOff() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.w.groupRelay.loudOn()
        d.a.gm.scrubInMemory()
        postTags(d); postAsk(d)
        assertEquals(2, d.w.groupRelay.queued(d.ibA), "precondition: two silent blobs wait")
        val a2 = newSession(d.w, d.a)
        val primeLeases = leasesOn(d, d.ibA) { a2.gm.primeUnreadCounts(emptySet()) { _, _ -> } }
        assertEquals(0, dot(a2, d.gid), "the prime shows no dot for blobs posted without a wake")
        assertEquals(0, primeLeases, "and took no lease to know it")
        assertEquals(2, d.w.groupRelay.queued(d.ibA), "the prime takes nothing off")
        val inRound = ArrayList<Int>()
        a2.gm.onRelayGroupUnreadPeeked = { inRound.add(a2.gm.groupUnreadCounts()[d.gid] ?: 0) }
        val sweepLeases = leasesOn(d, d.ibA) { a2.gm.contactUnreadSweep() }
        assertEquals(0, dot(a2, d.gid), "nor does the sweep")
        assertFalse(inRound.any { it != 0 }, "no dot was published inside the round either: $inRound")
        assertTrue(sweepLeases >= 1, "the look still runs while pending > loud")
        assertEquals(0, d.w.groupRelay.queued(d.ibA), "and takes the silent blobs off")
    }

    @Test
    fun oneMessageAndOneSilentBlob_theDotIsOneFromThePrimeOn_evenWithTheSilentBlobBehindTheMessage() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.w.groupRelay.loudOn()
        d.a.gm.scrubInMemory()
        // The message first, then the ask: the look cannot take an ask queued behind a shown
        // message of the same sender, so the look alone says 2.
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "hello").delivered)
        postAsk(d)
        val a2 = newSession(d.w, d.a)
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a2, d.gid), "the prime counts the message only")
        a2.gm.contactUnreadSweep()
        assertEquals(1, dot(a2, d.gid), "the look's 2 does not raise it")
        assertEquals(listOf("hello"), a2.texts(d.gid))
        assertEquals(0, d.w.groupRelay.queued(d.ibA), "the screen drain took both")
    }

    @Test
    fun aSilentBlobBeforeTheMessage_thePrimeCountsOne_andTheSweepsLookTakesTheSilentOneOff() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.w.groupRelay.loudOn()
        d.a.gm.scrubInMemory()
        postAsk(d)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "after the ask").delivered)
        val a2 = newSession(d.w, d.a)
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a2, d.gid))
        a2.gm.contactUnreadSweep()
        assertEquals(1, dot(a2, d.gid))
        assertEquals(1, d.w.groupRelay.queued(d.ibA), "the look took the ask, the message waits")
        assertEquals(listOf("after the ask"), a2.texts(d.gid))
    }

    // ------------------------------------------------------------------ an older relay: today's behaviour, pinned

    @Test
    fun anOlderRelay_withoutTheField_keepsTodaysBehaviour() = runTest {
        if (!up()) return@runTest
        val d = duo()
        assertNull(d.w.groupRelay.peekLoud, "precondition: the fake is an older relay by default")
        d.a.gm.scrubInMemory()
        postAsk(d)
        val a2 = newSession(d.w, d.a)
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a2, d.gid), "the plain peek is the dot until a look")
        a2.gm.contactUnreadSweep()
        assertEquals(0, dot(a2, d.gid), "the sweep's look takes it off")
        // A message with an ask behind it: the look cannot take that ask, so the dot is 2.
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "m").delivered)
        postAsk(d)
        val a3 = newSession(d.w, a2)
        a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(2, dot(a3, d.gid))
        a3.gm.contactUnreadSweep()
        assertEquals(2, dot(a3, d.gid), "unchanged without a loud count")
    }

    // ------------------------------------------------------------------ a malformed value is "not known"

    private fun loudValue(f: (Int) -> String?): (Int) -> String? = f

    private val malformed: List<Pair<String, (Int) -> String?>> = listOf(
        "above pending" to loudValue { p -> (p + 1).toString() },
        "negative" to loudValue { "-1" },
        "a string" to loudValue { "\"0\"" },
        "a fraction" to loudValue { "0.5" },
        "a boolean" to loudValue { "false" },
        "null" to loudValue { "null" },
        "an exponent" to loudValue { "0e0" },
        "too large" to loudValue { "99999999999" },
        "absent" to loudValue { null },
    )

    @Test
    fun aMalformedLoudValue_isNotKnown_onTheSingleRoute() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.a.gm.scrubInMemory()
        postAsk(d)
        var a = d.a
        for ((what, value) in malformed) {
            d.w.groupRelay.peekLoud = { p, _ -> value(p) }
            a = newSession(d.w, a)
            a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
            assertEquals(1, dot(a, d.gid), "$what: not known, so the plain peek (today's rule)")
        }
        // Control: a valid 0 lowers it.
        d.w.groupRelay.loudOn()
        a = newSession(d.w, a)
        a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(0, dot(a, d.gid), "a valid loud count of 0 is the dot")
    }

    @Test
    fun aMalformedLoudValue_isNotKnown_onTheBatchRoute() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.w.groupRelay.batchPeek = true
        d.a.gm.scrubInMemory()
        postAsk(d)
        var a = d.a
        for ((what, value) in malformed) {
            d.w.groupRelay.peekLoud = { p, _ -> value(p) }
            a = newTransportSession(d.w, a)
            val singleBefore = d.w.groupRelay.log.count { it == "GET peek" }
            a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
            assertEquals(singleBefore, d.w.groupRelay.log.count { it == "GET peek" }, "$what: the batch answered, no single peek")
            assertEquals(1, dot(a, d.gid), "$what: not known, so the plain peek (today's rule)")
        }
        d.w.groupRelay.loudOn()
        a = newTransportSession(d.w, a)
        a.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(0, dot(a, d.gid), "a valid loud count of 0 is the dot")
        assertTrue(d.w.groupRelay.log.contains("POST batch peek"))
    }

    @Test
    fun theBatchRoute_carriesTheLoudCountToTheDot() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.w.groupRelay.batchPeek = true
        d.w.groupRelay.loudOn()
        d.a.gm.scrubInMemory()
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "via the batch").delivered)
        postAsk(d)
        val a2 = newTransportSession(d.w, d.a)
        val batchesBefore = d.w.groupRelay.log.count { it == "POST batch peek" }
        a2.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertTrue(d.w.groupRelay.log.count { it == "POST batch peek" } > batchesBefore, "the batch route was used")
        assertEquals(1, dot(a2, d.gid))
    }

    // ------------------------------------------------------------------ out of the group: no resurrection

    @Test
    fun outOfTheGroup_aLoudCountWithoutALook_raisesNoDot() {
        if (!up()) return
        val d = duo()
        d.w.groupRelay.loudOn()
        assertEquals(1, d.a.gm.sendGroupMessage(d.gid, "before the removal").delivered)
        assertTrue(d.a.gm.removeMember(d.gid, d.a.memberId(d.gid, "B")))
        assertEquals(GroupV2StatusKind.REMOVED, d.b.gm.refreshRelayGroup(d.gid).kind)
        val ibB = d.b.v2.deliveryInboxes().single { it.groupId == d.gid && it.role == GroupV2InboxRole.MEMBER }
        assertTrue(!ibB.active && ibB.absorbable)
        d.w.groupRelay.faults = { r -> if (r.op == "GET lease" && r.path.contains(ibB.inboxId)) FakeFault.FAIL_BEFORE else null }
        d.b.gm.contactUnreadSweep()
        assertEquals(0, dot(d.b, d.gid), "removed and not looked at: never the loud count either")
        d.w.groupRelay.faults = { null }
        d.b.gm.contactUnreadSweep()
        assertEquals(1, dot(d.b, d.gid), "looked at: the message it can still open is unread")
    }

    // ------------------------------------------------------------------ the unsettled-look floor

    /**
     * A cut look leaves a message leased; while the relay still hides it an ask arrives. The peek
     * then says pending 1, loud 0: the leased message is in neither number, so the note's floor
     * holds the dot up — at the prime, and after a look that took only the ask.
     */
    @Test
    fun aMessageAnUnsettledLookStillHides_holdsTheDotUp_againstALoudCountOfZero() = runTest {
        if (!up()) return@runTest
        val d = duo()
        d.w.groupRelay.loudOn()
        val a2 = newSession(d.w, d.a)
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "hidden by the cut look").delivered)
        d.w.groupRelay.faults = { r ->
            if (r.op == "POST ack" && r.body.decodeToString().contains(d.ibA)) { a2.gm.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertEquals(1, d.w.groupRelay.inboxes[d.ibA]!!.blobs.count { it.token != null }, "precondition: the relay holds the cut look's lease")
        val a3 = newSession(d.w, a2)
        postAsk(d)
        a3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(a3, d.gid), "pending 1 (the ask), loud 0, a hidden message: the dot stays")
        a3.gm.contactUnreadSweep()
        assertEquals(1, d.w.groupRelay.queued(d.ibA), "the look took the ask, the message is still queued")
        assertEquals(1, dot(a3, d.gid), "a look that took only the ask does not clear it")
        d.w.groupRelay.expireLeases()
        a3.gm.contactUnreadSweep()
        assertEquals(1, dot(a3, d.gid))
        assertTrue(notes(a3).isEmpty(), "a settled look that saw the message leaves no note")
        assertEquals(listOf("hidden by the cut look"), a3.texts(d.gid))
    }

    /**
     * Review of 7cb6f088, remark 1: the same hidden message, but the look that follows sees only a
     * quiet blob it cannot open yet (an ask under a roster this member has not fetched) and RELEASES
     * it without taking it. That look cannot account for the hidden message, so it must hand back
     * the earlier note's deadline; it used to drop the note because a blob was left queued, and the
     * dot fell to the loud count of 0 while the relay still hid the message.
     */
    @Test
    fun aReleasedQuietBlobThatNeedsANewerRoster_keepsTheEarlierNote_andTheDot() = runTest {
        if (!up()) return@runTest
        val w = HookWorld()
        val a = w.phone("A"); val b = w.phone("B"); val c = w.phone("C")
        w.pair(a, b); w.pair(a, c); w.exchange(a, b); w.exchange(a, c)
        val gid = assertNotNull(a.gm.createRelayGroup("Three", listOf(a.cid(b), a.cid(c))), "relay group created")
        b.gm.pollAllControls(); c.gm.pollAllControls()
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a))); assertTrue(c.gm.acceptRelayGroupInvite(gid, c.cid(a)))
        repeat(3) { w.settle(gid); a.poll(gid); b.poll(gid); c.poll(gid) }
        val ibC = c.v2.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId
        assertEquals(0, w.groupRelay.queued(ibC), "precondition: nothing waits for C")
        w.groupRelay.loudOn()
        // A cut look on C leaves B's message leased, with its note.
        val c2 = newSession(w, c)
        assertEquals(2, b.gm.sendGroupMessage(gid, "hidden by the cut look").delivered)
        w.groupRelay.faults = { r ->
            if (r.op == "POST ack" && r.body.decodeToString().contains(ibC)) { c2.gm.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        c2.gm.contactUnreadSweep()
        w.groupRelay.faults = { null }
        assertEquals(1, w.groupRelay.inboxes[ibC]!!.blobs.count { it.token != null }, "precondition: the relay holds the cut look's lease")
        // A roster C has not fetched, and a quiet ask under it.
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "B")))
        assertTrue(a.v2.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)), "ask posted")
        val visible = w.groupRelay.inboxes[ibC]!!.blobs.filter { it.token == null }
        assertTrue(visible.isNotEmpty() && visible.all { it.quiet }, "precondition: the peek sees quiet blobs only")
        val c3 = newSession(w, c2)
        c3.gm.primeUnreadCounts(emptySet()) { _, _ -> }
        assertEquals(1, dot(c3, gid), "pending > 0, loud 0, a hidden message: the note holds the dot up")
        val leases = leasesOn(Duo(w, a, c3, gid, ibC), ibC) { c3.gm.contactUnreadSweep() }
        assertTrue(leases >= 1, "precondition: the sweep's look ran")
        assertEquals(1 + visible.size, w.groupRelay.queued(ibC), "precondition: the look released the quiet blob(s), took nothing")
        assertEquals(1, w.groupRelay.inboxes[ibC]!!.blobs.count { it.token != null && !it.quiet }, "precondition: the message is still hidden")
        assertTrue(notes(c3).isNotEmpty(), "the earlier note is handed back, not dropped")
        assertEquals(1, dot(c3, gid), "a look that only released a quiet blob does not clear the dot")
    }

    // ------------------------------------------------------------------ a message between the peek and the look

    @Test
    fun aMessageThatArrivesBetweenThePeekAndTheLook_stillCounts() {
        if (!up()) return
        val d = duo()
        d.w.groupRelay.loudOn()
        val a2 = newSession(d.w, d.a)
        // A real sealed message, held back by the test and put in the inbox while the look's leased
        // retrieve is on its way (after the peek said: pending 1, loud 0).
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "just in time").delivered)
        val box = d.w.groupRelay.inboxes[d.ibA]!!
        val held = box.blobs.removeAt(box.blobs.size - 1)
        postAsk(d)
        var injected = false
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(d.ibA) && !injected) { injected = true; box.blobs.add(held) }
            null
        }
        a2.gm.contactUnreadSweep()
        d.w.groupRelay.faults = { null }
        assertTrue(injected, "precondition: the look ran")
        assertEquals(1, dot(a2, d.gid), "the look saw a message the peek could not: it counts")
        assertEquals(listOf("just in time"), a2.texts(d.gid))
    }

    // ------------------------------------------------------------------ the iOS push wake

    @Test
    fun thePushWake_countsTheLoudBlobsWithoutALease() {
        if (!up()) return
        val d = duo()
        d.w.groupRelay.loudOn()
        postAsk(d)
        var counted: Int? = -1
        val leases = leasesOn(d, d.ibA) { counted = d.a.gm.peekRelayGroupInboxesPending() }
        assertEquals(0, counted, "only an ask: no banner")
        assertEquals(0, leases, "and no lease inside the wake")
        assertEquals(1, d.w.groupRelay.queued(d.ibA), "the ask waits for the foreground sweep")
        assertEquals(1, d.b.gm.sendGroupMessage(d.gid, "wake").delivered)
        assertEquals(1, d.a.gm.peekRelayGroupInboxesPending(), "a message: the banner")
    }

    /**
     * Review of 7cb6f088, remark 2: a removed member's wake. The peek sees only a quiet blob
     * (pending 1, loud 0) while a lease hides a message the member can still open; the lease runs
     * out before the wake's look, which then sees the message and the ask. The look's count (the
     * message) stands: the loud count from BEFORE the look must not cap it to 0.
     */
    @Test
    fun thePushWake_outOfTheGroup_aLookThatSeesAMessageThePeekCouldNot_countsIt() {
        if (!up()) return
        val d = duo()
        d.w.groupRelay.loudOn()
        assertTrue(d.a.v2.postSilentForTest(d.gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)), "ask posted")
        assertEquals(1, d.a.gm.sendGroupMessage(d.gid, "before the removal").delivered)
        assertTrue(d.a.gm.removeMember(d.gid, d.a.memberId(d.gid, "B")))
        assertEquals(GroupV2StatusKind.REMOVED, d.b.gm.refreshRelayGroup(d.gid).kind)
        val ibB = d.b.v2.deliveryInboxes().single { it.groupId == d.gid && it.role == GroupV2InboxRole.MEMBER }
        assertTrue(!ibB.active && ibB.absorbable)
        val box = d.w.groupRelay.inboxes[ibB.inboxId]!!
        val loudBlobs = box.blobs.filter { !it.quiet }
        assertEquals(1, loudBlobs.size, "precondition: one message, the rest quiet")
        for (x in loudBlobs) { x.token = "held-by-an-earlier-look"; x.leaseUntil = Long.MAX_VALUE }
        var expired = false
        d.w.groupRelay.faults = { r ->
            if (r.op == "GET lease" && r.path.contains(ibB.inboxId) && !expired) { expired = true; d.w.groupRelay.expireLeases() }
            null
        }
        val counted = d.b.gm.peekRelayGroupInboxesPending()
        d.w.groupRelay.faults = { null }
        assertTrue(expired, "precondition: the wake's look ran after the peek")
        assertEquals(1, counted, "the message the look saw is counted, not capped by the peek's loud 0")
    }

    @Test
    fun thePushWake_onAnOlderRelay_stillLooksFirst() {
        if (!up()) return
        val d = duo()
        postAsk(d)
        var counted: Int? = -1
        val leases = leasesOn(d, d.ibA) { counted = d.a.gm.peekRelayGroupInboxesPending() }
        assertEquals(0, counted, "the look took the ask off before counting (today's rule)")
        assertEquals(1, leases)
        assertEquals(0, d.w.groupRelay.queued(d.ibA))
    }
}

// ---------------------------------------------------------------------------
// The parser: `MessageManager.peekInboxesBatch` / `peekInboxRefCounts` read `"loud"` as an
// optional number 0 ≤ L ≤ pending; anything else is "not known" and never touches the count.
// ---------------------------------------------------------------------------

private class CannedPeekRelay(var batchBody: String = "", var singleBody: String = "") : RelayHttp {
    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        if (url.endsWith("/peek")) HttpResult(200, batchBody, true) else HttpResult(404, "{\"error\":\"request rejected\"}", false)
    override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        HttpResult(404, "{\"error\":\"request rejected\"}", false)
    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        if (url.endsWith("/peek")) HttpResult(200, singleBody, true) else HttpResult(404, "{\"error\":\"request rejected\"}", false)
}

class PeekLoudParserTest {
    private val cap = "R".repeat(43)
    private fun id(tag: Char) = "INBOXloud".padEnd(31, '0') + tag

    private fun batch(vararg items: String): Pair<Map<String, Int?>, Map<String, Int>> {
        val relay = CannedPeekRelay(batchBody = "{\"v\":1,\"results\":[" + items.joinToString(",") + "]}")
        val mgr = MessageManager(InMemoryVault(), "http://relay.test", relay)
        val refs = items.indices.map { MessageManager.PeekRef(id('a' + it), cap) }
        val o = assertIs<MessageManager.BatchPeekOutcome.Counts>(mgr.peekInboxesBatch(refs), "the batch answered")
        return o.byInboxId to o.loudByInboxId
    }

    @Test
    fun batch_readsAValidLoudCount_andKeepsThePendingCountWhateverTheLoudValue() {
        val (pending, loud) = batch(
            "{\"id\":\"${id('a')}\",\"pending\":3,\"loud\":1}",
            "{\"id\":\"${id('b')}\",\"pending\":2,\"loud\":3}",
            "{\"id\":\"${id('c')}\",\"pending\":2,\"loud\":-1}",
            "{\"id\":\"${id('d')}\",\"pending\":2,\"loud\":\"1\"}",
            "{\"id\":\"${id('e')}\",\"pending\":2}",
            "{\"id\":\"${id('f')}\",\"status\":404,\"loud\":0}",
            "{\"id\":\"${id('g')}\",\"pending\":0,\"loud\":0}",
            "{\"id\":\"${id('h')}\",\"pending\":4,\"loud\":4}",
            "{\"id\":\"${id('i')}\",\"pending\":4,\"loud\":1.0}",
        )
        assertEquals(mapOf(id('a') to 3, id('b') to 2, id('c') to 2, id('d') to 2, id('e') to 2, id('f') to null,
            id('g') to 0, id('h') to 4, id('i') to 4), pending, "every plain count unchanged; a status item still unknown")
        assertEquals(mapOf(id('a') to 1, id('g') to 0, id('h') to 4), loud, "only valid loud counts: 0 ≤ L ≤ pending, a number")
    }

    @Test
    fun batch_aMisorderedEcho_isUnknown_loudIncluded() {
        val (pending, loud) = batch("{\"id\":\"${id('z')}\",\"pending\":3,\"loud\":1}")
        assertEquals(mapOf(id('a') to null), pending)
        assertTrue(loud.isEmpty())
    }

    private fun single(body: String): MessageManager.PeekCounts? =
        MessageManager(InMemoryVault(), "http://relay.test", CannedPeekRelay(singleBody = body)).peekInboxRefCounts(id('a'), cap)

    @Test
    fun single_readsAValidLoudCount_andTheOldCallKeepsItsAnswer() {
        val mgr = MessageManager(InMemoryVault(), "http://relay.test", CannedPeekRelay(singleBody = "{\"pending\":5,\"loud\":2}"))
        assertEquals(5, mgr.peekInboxRef(id('a'), cap), "peekInboxRef: the plain count, as before")
        val c = assertNotNull(single("{\"pending\":5,\"loud\":2}"))
        assertEquals(5, c.pending); assertEquals(2, c.loud)
        assertEquals(0, single("{\"pending\":0,\"loud\":0}")?.loud)
    }

    @Test
    fun single_aMalformedLoud_isNotKnown_andAMissingPendingIsNull() {
        for (b in listOf("{\"pending\":2}", "{\"pending\":2,\"loud\":3}", "{\"pending\":2,\"loud\":-1}",
            "{\"pending\":2,\"loud\":\"1\"}", "{\"pending\":2,\"loud\":0.5}", "{\"pending\":2,\"loud\":null}")) {
            val c = assertNotNull(single(b), b)
            assertEquals(2, c.pending, b)
            assertNull(c.loud, b)
        }
        assertNull(single("{\"loud\":1}"), "no pending: unknown, as peekInboxRef answers")
    }

    /** Review of 7cb6f088: `loud` is a JSON integer (`0` or `[1-9][0-9]*`) or not known at all. */
    @Test
    fun aLoudThatIsNotAJsonInteger_isNotKnown_onTheSingleAndTheBatchPath() {
        val bad = listOf("+0", "00", "01", "-0", "1e0", "+1", "0x1", "1.", "--1", "١")
        for (t in bad) {
            val c = assertNotNull(single("{\"pending\":2,\"loud\":$t}"), t)
            assertEquals(2, c.pending, t)
            assertNull(c.loud, "single: $t")
        }
        val items = bad.mapIndexed { k, t -> "{\"id\":\"${id('a' + k)}\",\"pending\":2,\"loud\":$t}" }
        val (pending, loud) = batch(*items.toTypedArray())
        assertEquals(bad.size, pending.values.count { it == 2 }, "every plain count unchanged")
        assertTrue(loud.isEmpty(), "batch: none of $bad is a loud count, got $loud")
        // JSON whitespace around the number is not part of the token: still the integer 1 / 0.
        assertEquals(1, single("{\"pending\":2,\"loud\": 1}")?.loud, "whitespace after the colon")
        assertEquals(1, single("{\"pending\":2,\"loud\":1 }")?.loud, "whitespace before the brace")
        assertEquals(0, single("{\"pending\":2,\"loud\":0}")?.loud)
        assertEquals(mapOf(id('a') to 1, id('b') to 0, id('c') to 2),
            batch("{\"id\":\"${id('a')}\",\"pending\":2,\"loud\": 1}", "{\"id\":\"${id('b')}\",\"pending\":2,\"loud\":0}",
                "{\"id\":\"${id('c')}\",\"pending\":2,\"loud\":2}").second)
    }
}
