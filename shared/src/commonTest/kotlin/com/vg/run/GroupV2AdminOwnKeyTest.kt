package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The admin's own member key (contract revision 8, 9.3): renewed by a roster sealed
// with its pending key (a hand-off record to its own slot), and the renewal button.
// Ported from GroupV2WrapSecretTest when the wrap secrets went (Rún 3.0 slice 2):
// the mechanism survives in format-8 groups, whose chains replace the wrap secret.
// ---------------------------------------------------------------------------

private fun GroupV2Phone.rec(gid: String): GroupV2State =
    GroupV2Store.decodeState(gid, vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

private fun GroupV2Phone.key(gid: String): ByteArray = rec(gid).ownPub

private fun GroupV2Phone.slot(gid: String): Int = rec(gid).ownSlot

/** A screen drain that keeps the events. */
private fun GroupV2Phone.drainAll(gid: String): Pair<List<String>, List<GroupV2Event>> {
    val texts = ArrayList<String>()
    val events = ArrayList<GroupV2Event>()
    repeat(20) {
        val p = mgr.drainPending(gid)
        for (m in p.result.messages) {
            texts.add(m.text)
            received.getOrPut(gid) { HashMap() }[m.dedupeId] = m.text
        }
        events.addAll(p.result.events)
        p.commit()
        if (p.result.messages.isEmpty() && p.result.events.isEmpty()) return texts to events
    }
    return texts to events
}

private fun talk(gid: String, from: GroupV2Phone, text: String, to: List<GroupV2Phone>) {
    assertEquals(GroupV2SendStatus.DELIVERED, from.mgr.sendDetailed(gid, text).status, "send $text by ${from.name}")
    for (p in to) { p.drain(gid); assertTrue(text in p.texts(gid), "${p.name} got $text") }
}

/** The roster the relay holds for [gid] now. */
private fun GroupV2World.roster(gid: String): ByteArray = relay.state(gid)!!.roster!!

private class Three(val w: GroupV2World, val a: GroupV2Phone, val b: GroupV2Phone, val c: GroupV2Phone, val gid: String) {
    fun statusOf(p: GroupV2Phone): GroupV2MemberKeyStatus = a.mgr.keyRenewalStatus(gid)!!.members.single { it.slot == p.slot(gid) }
}

private fun three(seed: Int = 1): Three {
    val w = GroupV2World(seed)
    val (a, b, c) = w.phones("A", "B", "C")
    w.pair(b, c)
    val gid = w.formGroup(a, listOf(b, c))
    w.settleTags(gid)
    return Three(w, a, b, c, gid)
}

class GroupV2AdminOwnKeyTest {

    // ------------------------------------------------------ the admin's own key

    @Test
    fun theAdminsOwnKey_isRenewedByTheWeeklySweep_andNobodySeesAMemberChange() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val b = t.b; val c = t.c; val gid = t.gid
        b.drainAll(gid); c.drainAll(gid)
        val aOld = a.key(gid)
        val aOldPriv = a.rec(gid).ownPriv
        val aOldChain = a.rec(gid).v3!!.ownChain!!.copy()
        val v = a.rec(gid).version
        val names = b.names(gid)
        a.mgr.refresh(gid)
        assertContentEquals(aOld, a.key(gid), "not before the key is a week old")
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        a.mgr.refresh(gid)
        val ar = a.rec(gid)
        assertFalse(ar.ownPub.contentEquals(aOld), "the admin took its new key into use")
        assertNull(ar.pending)
        assertTrue(ar.retired.any { it.pub.contentEquals(aOld) })
        assertTrue(ar.isAdmin && ar.adminPin.contentEquals(ar.ownPub))
        assertEquals(ar.version, t.w.relay.state(gid)!!.version)
        assertTrue(ar.handoffs.any { it.fromSlot == it.toSlot && it.fromPub.contentEquals(aOld) && it.toPub.contentEquals(ar.ownPub) })
        // C follows WITHOUT having read the announcement; B reads it first. Neither sees a member change.
        c.mgr.refresh(gid)
        val (_, cEvents) = c.drainAll(gid)
        val (_, bEvents) = b.drainAll(gid)
        b.mgr.refresh(gid)
        val (_, bMore) = b.drainAll(gid)
        assertTrue((cEvents + bEvents + bMore).isEmpty(), "no notice: ${(cEvents + bEvents + bMore).map { it.kind }}")
        assertEquals(names, b.names(gid)); assertEquals(names - "B" + "B", b.names(gid))
        assertTrue("A" in c.names(gid), "the admin keeps its name on C")
        assertContentEquals(ar.ownPub, b.rec(gid).adminPin); assertContentEquals(ar.ownPub, c.rec(gid).adminPin)
        talk(gid, a, "from the new key", listOf(b, c))
        talk(gid, b, "to the new key", listOf(a, c))
        // A copy of the admin's phone from before opens nothing of the new version.
        val blob = t.w.roster(gid)
        val asCopy = GroupV2Crypto.acceptRosterV3(GroupV2Wire.groupIdBytes(gid)!!, blob, aOldPriv, aOld, ar.ownSlot, aOld, v, aOldChain)
        assertTrue(asCopy is GroupV2RosterResult.Rejected)
        // The members still answer the admin (the link went over to its new key).
        t.w.bus.clear()
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid)); t.w.deliver()
        a.mgr.refresh(gid); b.mgr.refresh(gid); c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(b).state)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(c).state)
        talk(gid, c, "all new", listOf(a, b))
        // Restart: everything was written.
        a.kill(); b.kill(); c.kill()
        talk(gid, a, "after restart", listOf(b, c))
    }

    @Test
    fun theAdminsOwnKey_waitsWhileAnInviteIsOpen() {
        if (!gv2Up()) return
        val t = three()
        val d = t.w.phone("D")
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000     // old enough for the button
        assertEquals(GroupV2OpResult.OK, t.a.mgr.invite(t.gid, t.a.contactOf(d)))
        t.w.bus.removeAll { it.to == "D" }                           // D never sees the invite
        val aOld = t.a.key(t.gid)
        t.a.mgr.renewMemberKeys(t.gid); t.w.deliver()
        t.a.mgr.refresh(t.gid)
        assertContentEquals(aOld, t.a.key(t.gid), "an invitee pinned this key")
        assertNull(t.a.rec(t.gid).pending, "nothing is prepared either")
        assertTrue(t.a.mgr.keyRenewalStatus(t.gid)!!.adminKeyNotCovered)
        assertEquals(GroupV2OpResult.OK, t.a.mgr.withdrawInvite(t.gid, t.a.contactOf(d)))
        assertFalse(t.a.mgr.keyRenewalStatus(t.gid)!!.adminKeyNotCovered)
        t.a.mgr.renewMemberKeys(t.gid)
        assertFalse(t.a.key(t.gid).contentEquals(aOld))
        t.b.mgr.refresh(t.gid); t.c.mgr.refresh(t.gid)
        talk(t.gid, t.a, "x", listOf(t.b, t.c))
    }

    @Test
    fun theAdminsOwnKeyAndAMembersKey_inOneRoster_everyoneKeepsEveryName() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val b = t.b; val c = t.c; val gid = t.gid
        b.drainAll(gid); c.drainAll(gid)
        val names = c.names(gid)
        // B's next key is received but not yet in a roster when the admin's own key falls due.
        a.mgr.renewMemberKeys(gid)
        val toC = t.w.bus.filter { it.to == "C" }; t.w.bus.removeAll(toC)
        t.w.deliver()
        c.drainAll(gid)                                              // C reads B's announcement while it is still queued (it lives a day)
        val aOld = a.key(gid); val bOld = b.key(gid)
        val v = a.rec(gid).version
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000
        a.mgr.renewMemberKeys(gid)                                   // the button: both at once
        assertEquals(v + 1, a.rec(gid).version, "one roster carries both")
        assertFalse(a.key(gid).contentEquals(aOld))
        t.w.bus.clear()
        b.mgr.refresh(gid); c.mgr.refresh(gid)
        assertFalse(b.key(gid).contentEquals(bOld), "B took its new key into use in the admin's own-key roster")
        val (_, bEvents) = b.drainAll(gid)
        val (_, cEvents) = c.drainAll(gid)
        assertTrue((bEvents + cEvents).isEmpty(), "no notice: ${(bEvents + cEvents).map { it.kind }}")
        assertEquals(names, c.names(gid))
        assertTrue("A" in b.names(gid) && "C" in b.names(gid))
        // B still answers the admin under its new key.
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000
        a.mgr.renewMemberKeys(gid); t.w.deliver()
        assertNotNull(a.rec(gid).keyReqs.single { it.contactId == t.w.contactId("A", "B") }.newPub)
        talk(gid, b, "both", listOf(a, c)); talk(gid, a, "ways", listOf(b, c))
    }

    @Test
    fun theAdminsOwnKeyRoster_whoseAnswerWasLost_isTakenIntoUseAfterARestart() {
        if (!gv2Up()) return
        val t = three()
        val aOld = t.a.key(t.gid)
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        t.a.mgr.refresh(t.gid)
        t.w.relay.faults = { null }
        assertContentEquals(aOld, t.a.key(t.gid), "not installed: the relay's answer never came")
        assertNotNull(t.a.rec(t.gid).pendingRoster)
        t.a.kill()
        t.a.mgr.resumePending(); t.a.mgr.refresh(t.gid)
        assertFalse(t.a.key(t.gid).contentEquals(aOld))
        assertNull(t.a.rec(t.gid).pendingRoster)
        assertTrue(t.a.rec(t.gid).isAdmin)
        t.b.mgr.refresh(t.gid); t.c.mgr.refresh(t.gid)
        talk(t.gid, t.b, "y", listOf(t.a, t.c))
    }

    /**
     * Review 2026-12-04 (HIGH): the relay took the own-key roster, the answer was lost, and before any
     * settle got an answer a DRAIN met the roster through a member's message. The swap then went in
     * without the written-ahead copy being dropped; that record was refused at the next start and the
     * admin had lost the group.
     */
    @Test
    fun theAdminsOwnKeyRoster_metByADrainBeforeThePutsAnswer_leavesARecordTheNextStartReads() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val aOld = a.key(gid)
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        a.mgr.refresh(gid)
        assertContentEquals(aOld, a.key(gid))
        assertEquals(GroupV2PendingRoster.PURPOSE_OWN_KEY, a.rec(gid).pendingRoster?.purpose)
        // B installs the roster the relay holds and posts under it; the admin's PUT still gets no answer.
        t.b.mgr.refresh(gid)
        assertEquals(GroupV2SendStatus.DELIVERED, t.b.mgr.sendDetailed(gid, "under the new version").status)
        val (texts, events) = a.drainAll(gid)
        assertEquals(listOf("under the new version"), texts)
        assertTrue(events.isEmpty(), "no notice on the admin's own phone: ${events.map { it.kind }}")
        assertFalse(a.key(gid).contentEquals(aOld), "the drain took the own-key roster into use")
        assertNull(a.rec(gid).pendingRoster, "the written-ahead copy went with the swap, in one commit")
        assertNull(a.rec(gid).pending)
        // The app ends here (Android: every trip to the background). The record reads at the next start.
        a.kill()
        t.w.relay.faults = { null }
        a.mgr.resumePending(); a.mgr.refresh(gid)
        assertTrue(a.rec(gid).isAdmin)
        assertNull(a.rec(gid).pendingRoster)
        t.c.mgr.refresh(gid)
        talk(gid, a, "still here", listOf(t.b, t.c)); talk(gid, t.c, "and heard", listOf(a, t.b))
    }

    @Test
    fun store_anOwnKeyRosterWithoutItsPendingKey_isDropped_notARefusedRecord() {
        if (!gv2Up()) return
        val t = three()
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        t.a.mgr.refresh(t.gid)
        val s = t.a.rec(t.gid)
        assertEquals(GroupV2PendingRoster.PURPOSE_OWN_KEY, s.pendingRoster?.purpose)
        // The record an earlier build of this revision could write: the roster without the key.
        s.pending = null
        val back = GroupV2Store.decodeState(t.gid, GroupV2Store.encodeState(s))
        assertNotNull(back, "the record still reads")
        assertNull(back.pendingRoster)
        assertEquals(s.version, back.version)
        assertContentEquals(s.ownPub, back.ownPub)
    }

    // -------------------------------------------------------------- outside review of 92a679c9

    @Test
    fun noInviteGoesOut_whileTheOwnKeyRosterIsOnItsWay_andTheInviteeJoinsAfterIt() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val d = t.w.phone("D")
        val aOld = a.key(gid)
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        a.mgr.refresh(gid)
        assertEquals(GroupV2PendingRoster.PURPOSE_OWN_KEY, a.rec(gid).pendingRoster?.purpose)
        // The relay holds the roster, the admin does not know: an invite now would name the old key.
        t.w.bus.clear()
        assertEquals(GroupV2OpResult.RETRY_LATER, a.mgr.invite(gid, a.contactOf(d)))
        assertTrue(a.rec(gid).invites.isEmpty())
        assertTrue(t.w.bus.none { it.to == "D" }, "nothing was sent to the invitee")
        // Once the roster is settled the invite names the new key, and the invitee can follow.
        t.w.relay.faults = { null }
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d)))
        assertFalse(a.key(gid).contentEquals(aOld))
        t.w.deliver()
        assertTrue(d.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING))
        t.w.deliver(); a.mgr.refresh(gid); t.w.deliver()
        d.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        talk(gid, a, "welcome", listOf(t.b, t.c, d)); talk(gid, d, "thanks", listOf(a, t.b, t.c))
    }

    @Test
    fun aButtonStartedOwnKeyRenewal_thatWasCutShort_isFinishedByTheNextOrdinaryRefresh() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val aOld = a.key(gid)
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000     // a day old: the button's threshold, not the sweep's
        // The announcement cannot be posted: the next key is made and kept, nothing else happens.
        t.w.relay.faults = { r -> if (r.op == "POST post") FakeFault.FAIL_BEFORE else null }
        a.mgr.renewMemberKeys(gid)
        t.w.relay.faults = { null }
        val pending = a.rec(gid).pending
        assertNotNull(pending, "the next key was made")
        assertContentEquals(aOld, a.key(gid))
        a.kill(); a.mgr.resumePending()
        // An ordinary refresh, days before the weekly threshold: the started renewal goes through,
        // with the SAME next key.
        t.w.now += 60L * 60 * 1000
        a.mgr.refresh(gid)
        assertContentEquals(pending.pub, a.key(gid))
        assertNull(a.rec(gid).pending)
        t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        talk(gid, a, "renewed", listOf(t.b, t.c))
    }

    @Test
    fun aClockThatWasSetBack_doesNotHoldTheOwnKeyRenewalBack() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val aOld = a.key(gid)
        // The group was made with the clock a year ahead; it is now right again.
        t.w.now -= 365L * 24 * 60 * 60 * 1000
        a.mgr.refresh(gid)
        assertContentEquals(aOld, a.key(gid))
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        a.mgr.refresh(gid)
        assertFalse(a.key(gid).contentEquals(aOld), "renewed a week after the clock was found wrong, not a year later")
    }

    // -------------------------------------------------------------- the button

    @Test
    fun theButton_saysPending_whileAReceivedKeyIsNotInARosterYet() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        // The members answer, but no roster can be written: their keys are here and wait.
        t.w.relay.faults = { if (it.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        a.mgr.renewMemberKeys(gid); t.w.deliver()
        t.w.bus.clear()
        // Pressed again: there is nothing to send, but the received keys are not in a roster.
        assertEquals(GroupV2OpResult.PENDING, a.mgr.renewMemberKeys(gid), "not 'already renewed' while a key waits for its roster")
        assertTrue(t.w.bus.none { it.kind == GroupV2Manager.KIND_RENEW_KEY }, "an answered request is not sent again")
        t.w.relay.faults = { null }
        a.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        assertEquals(GroupV2OpResult.ALREADY, a.mgr.renewMemberKeys(gid))
    }

    @Test
    fun theButton_leavesAMemberAloneThatWasRenewedLessThanADayAgo_andRenewsTheOwnKeyAfterADay() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid)); t.w.deliver()
        a.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        val aOld = a.key(gid)
        t.w.bus.clear()
        // Pressed again an hour later: nobody is asked, nobody goes back to "waiting".
        t.w.now += 60L * 60 * 1000
        assertEquals(GroupV2OpResult.ALREADY, a.mgr.renewMemberKeys(gid), "the answer says nobody was asked")
        assertTrue(t.w.bus.none { it.kind == GroupV2Manager.KIND_RENEW_KEY })
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
        assertContentEquals(aOld, a.key(gid), "the admin's own key is not a day old either")
        // A day after: everyone is asked again, and the admin's own key is renewed at once.
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid))
        assertEquals(setOf("B", "C"), t.w.bus.filter { it.kind == GroupV2Manager.KIND_RENEW_KEY }.map { it.to }.toSet())
        assertFalse(a.key(gid).contentEquals(aOld))
        // The members answer with a proof made against the admin key they still had pinned: it counts.
        t.w.deliver()
        a.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
        talk(gid, t.b, "z", listOf(a, t.c))
    }
}
