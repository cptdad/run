package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Format-8 groups (Rún 3.0): fixes from the second independent read of the
// group code, driven through GroupV2Manager against the fake relay.
//  * the 30-day absence rule and the clock (a jump ahead, an admin away for a
//    month, a clock that steps back) and the silent reader's sign of life;
//  * the hand-off: an acknowledged one lapses after 7 days with its roster,
//    a start ahead of the clock, a successor whose clock steps back, a leave
//    while it is open, a removed successor;
//  * leaving a removed group with no answer to the inbox delete.
// Only API that existed before these fixes is used here, so the same file run
// against the earlier code shows each test failing.
// ---------------------------------------------------------------------------

private const val DAY = 24L * 60 * 60 * 1000
private const val HOUR = 60L * 60 * 1000

private fun GroupV2Phone.ownInbox(gid: String): GroupV2Inbox =
    mgr.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }

class GroupV3ClockAndHandoffFixesTest {

    private fun rec(p: GroupV2Phone, gid: String): GroupV2State =
        (GroupV2Store(p.vault).readGroup(gid) as GroupV2Read.Present).state

    private fun recOrNull(p: GroupV2Phone, gid: String): GroupV2State? =
        (GroupV2Store(p.vault).readGroup(gid) as? GroupV2Read.Present)?.state

    private fun slot(p: GroupV2Phone, gid: String) = rec(p, gid).ownSlot

    /** [p] still holds its seat in the admin's roster (by slot: a key renewal changes the key there). */
    private fun isMember(admin: GroupV2Phone, gid: String, p: GroupV2Phone): Boolean {
        val s = slot(p, gid)
        return rec(admin, gid).members.any { it.slot == s }
    }

    /** The admin's app runs for [ms]: a sweep and an unread look every 12 hours (never a day apart). */
    private fun adminRuns(w: GroupV2World, a: GroupV2Phone, gid: String, ms: Long, also: () -> Unit = {}) {
        var left = ms
        while (left > 0) {
            val step = minOf(12 * HOUR, left)
            w.now += step
            left -= step
            also()
            a.mgr.sweepAll()
            a.mgr.absorbSilent(gid)
            w.deliver()
        }
    }

    // ------------------------------------------------------------ A: the absence rule and the clock

    @Test
    fun aClockJump31DaysAhead_removesNobody_andATrulySilentMemberGoesOnlyAfterTheGrace() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        // C is truly silent from here: its app never runs (nothing reaches it, it posts nothing).
        w.dropControl = { it.to == "C" }
        a.mgr.refresh(gid)
        // The admin's clock jumps 31 days ahead: every deadline has passed.
        w.now += 31 * DAY
        a.mgr.refresh(gid)
        assertTrue(rec(a, gid).removals.isEmpty(), "nobody removed by the jump")
        assertTrue(isMember(a, gid, b) && isMember(a, gid, c))
        // B's app runs (it installs the admin's renewal and posts its sign of life); C's never does.
        b.mgr.sweepAll()
        // Inside the grace nobody goes.
        adminRuns(w, a, gid, GroupV3Absence.GRACE_MS - HOUR)
        assertTrue(isMember(a, gid, b) && isMember(a, gid, c), "nobody removed inside the grace")
        // After it the silent member goes; B, whose sign of life the admin received, stays.
        adminRuns(w, a, gid, 2 * HOUR)
        w.settle(gid)
        assertTrue(isMember(a, gid, b), "B kept")
        assertFalse(isMember(a, gid, c), "C removed after the grace")
    }

    @Test
    fun anAdminBackAfter31RealDays_removesNobodyAtOnce_andKeepsMembersWhosePostsWaitInItsInbox() {
        if (!gv2Up()) return
        val w = GroupV2World()
        w.relay.defaultTtlMs = 7 * DAY // longer than the fake relay's one day: a post waits for the admin's return
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        a.mgr.refresh(gid)
        // The admin's app does not run for 31 days; B and C post now and then (the posts wait in A's inbox).
        repeat(4) { i ->
            w.now += 7 * DAY
            assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "b$i").status)
            assertEquals(GroupV2SendStatus.DELIVERED, c.mgr.sendDetailed(gid, "c$i").status)
        }
        w.now += 3 * DAY
        a.mgr.refresh(gid)
        assertTrue(rec(a, gid).removals.isEmpty(), "nobody removed on the return")
        assertTrue(isMember(a, gid, b) && isMember(a, gid, c))
        // From here no pairwise control reaches a member (no key answer keeps anyone). B's app runs once
        // and posts under the new version; C's never runs again. A never opens the group: only the
        // unread look (and the one before a removal) reads what waits in its inbox.
        w.dropControl = { it.to != "A" }
        b.mgr.sweepAll()
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "b-back").status)
        adminRuns(w, a, gid, GroupV3Absence.GRACE_MS + HOUR)
        w.settle(gid)
        assertTrue(isMember(a, gid, b), "B kept by its posts waiting in A's inbox")
        // C's last post went under the version A replaced on its return; a superseded version counts
        // from when it was superseded, so that waiting post keeps C for 30 days from then.
        assertTrue(isMember(a, gid, c), "C kept by its post waiting in A's inbox")
        a.drain(gid)
        // (b3 / c3 went under the version superseded more than 48 h ago: its keys are erased by now.)
        assertTrue("b-back" in a.texts(gid), "the post the look counted is still shown (it takes no shown message)")
    }

    @Test
    fun aClockBehindTheLastCheck_removesNobodyInThatCheck() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        a.mgr.refresh(gid)
        w.now -= 10 * DAY
        // C's deadline (as a clock that was right put it) has passed by this clock too.
        val st = rec(a, gid)
        st.v3!!.absence.first { it.slot == slot(c, gid) }.until = w.now - 1
        GroupV2Store(a.vault).putGroup(st)
        a.kill()
        a.mgr.refresh(gid)
        assertTrue(rec(a, gid).removals.isEmpty() && isMember(a, gid, c), "no removal while the clock is behind")
        // The next ordinary check removes C (it showed no sign of life).
        w.now += 60_000L
        a.mgr.refresh(gid); w.settle(gid)
        assertFalse(isMember(a, gid, c), "removed by the next check")
        assertTrue(isMember(a, gid, b))
    }

    // ------------------------------------------------------------ B: the silent reader

    @Test
    fun aSilentReader_isNotRemoved_andItsSignOfLifeIsInvisibleToTheOthers() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        for (p in listOf(a, b, c)) p.drain(gid)
        // C can never be asked for a key (as a member the admin has no contact for, e.g. after a
        // hand-off): no pairwise control reaches it. Its app runs now and then; it never writes.
        w.dropControl = { it.to == "C" }
        val loud = w.relay.loudPostsApplied
        val bInbox = b.ownInbox(gid)
        // 40 days: the admin's app runs throughout (and renews weekly); B and C only read, now and then.
        var shownToB = 0
        adminRuns(w, a, gid, 40 * DAY) {
            if ((w.now / (12 * HOUR)) % 4 == 0L) {
                b.mgr.sweepAll(); c.mgr.sweepAll()
                // What B's screens would see: no dot from C's posts, and no bubble. (Events of the key
                // renewals, a leave and a join where no announcement was read, are not about this.)
                b.mgr.absorbSilent(gid)?.let { shownToB += it.showable }
                val d = b.mgr.drainPending(gid)
                shownToB += d.result.messages.size
                shownToB += d.result.events.count { it.kind != GroupV2EventKind.MEMBER_GONE && it.kind != GroupV2EventKind.MEMBER_JOINED }
                d.commit()
            }
        }
        w.settle(gid)
        assertTrue(isMember(a, gid, b), "B kept")
        assertTrue(isMember(a, gid, c), "C, a silent reader, kept")
        assertEquals(loud, w.relay.loudPostsApplied, "every sign of life went with X-No-Push (no banner)")
        assertEquals(0, shownToB, "B never saw anything of them")
        assertEquals(0, w.relay.queued(bInbox.inboxId), "nothing left for B's screen")
        assertTrue(b.texts(gid).isEmpty(), "no bubble")
    }

    // ------------------------------------------------------------ C: the hand-off lapses, acknowledged or not

    @Test
    fun anAcknowledgedHandoff_whoseUploadFailsForSevenDays_lapses_andItsRosterIsNeverUploaded() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        w.relay.faults = { if (it.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        val held = rec(a, gid)
        assertTrue(held.v3!!.handoff!!.acked, "acknowledged")
        assertEquals(GroupV2PendingRoster.PURPOSE_HANDOFF, held.pendingRoster?.purpose, "its roster written ahead")
        assertNotNull(rec(b, gid).v3!!.handedIn)
        w.now += 6 * DAY
        a.mgr.refresh(gid)
        assertNotNull(rec(a, gid).v3!!.handoff, "still open inside the 7 days")
        w.now += GroupV2Manager.HANDOFF_LIFE_MS - 6 * DAY
        a.mgr.resumePending()
        val after = rec(a, gid)
        assertNull(after.v3!!.handoff, "lapsed")
        assertNull(after.pendingRoster, "its roster dropped with it")
        assertTrue(after.isAdmin, "A stays admin")
        assertTrue(after.v3!!.renewDue, "every other member's key due, as after a cancel")
        // The relay works again: the hand-off roster never goes up, B never becomes admin.
        w.relay.faults = { null }
        a.mgr.refresh(gid); w.deliver(); w.settle(gid)
        assertTrue(rec(a, gid).isAdmin)
        assertFalse(rec(b, gid).isAdmin, "the lapsed hand-off roster was never uploaded")
    }

    @Test
    fun aHandoffStartedAheadOfTheClock_lapsesSevenDaysAfterItWasFirstSeen() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        val st = rec(a, gid)
        st.v3!!.handoff = GroupV3Handoff(rec(b, gid).ownPub, ByteArray(16) { 3 }, st.version + 1L, w.now + 365 * DAY, w.now + 365 * DAY, false)
        GroupV2Store(a.vault).putGroup(st)
        a.kill()
        a.mgr.refresh(gid); w.bus.clear()
        assertEquals(w.now, rec(a, gid).v3!!.handoff!!.startedAt, "brought back to now")
        w.now += GroupV2Manager.HANDOFF_LIFE_MS
        a.mgr.refresh(gid); w.bus.clear()
        assertNull(rec(a, gid).v3!!.handoff, "lapsed 7 days later")
        assertTrue(rec(a, gid).isAdmin)
    }

    @Test
    fun aSuccessorWhoseClockStepsBack_keepsItsHandedValues_andTheHandoffCompletes() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        val acks = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_ACK) { acks.add(m); true } else false }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        assertNotNull(rec(b, gid).v3!!.handedIn)
        w.now -= 2 * DAY
        b.mgr.refresh(gid)
        val kept = assertNotNull(rec(b, gid).v3!!.handedIn, "not erased by a clock that stepped back")
        assertEquals(w.now, kept.receivedAt, "its receipt brought back to now")
        w.dropControl = { false }
        a.mgr.onControl(acks[0].fromContact, gid, acks[0].kind, acks[0].body)
        w.settle(gid)
        assertTrue(rec(b, gid).isAdmin)
        assertEquals("format=8;role=admin;chain=1;members=3", b.mgr.debugV3GroupState(gid), "taken over WITH the values")
        assertEquals(GroupV2OpResult.OK, b.mgr.renewNow(gid)); w.settle(gid)
        assertEquals(3, rec(b, gid).members.size, "nobody shut out by the new admin")
    }

    // ------------------------------------------------------------ D: a leave during an open hand-off

    @Test
    fun aLeaveDuringAnAcknowledgedHandoff_cancelsIt_andTheGroupMovesOn() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c, d))
        w.settleTags(gid)
        val acks = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_ACK) { acks.add(m); true } else false }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        w.dropControl = { false }
        // D leaves (its slot is freed at the relay) before the acknowledgement reaches A.
        assertEquals(GroupV2OpResult.OK, d.mgr.leave(gid))
        a.mgr.onControl(acks[0].fromContact, gid, acks[0].kind, acks[0].body)
        val st = rec(a, gid)
        assertNull(st.v3!!.handoff, "the hand-off roster met a freed slot: the hand-off is cancelled")
        assertNull(st.pendingRoster)
        assertTrue(st.isAdmin)
        // The ordinary refresh settles the membership; then the user can hand over again.
        w.settle(gid)
        assertEquals(3, rec(a, gid).members.size, "D gone from the roster")
        assertEquals(GroupV2OpResult.OK, a.handOff(gid, slot(b, gid)))
        w.settle(gid)
        assertTrue(rec(b, gid).isAdmin)
        assertFalse(rec(a, gid).isAdmin)
    }

    // ------------------------------------------------------------ E: a removed successor

    @Test
    fun aRemovedSuccessor_losesItsHandedValuesWhenTheirLifeIsOver_notBefore() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        w.dropControl = { m -> m.kind == GroupV2Manager.KIND_HANDOFF_ACK }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        w.dropControl = { false }
        assertNotNull(rec(b, gid).v3!!.handedIn)
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid))
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slot(b, gid)))
        b.mgr.refresh(gid)
        val r = rec(b, gid)
        assertTrue(r.status == GroupV2Status.REMOVED || r.status == GroupV2Status.NEEDS_INVITE, "B is out: ${r.status}")
        assertNotNull(r.v3!!.handedIn, "the status alone erases nothing (it can come back)")
        // Out of the group nothing else would ever erase them: the expiry runs at any status.
        w.now += GroupV2Manager.HANDED_IN_LIFE_MS - 60_000L
        b.kill(); b.mgr.unlock()
        assertNotNull(rec(b, gid).v3!!.handedIn, "still inside their life")
        w.now += 120_000L
        b.kill(); b.mgr.unlock()
        val after = rec(b, gid)
        assertTrue(after.status == GroupV2Status.REMOVED || after.status == GroupV2Status.NEEDS_INVITE, "B is still out: ${after.status}")
        assertNull(after.v3!!.handedIn, "erased at the unlock after their life, on a phone out of the group")
    }

    @Test
    fun aRelayThatForgetsItsGroupsForAWhile_doesNotCostTheSuccessorItsHandedValues() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        val acks = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_ACK) { acks.add(m); true } else false }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        assertNotNull(rec(b, gid).v3!!.handedIn)
        // The relay answers 404 on its group routes: the successor reports "removed" at once.
        w.relay.groupRoutesDown = true
        b.mgr.sweepAll()
        assertEquals(GroupV2StatusKind.REMOVED, b.mgr.groupStatus(gid).kind)
        assertNotNull(rec(b, gid).v3!!.handedIn, "kept through a status the relay alone set")
        // The relay knows its groups again; the hand-over goes on and finds the values.
        w.relay.groupRoutesDown = false
        b.mgr.sweepAll()
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        w.dropControl = { false }
        a.mgr.onControl(acks[0].fromContact, gid, acks[0].kind, acks[0].body)
        w.settle(gid)
        assertTrue(rec(b, gid).isAdmin)
        assertEquals("format=8;role=admin;chain=1;members=3", b.mgr.debugV3GroupState(gid), "taken over WITH the values")
        assertEquals(GroupV2OpResult.OK, b.mgr.renewNow(gid)); w.settle(gid)
        assertEquals(3, rec(b, gid).members.size, "nobody shut out by the new admin")
    }

    // ------------------------------------------------------------ G: leaving a removed group

    @Test
    fun leavingARemovedGroup_whoseInboxDeleteFails_queuesItForTheRelayDelete() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slot(c, gid)))
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.refresh(gid).kind)
        val inbox = c.ownInbox(gid)
        w.relay.faults = { if (it.op == "DELETE inbox") FakeFault.FAIL_BEFORE else null }
        // The queue write fails first: nothing is deleted, the group stays.
        c.vault.transactional = true
        c.vault.failPuts = 1
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.leave(gid))
        assertNotNull(recOrNull(c, gid), "kept")
        assertNull(c.vault.meta[RelayPurgeQueue.key(inbox.inboxId)])
        // Then it goes through: the record is erased and the inbox is queued with its read capability.
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        assertNull(recOrNull(c, gid), "erased")
        val entry = assertNotNull(c.vault.meta[RelayPurgeQueue.key(inbox.inboxId)], "queued for the relay delete")
        assertEquals(inbox.readCap, entry.substringAfter('|'))
        assertEquals(w.now + RelayPurgeQueue.LIFETIME_MS, entry.substringBefore('|').toLong())
        assertTrue(w.relay.inboxes.containsKey(inbox.inboxId), "the relay still holds it: the queue owes the delete")
    }

    @Test
    fun leavingARemovedGroup_whoseInboxDeleteSucceeds_queuesNothing() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slot(c, gid)))
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.refresh(gid).kind)
        val inbox = c.ownInbox(gid)
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        assertFalse(w.relay.inboxes.containsKey(inbox.inboxId))
        assertTrue(c.vault.meta.keys.none { it.startsWith(RelayPurgeQueue.PREFIX) })
    }

    @Test
    fun reAcceptingARemovedGroup_whoseOldInboxDeleteFails_queuesTheOldInbox() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slot(c, gid)))
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.refresh(gid).kind)
        val old = c.ownInbox(gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c)))
        w.deliver()
        w.relay.faults = { if (it.op == "DELETE inbox") FakeFault.FAIL_BEFORE else null }
        assertTrue(c.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING))
        w.relay.faults = { null }
        assertTrue(c.ownInbox(gid).inboxId != old.inboxId, "a new identity")
        assertEquals(old.readCap, c.vault.meta[RelayPurgeQueue.key(old.inboxId)]?.substringAfter('|'), "the old inbox queued")
    }
}
