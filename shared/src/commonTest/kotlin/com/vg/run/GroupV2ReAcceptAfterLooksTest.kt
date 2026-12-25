package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Device run 2026-12-23 (three phones, group suite phase 5c): a member removed while its app ran
// opened the group again and again (screen drains and unread looks of a group it is out of); then
// the admin role moved to the other member, who invited it again. Every Join tap on the invitation
// came back at once with the dialog still there, and nothing reached the relay (no inbox delete,
// no join). One lease answer of those looks that never arrived (a Tor hiccup) is enough: the
// re-accept then refused for LEASE_UNKNOWN_MS (61 minutes) and answered DRAIN_FIRST, which the
// screens read as "open the conversation and read first" although no read could end that wait.
// Now: RETRY_LATER for LEASE_EVICT_GUARD_MS (the relay's default 60 s lease plus margin), then
// the accept's own look at the old inbox decides: a message the expired lease hid is visible
// again and answers DRAIN_FIRST (read first), never deleted unread.
// ---------------------------------------------------------------------------

private val JOINED = setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING)

class GroupV2ReAcceptAfterLooksTest {

    private fun slot(of: GroupV2Phone, by: GroupV2Phone, gid: String): Int =
        by.mgr.memberNames(gid).single { !it.isSelf && it.name == of.name }.slot

    private fun GroupV2Phone.memberInbox(gid: String): String =
        mgr.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId

    /**
     * The phone's sequence up to the Join tap. [unreadBeforeRemoval]: a text C never read before
     * it was removed. [lostLeaseAnswer]: one of C's screen drains of the removed group loses its
     * lease answer (the relay leased, the phone never heard). Returns (world, C, group id, C's old inbox).
     */
    private fun removedLookedAndInvitedByTheNewAdmin(
        unreadBeforeRemoval: Boolean,
        lostLeaseAnswer: Boolean,
        commitLooks: Boolean = !unreadBeforeRemoval,
        dropAt: Int = 2,
    ): Triple<GroupV2World, GroupV2Phone, Pair<String, String>> {
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        if (unreadBeforeRemoval) assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "unread before the removal").status)
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slot(c, a, gid)))
        w.settle(gid)
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.refresh(gid).kind)
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "after the removal").status)
        b.drain(gid)
        val oldInbox = c.memberInbox(gid)
        // C's user opens the removed group again and again (a screen drain each time, and the
        // list's unread look); the third look's lease answer is lost on the way.
        var dropped = 0
        repeat(6) { i ->
            if (lostLeaseAnswer && i == dropAt) w.relay.faults = { if (it.op == "GET lease" && dropped++ == 0) FakeFault.DROP_RESPONSE else null }
            c.drain(gid, commit = commitLooks)
            w.relay.faults = { null }
            c.mgr.absorbSilent(gid)
            w.now += 10_000
        }
        if (lostLeaseAnswer) assertTrue(dropped >= 1, "the lease answer was lost once")
        // The role moves to B; B invites C again.
        assertEquals(GroupV2OpResult.OK, a.handOff(gid, slot(b, a, gid)))
        w.settle(gid)
        assertEquals(GroupV2OpResult.OK, b.mgr.invite(gid, b.contactOf(c)))
        w.deliver()
        assertTrue(c.mgr.pendingInvites().single().replacesExisting)
        return Triple(w, c, gid to oldInbox)
    }

    @Test
    fun aLostLeaseAnswerOfTheRemovedGroupsLook_holdsTheReAccept_asTryLater_neverAsReadFirst() {
        if (!gv2Up()) return
        val (w, c, ids) = removedLookedAndInvitedByTheNewAdmin(unreadBeforeRemoval = false, lostLeaseAnswer = true)
        val (gid, oldInbox) = ids
        // The Join tap: refused, and the answer must not send the user to the conversation.
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.acceptInvite(gid), "a lease of ours may hide blobs: wait, there is nothing to read")
        assertEquals(GroupInviteAcceptOutcome.TRY_LATER, inviteAcceptOutcomeOf(GroupV2OpResult.RETRY_LATER))
        assertTrue(w.relay.inboxes.containsKey(oldInbox), "the old inbox is kept while blobs may hide")
        assertTrue(c.mgr.pendingInvites().any { it.groupId == gid }, "the invitation stays")
        // The lost answer came 40 s before the tap; 20 s later (60 s after it) the hold still runs,
        // whatever the conversation shows.
        w.now += 20_000
        assertTrue(c.drain(gid).isEmpty())
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.acceptInvite(gid), "within LEASE_EVICT_GUARD_MS of the lost answer")
        assertTrue(w.relay.inboxes.containsKey(oldInbox))
        // Past the hold (70 s, not 61 minutes), the same Join goes through.
        w.now += 20_000
        assertTrue(c.mgr.acceptInvite(gid) in JOINED)
        assertTrue(!w.relay.inboxes.containsKey(oldInbox), "the old inbox goes with the re-accept")
    }

    @Test
    fun aMessageHiddenByTheLostLease_isReadFirstAfterTheHold_thenTheJoinGoesThrough_nothingLost() {
        if (!gv2Up()) return
        // The very first look loses its lease answer: the relay leased the unread text, the phone
        // never saw it, and every later look in the next 50 s is served without it.
        val (w, c, ids) = removedLookedAndInvitedByTheNewAdmin(unreadBeforeRemoval = true, lostLeaseAnswer = true, commitLooks = true, dropAt = 0)
        val (gid, oldInbox) = ids
        assertTrue("unread before the removal" !in c.texts(gid), "the looks never saw it")
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.acceptInvite(gid), "inside the hold")
        assertTrue(w.relay.inboxes.containsKey(oldInbox))
        // 70 s after the lost answer: the relay's lease is over, the accept's own look sees the text.
        w.now += GroupV2Manager.LEASE_EVICT_GUARD_MS
        assertEquals(GroupV2OpResult.DRAIN_FIRST, c.mgr.acceptInvite(gid), "read first, never deleted unread")
        assertEquals(GroupInviteAcceptOutcome.READ_FIRST, inviteAcceptOutcomeOf(GroupV2OpResult.DRAIN_FIRST))
        assertTrue(w.relay.inboxes.containsKey(oldInbox))
        assertTrue(c.mgr.pendingInvites().any { it.groupId == gid }, "the invitation stays")
        // The user reads it in the conversation the screens open; then Join works.
        c.drain(gid)
        assertTrue("unread before the removal" in c.texts(gid), "nothing lost")
        assertTrue(c.mgr.acceptInvite(gid) in JOINED)
    }

    @Test
    fun withoutALostAnswer_theSameSequence_joinsAtOnce() {
        if (!gv2Up()) return
        val (w, c, ids) = removedLookedAndInvitedByTheNewAdmin(unreadBeforeRemoval = false, lostLeaseAnswer = false)
        assertTrue(c.mgr.acceptInvite(ids.first) in JOINED)
        assertTrue(!w.relay.inboxes.containsKey(ids.second))
    }

    @Test
    fun aMessageStillWaitingInTheOldInbox_isReadFirst_thenTheJoinGoesThrough() {
        if (!gv2Up()) return
        // The looks never commit here (the screen was left before the text was shown), so the
        // text the removed identity can still open waits in its old inbox.
        val (w, c, ids) = removedLookedAndInvitedByTheNewAdmin(unreadBeforeRemoval = true, lostLeaseAnswer = false)
        val (gid, oldInbox) = ids
        w.now += GroupV2Manager.LEASE_EVICT_GUARD_MS + 1
        assertEquals(GroupV2OpResult.DRAIN_FIRST, c.mgr.acceptInvite(gid))
        assertEquals(GroupInviteAcceptOutcome.READ_FIRST, inviteAcceptOutcomeOf(GroupV2OpResult.DRAIN_FIRST))
        assertTrue(w.relay.inboxes.containsKey(oldInbox), "never deleted unread")
        assertTrue(c.mgr.pendingInvites().any { it.groupId == gid }, "the invitation stays")
        // The screens open the conversation: the text is shown (and this time committed), then Join works.
        c.drain(gid)
        assertTrue("unread before the removal" in c.texts(gid))
        assertEquals(0, w.relay.queued(oldInbox), "read and acknowledged")
        assertTrue(c.mgr.acceptInvite(gid) in JOINED)
    }
}
