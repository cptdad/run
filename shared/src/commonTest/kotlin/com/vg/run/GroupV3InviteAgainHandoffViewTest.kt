package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Rún 3.0 group info: what the admin's screen reads for "invite again" (spec 4 rule 6) and
// for an open hand-off (spec 13.6), driven through GroupV2Manager against the fake relay.
// ---------------------------------------------------------------------------

class GroupV3InviteAgainHandoffViewTest {

    private fun rec(p: GroupV2Phone, gid: String): GroupV2State =
        (GroupV2Store(p.vault).readGroup(gid) as GroupV2Read.Present).state

    private fun threeGroup(w: GroupV2World): Pair<String, List<GroupV2Phone>> {
        val (a, b, c) = w.phones("A", "B", "C")
        return w.formGroup(a, listOf(b, c)) to listOf(a, b, c)
    }

    /** The admin's table loses C's chain, and the next roster leaves C out. */
    private fun leaveOutC(w: GroupV2World, gid: String, a: GroupV2Phone, c: GroupV2Phone) {
        val st = rec(a, gid)
        val cPub = rec(c, gid).ownPub
        assertTrue(st.v3!!.table!!.forget(cPub))
        GroupV2Store(a.vault).putGroup(st)
        a.kill()
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
        w.settle(gid)
        assertTrue(rec(a, gid).members.none { it.pub.contentEquals(cPub) }, "C left out")
    }

    @Test
    fun aMemberLeftOutOfTheWraps_isListedToInviteAgain_onlyOnTheAdmin() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, b, c) = all
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty(), "nobody before")
        leaveOutC(w, gid, a, c)
        val again = a.mgr.membersToInviteAgain(gid)
        assertEquals(listOf(a.contactOf(c)), again.map { it.contactId }, "C, by its contact on the admin")
        assertFalse(again.single().isAdmin || again.single().isSelf)
        // Kept across a restart (it is in the group record).
        a.kill()
        assertEquals(listOf(a.contactOf(c)), a.mgr.membersToInviteAgain(gid).map { it.contactId })
        // Never on a member's phone.
        assertTrue(b.mgr.membersToInviteAgain(gid).isEmpty())
    }

    @Test
    fun inviteAgain_isAnOrdinaryInvite_andClearsTheMark() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, _, c) = all
        leaveOutC(w, gid, a, c)
        val r = a.mgr.invite(gid, a.contactOf(c))
        assertTrue(r == GroupV2OpResult.OK || r == GroupV2OpResult.PENDING, "invite again: $r")
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty(), "the invite replaces the mark")
        assertTrue(a.contactOf(c) in a.mgr.invitedContacts(gid), "listed as invited instead")
    }

    @Test
    fun aMemberWithoutAContactOnTheAdmin_isNotListed() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, _, c) = all
        leaveOutC(w, gid, a, c)
        w.unpair(a, c)
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty(), "no 1:1 channel: nothing to invite over")
    }

    @Test
    fun anOpenHandoff_isExposedToTheOutgoingAdmin_untilCancelled() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, b, c) = all
        w.settleTags(gid)
        assertNull(a.mgr.adminHandoffPending(gid))
        w.dropControl = { m -> m.kind == GroupV2Manager.KIND_HANDOFF_ACK }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, rec(b, gid).ownSlot))
        w.deliver()
        val pending = assertNotNull(a.mgr.adminHandoffPending(gid), "pending on the outgoing admin")
        assertEquals(a.contactOf(b), pending.contactId)
        assertEquals(groupV2MemberId(rec(b, gid).ownPub), pending.memberId)
        assertNull(b.mgr.adminHandoffPending(gid), "nothing on the successor")
        assertNull(c.mgr.adminHandoffPending(gid))
        // Frozen: the UI's rule matches what the shared layer refuses.
        assertTrue(groupMembershipFrozen(isAdmin = true, handoffPending = true))
        assertEquals(GroupV2OpResult.RETRY_LATER, a.mgr.removeMember(gid, rec(c, gid).ownSlot))
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid))
        assertNull(a.mgr.adminHandoffPending(gid), "cleared by the cancel")
        assertTrue(rec(a, gid).isAdmin)
    }

    @Test
    fun theUiRules() {
        assertFalse(groupMembershipFrozen(isAdmin = false, handoffPending = true))
        assertFalse(groupMembershipFrozen(isAdmin = true, handoffPending = false))
        assertFalse(v3FirstUnlockProgressShown(running = false, runningForMs = 60_000))
        assertFalse("no flash on a quick run", v3FirstUnlockProgressShown(running = true, runningForMs = 999))
        assertTrue(v3FirstUnlockProgressShown(running = true, runningForMs = V3_FIRST_UNLOCK_PROGRESS_DELAY_MS))
        assertEquals(GroupHandoffStatusLine.HIDDEN, groupHandoffStatusLine(isAdmin = true, handoffOpen = false, successorKnown = false))
        assertEquals(GroupHandoffStatusLine.HIDDEN, groupHandoffStatusLine(isAdmin = false, handoffOpen = true, successorKnown = true))
        assertEquals(GroupHandoffStatusLine.NAMED, groupHandoffStatusLine(isAdmin = true, handoffOpen = true, successorKnown = true))
        assertEquals(GroupHandoffStatusLine.NEUTRAL, groupHandoffStatusLine(isAdmin = true, handoffOpen = true, successorKnown = false))
    }

    @Test
    fun inviteAgain_endToEnd_theShutOutMemberComesBackWithANewKeyAndChain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, b, c) = all
        val oldPub = rec(c, gid).ownPub.copyOf()
        val oldChain = rec(c, gid).v3!!.ownChain!!
        leaveOutC(w, gid, a, c)
        assertEquals(listOf(a.contactOf(c)), a.mgr.membersToInviteAgain(gid).map { it.contactId }, "marked on A")
        // C still holds its old record; it meets the roster it cannot open.
        c.mgr.refresh(gid)
        val cStatus = c.mgr.groupStatus(gid)
        assertTrue(cStatus.shutOut || cStatus.kind == GroupV2StatusKind.REMOVED || cStatus.kind == GroupV2StatusKind.NEEDS_NEW_INVITE,
            "C shows the shut-out (or removed) state, was ${cStatus.kind} shutOut=${cStatus.shutOut}")
        // A presses "invite again" (an ordinary invite to C's contact).
        val r = a.mgr.invite(gid, a.contactOf(c))
        assertTrue(r == GroupV2OpResult.OK || r == GroupV2OpResult.PENDING, "invite again: $r")
        w.deliver()
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty(), "the mark is cleared on A")
        // C sees the invite card (held back while it still thinks it is a member).
        c.mgr.refresh(gid)
        val cards = c.mgr.pendingInvites().filter { it.groupId == gid }
        assertEquals(1, cards.size, "C sees the invite card; C status ${c.mgr.groupStatus(gid).kind} shutOut=${c.mgr.groupStatus(gid).shutOut}")
        val acc = c.mgr.acceptInvite(gid)
        assertTrue(acc == GroupV2OpResult.OK || acc == GroupV2OpResult.PENDING, "C accepts: $acc")
        w.deliver()
        w.settle(gid)
        val cRec = rec(c, gid)
        assertEquals(GroupV2Status.ACTIVE, cRec.status, "C is a member again")
        assertFalse(cRec.ownPub.contentEquals(oldPub), "C's member key is NEW")
        assertTrue(rec(a, gid).members.any { it.pub.contentEquals(cRec.ownPub) }, "A's roster lists C's new key")
        assertTrue(rec(a, gid).members.none { it.pub.contentEquals(oldPub) }, "never the shut-out key")
        assertFalse(cRec.v3!!.ownChain!!.isFor(oldPub), "C's chain is for the new key")
        assertFalse(cRec.v3!!.ownChain!!.sameAs(oldChain), "C's chain is new")
        assertFalse(c.mgr.groupStatus(gid).shutOut, "C no longer shut out")
        assertFalse(a.mgr.memberKeyUsableForTest(gid, oldPub), "the old shut-out key stays refused as a member key")
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty())
        // C reads and sends.
        for (from in listOf(a, b, c)) {
            val text = "back-${from.name}"
            assertEquals(GroupV2SendStatus.DELIVERED, from.mgr.sendDetailed(gid, text).status, "send by ${from.name}")
            for (p in all - from) { p.drain(gid); assertTrue(text in p.texts(gid), "${p.name} got $text") }
        }
    }

    @Test
    fun aMemberRemovedOnPurpose_isNeverListedToInviteAgain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, _, c) = all
        val cPub = rec(c, gid).ownPub.copyOf()
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, rec(c, gid).ownSlot))
        w.settle(gid)
        assertTrue(rec(a, gid).members.none { it.pub.contentEquals(cPub) }, "C removed")
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty())
        assertTrue(rec(a, gid).lost.isEmpty(), "no mark in the record")
    }

    @Test
    fun aMemberRemovedOnPurposeWithoutAUsableChain_isNeverListedToInviteAgain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, b, c) = all
        val st = rec(a, gid)
        val cPub = rec(c, gid).ownPub.copyOf()
        assertTrue(st.v3!!.table!!.forget(cPub))
        GroupV2Store(a.vault).putGroup(st)
        a.kill()
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, rec(c, gid).ownSlot))
        w.settle(gid)
        assertTrue(rec(a, gid).members.none { it.pub.contentEquals(cPub) }, "C removed")
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty())
        assertTrue(rec(a, gid).lost.isEmpty(), "no mark in the record")
        // A later roster (renewal) does not bring the mark either.
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
        w.settle(gid)
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty())
        assertTrue(rec(a, gid).members.any { it.pub.contentEquals(rec(b, gid).ownPub) })
    }

    @Test
    fun aMemberThatLeft_isNeverListedToInviteAgain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, _, c) = all
        val cPub = rec(c, gid).ownPub.copyOf()
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        w.deliver()
        w.settle(gid)
        assertTrue(rec(a, gid).members.none { it.pub.contentEquals(cPub) }, "C gone from A's roster")
        assertTrue(a.mgr.membersToInviteAgain(gid).isEmpty())
        assertTrue(rec(a, gid).lost.isEmpty(), "no mark in the record")
    }

    @Test
    fun anOpenHandoffWhoseSuccessorIsNotListed_isStillExposed_andCancellable() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = threeGroup(w)
        val (a, _, c) = all
        assertFalse(a.mgr.adminHandoffOpen(gid))
        // A hand-off record naming a key the roster no longer lists (the successor gone).
        val st = rec(a, gid)
        st.v3!!.handoff = GroupV3Handoff(ByteArray(GroupV2Wire.PUB_BYTES) { 9 }, ByteArray(GroupV3HandoffValues.NONCE_BYTES) { 1 }, st.version + 1L, w.now, 0L, false)
        GroupV2Store(a.vault).putGroup(st)
        a.kill()
        assertTrue(a.mgr.adminHandoffOpen(gid), "open")
        assertNull(a.mgr.adminHandoffPending(gid), "no successor to name")
        assertEquals(GroupHandoffStatusLine.NEUTRAL, groupHandoffStatusLine(true, a.mgr.adminHandoffOpen(gid), a.mgr.adminHandoffPending(gid) != null))
        assertEquals(GroupV2OpResult.RETRY_LATER, a.mgr.removeMember(gid, rec(c, gid).ownSlot), "still frozen")
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid), "the cancel applies")
        assertFalse(a.mgr.adminHandoffOpen(gid))
    }

    private fun assertFalse(message: String, actual: Boolean) = assertFalse(actual, message)
}
