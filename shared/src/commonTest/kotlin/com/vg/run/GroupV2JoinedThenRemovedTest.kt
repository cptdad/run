package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Found on a phone (2026-11-29): a contact accepted an invite (join posted), closed the
// app; the admin committed a roster with her, then one without her. She opened the app
// having never held a roster (version 0). Her slot was freed after her join, her inbox
// still exists (contract 2.1: a freed slot leaves the inbox unbound but alive): that is a
// removal (REMOVED), not a lapsed reservation (NEEDS_INVITE).
// ---------------------------------------------------------------------------

class GroupV2JoinedThenRemovedTest {

    @Test
    fun joinedThenRemovedBeforeTheFirstRoster_isRemoved() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(c))
        a.mgr.invite(gid, a.contactOf(b)); w.deliver()
        // B accepts (join + announce) and closes the app before any roster lists it.
        assertTrue(b.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING))
        assertEquals(GroupV2StatusKind.JOINING, b.mgr.groupStatus(gid).kind)
        // The admin takes the join into a roster, then removes B.
        w.deliver()
        val bSlot = a.mgr.memberNames(gid).single { it.name == "B" }.slot
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, bSlot))
        b.kill()
        b.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.REMOVED, b.mgr.groupStatus(gid).kind)
        // The inbox is kept (it still exists at the relay; the user's delete or a new invite takes it).
        assertNotNull(b.mgr.deliveryInboxes().singleOrNull { it.groupId == gid })
        // A sweep later (the re-check repeats the join while the reservation could exist) keeps it REMOVED.
        b.mgr.sweepAll()
        assertEquals(GroupV2StatusKind.REMOVED, b.mgr.groupStatus(gid).kind)
    }

    @Test
    fun aReservationWithdrawnBeforeTheJoin_staysNeedsANewInvite_andTheOrphanInboxIsDeletedLater() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(c))
        a.mgr.invite(gid, a.contactOf(b)); w.deliver()
        // The admin withdraws the invite before B accepts: B never joined.
        assertEquals(GroupV2OpResult.OK, a.mgr.withdrawInvite(gid, a.contactOf(b)))
        b.mgr.acceptInvite(gid)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, b.mgr.groupStatus(gid).kind)
        val ib = b.mgr.deliveryInboxes().single { it.groupId == gid }.inboxId
        // The write-ahead obligation: once the reservation cannot exist any more the minted inbox goes.
        w.now += GroupV2Manager.RESERVATION_MS + 1
        b.mgr.resumePending()
        assertEquals(-1, w.relay.queued(ib), "the orphan inbox was deleted at the relay")
        assertTrue(b.mgr.deliveryInboxes().none { it.groupId == gid })
    }
}
