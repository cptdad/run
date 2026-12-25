package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The façade's four-way answer for a Join tap: joined (or under way), read first, try later,
 * failed. Every refusal is told apart from a join, so no screen can take one for "nothing happened".
 */
class GroupInviteAcceptOutcomeTest {

    @Test
    fun theMapping() {
        for (r in GroupV2OpResult.entries) {
            val want = when (r) {
                GroupV2OpResult.OK, GroupV2OpResult.PENDING, GroupV2OpResult.ALREADY -> GroupInviteAcceptOutcome.JOINED
                GroupV2OpResult.DRAIN_FIRST -> GroupInviteAcceptOutcome.READ_FIRST
                GroupV2OpResult.RETRY_LATER -> GroupInviteAcceptOutcome.TRY_LATER
                else -> GroupInviteAcceptOutcome.FAILED
            }
            assertEquals(want, inviteAcceptOutcomeOf(r), r.name)
        }
    }

    /** Through the façade on three phones: a removed member's lost lease answer, then the new admin's invitation. */
    @Test
    fun throughTheFacade_aLostLeaseAnswerIsTryLater_andAWaitingTextIsReadFirst() {
        if (!(aeadUp() && x25519Up())) return
        for (lost in listOf(true, false)) {
            val w = HookWorld()
            val a = w.phone("A"); val b = w.phone("B"); val c = w.phone("C")
            w.pair(a, b); w.pair(a, c); w.pair(b, c)
            w.exchange(a, b); w.exchange(a, c); w.exchange(b, c)
            val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b), a.cid(c)))!!
            b.gm.pollAllControls(); c.gm.pollAllControls()
            assertEquals(GroupInviteAcceptOutcome.JOINED, b.gm.acceptRelayGroupInviteOutcome(gid, b.cid(a)))
            assertTrue(c.gm.acceptRelayGroupInvite(gid, c.cid(a)), "the Boolean wrapper still answers a join")
            w.settle(gid)
            a.poll(gid); b.poll(gid); c.poll(gid)
            // Without a lost answer: a text C never reads before the removal.
            if (!lost) assertEquals(2, a.gm.sendGroupMessage(gid, "unread before the removal").delivered)
            assertTrue(a.gm.removeMember(gid, a.memberId(gid, "C")))
            assertEquals(GroupV2StatusKind.REMOVED, c.gm.refreshRelayGroup(gid).kind)
            if (lost) {
                var n = 0
                w.groupRelay.faults = { if (it.op == "GET lease" && n++ == 0) FakeFault.DROP_RESPONSE else null }
                c.poll(gid)
                w.groupRelay.faults = { null }
            }
            assertTrue(a.handOff(gid, "B"))
            w.settle(gid)
            assertTrue(b.gm.addMember(gid, b.cid(c)))
            c.gm.pollAllControls()
            val inv = c.gm.pendingInvites().single { it.groupId == gid }
            val first = c.gm.acceptRelayGroupInviteOutcome(gid, inv.inviterContactId)
            if (lost) {
                assertEquals(GroupInviteAcceptOutcome.TRY_LATER, first)
            } else {
                assertEquals(GroupInviteAcceptOutcome.READ_FIRST, first)
                assertTrue(c.gm.pendingInvites().any { it.groupId == gid }, "the invitation stays")
                assertEquals(listOf("unread before the removal"), c.texts(gid))
                assertEquals(GroupInviteAcceptOutcome.JOINED, c.gm.acceptRelayGroupInviteOutcome(gid, inv.inviterContactId))
            }
        }
    }
}
