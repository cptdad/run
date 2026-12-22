package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// G-01 (review of 2.0.14): a removal that is still under way. The screens stop
// listing the member at once (S-M3), but until a roster without the member is
// installed the held roster still wraps for it. The admin's phone knows of the
// intent, so it seals nothing under that roster: the text waits, and goes out
// only to the members who stay. Bytes sealed before the removal and cut off by
// a kill are never posted at all (message content is never persisted,
// 2026-12-09: no bytes are kept to post). Against the fake group relay.
// ---------------------------------------------------------------------------

class GroupV2PendingRemovalSendTest {

    private fun state(p: GroupV2Phone, gid: String): GroupV2State =
        GroupV2Store.decodeState(gid, p.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

    private fun slotOf(p: GroupV2Phone, gid: String) = p.mgr.memberNames(gid).first { it.isSelf }.slot

    private fun posts(w: GroupV2World) = w.relay.log.count { it == "POST post" }

    @Test
    fun g01_noTextIsSealedForAMemberWhoseRemovalIsUnderWay() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val cSlot = slotOf(c, gid)
        // The removal's roster PUT gets no answer: the admin is told it is under way.
        w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.removeMember(gid, cSlot))
        assertTrue(a.mgr.memberNames(gid).none { it.slot == cSlot }, "the screens no longer list C")
        assertEquals(1, state(a, gid).removals.size)

        // The roster still cannot be committed. The admin's text is NOT sent: nothing is sealed
        // or posted under the roster that still lists C.
        val before = posts(w)
        val markBefore = state(a, gid).undelivered
        assertEquals(GroupV2SendStatus.RETRY_LATER, a.mgr.sendDetailed(gid, "not-for-c").status)
        assertEquals(before, posts(w), "no post left the admin's phone")
        assertEquals(markBefore, state(a, gid).undelivered, "no send was even marked as in flight")
        c.drain(gid); b.drain(gid)
        assertFalse("not-for-c" in c.texts(gid))
        assertFalse("not-for-c" in b.texts(gid))
        assertEquals(1, state(a, gid).removals.size, "the intent is still open")

        // The relay answers again: the send itself finishes the removal first, then seals for
        // the members who stay.
        w.relay.faults = { null }
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "after").status)
        assertTrue(state(a, gid).removals.isEmpty(), "a roster without C is installed")
        b.drain(gid); c.mgr.refresh(gid); c.drain(gid)
        assertTrue("after" in b.texts(gid))
        assertFalse("after" in c.texts(gid))
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.groupStatus(gid).kind)
    }

    @Test
    fun g01_aSendCutOffBeforeItsPost_isNeverPosted_andCountedOnce() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val cSlot = slotOf(c, gid)
        // The admin sealed a text under the roster with C and died before posting it. Only the
        // in-flight mark is on disk (no bytes): it already counts as "may not have been delivered".
        assertTrue(a.runKilledAt("send.sealed") { a.mgr.sendDetailed(gid, "sealed-with-c") })
        assertEquals(1, state(a, gid).undelivered)
        // Then the removal, whose roster PUT gets no answer.
        w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.removeMember(gid, cSlot))

        // No path posts it: there is nothing to post.
        val before = posts(w)
        a.mgr.unlock(); a.mgr.refresh(gid); a.mgr.sweepAll(); a.mgr.resumePending()
        assertEquals(before, posts(w), "the text sealed for C was not posted")
        c.drain(gid)
        assertFalse("sealed-with-c" in c.texts(gid))

        // Nor once the roster without C is installed: still one count, never posted.
        w.relay.faults = { null }
        a.mgr.sweepAll()
        w.settle(gid)
        assertTrue(state(a, gid).removals.isEmpty())
        a.mgr.refresh(gid); a.mgr.resumePending()
        assertEquals(1, state(a, gid).undelivered, "one 'may not have been delivered'")
        b.drain(gid); c.mgr.refresh(gid); c.drain(gid)
        assertFalse("sealed-with-c" in b.texts(gid))
        assertFalse("sealed-with-c" in c.texts(gid))
    }

    @Test
    fun g01_aMemberBeingRemovedIsListedAsSuchUntilTheRosterIsInstalled() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val cSlot = slotOf(c, gid)
        assertTrue(a.mgr.membersBeingRemoved(gid).isEmpty())
        w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.removeMember(gid, cSlot))
        assertEquals(listOf(cSlot), a.mgr.membersBeingRemoved(gid).map { it.slot })
        assertTrue(a.mgr.memberNames(gid).none { it.slot == cSlot })
        assertTrue(a.mgr.membersBeingRemoved(gid).none { it.isSelf })
        // Only the admin holds removals.
        assertTrue(b.mgr.membersBeingRemoved(gid).isEmpty())
        assertTrue(c.mgr.membersBeingRemoved(gid).isEmpty())

        w.relay.faults = { null }
        a.mgr.sweepAll()
        w.settle(gid)
        assertTrue(state(a, gid).removals.isEmpty())
        assertTrue(a.mgr.membersBeingRemoved(gid).isEmpty())
        assertTrue(b.mgr.membersBeingRemoved(gid).isEmpty())
    }

    // K-03 (re-review of 2.0.15): the post's own retry belongs to the session that started the
    // send. The first attempt gets no answer and the phone locks meanwhile: no second attempt.
    @Test
    fun k03_aPostThatGotNoAnswerIsNotRepeatedAfterTheSessionEnded() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val before = posts(w)
        w.relay.faults = { r ->
            if (r.op == "POST post") { a.mgr.scrubInMemory(); FakeFault.FAIL_BEFORE } else null
        }
        assertEquals(GroupV2SendStatus.RETRY_LATER, a.mgr.sendDetailed(gid, "locked-mid-post").status)
        assertEquals(before + 1, posts(w), "one attempt only: the session ended during it")

        // The same failure in a session that stays open is tried again (the retry itself is kept).
        w.relay.faults = { null }
        a.mgr.unlock()
        val mid = posts(w)
        var failed = 0
        w.relay.faults = { r -> if (r.op == "POST post" && failed++ == 0) FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "open-session").status)
        assertEquals(mid + 2, posts(w))
    }

    // K-03: sealed but not yet on the wire when the phone locks: not even the first post starts.
    @Test
    fun k03_aSealedTextIsNotPostedOnceTheSessionEnded() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val before = posts(w)
        a.mgr.checkpoint = { if (it == "send.sealed") a.mgr.scrubInMemory() }
        assertEquals(GroupV2SendStatus.RETRY_LATER, a.mgr.sendDetailed(gid, "locked-before-post").status)
        assertEquals(before, posts(w), "nothing was on the wire when the session ended")
    }
}
