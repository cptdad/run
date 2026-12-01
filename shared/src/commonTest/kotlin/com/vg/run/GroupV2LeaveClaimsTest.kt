package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// What the leave confirmation says, checked for a RELAY group:
//  (a) "Anything you sent that the others have not read yet may never be shown to
//      them": a member posts, then leaves (or is removed) before the others poll.
//  (b) "Rún keeps a private note of this group's ID and who its admin was": what the
//      vault holds about the group after a leave (and after a removal).
// ---------------------------------------------------------------------------

class GroupV2LeaveClaimsTest {

    private fun keysNaming(p: GroupV2Phone, gid: String) = p.vault.meta.keys.filter { it.contains(gid) }

    @Test
    fun a_postsSentBeforeALeaveOrARemoval_areStillShownToTheOthers_whenTheyReadWithinADay() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // B posts twice, then leaves before anyone reads; the admin re-rosters without B.
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "b-one").status)
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "b-two").status)
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        a.mgr.refresh(gid)
        // C refreshes first, so it already holds the roster without B when it reads.
        c.mgr.refresh(gid)
        assertEquals(setOf("A", "C"), c.names(gid))
        c.drain(gid); a.drain(gid)
        for (p in listOf(a, c)) assertTrue(p.texts(gid).containsAll(listOf("b-one", "b-two")), "${p.name} still shows B's posts")
        // A removal: C posts, the admin removes C before B2 (a new member) reads.
        val d = w.phone("D")
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid)); w.deliver(); w.settle(gid)
        assertEquals(GroupV2SendStatus.DELIVERED, c.mgr.sendDetailed(gid, "c-before-removal").status)
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, c.mgr.memberNames(gid).first { it.isSelf }.slot))
        d.mgr.refresh(gid)
        d.drain(gid); a.drain(gid)
        assertTrue("c-before-removal" in d.texts(gid))
        assertTrue("c-before-removal" in a.texts(gid))
    }

    @Test
    fun departedSender_keepsTheNameAndMemberIdOfTheVersionItSentUnder() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        // Contract 6.2: D names B and C because they are D's contacts (their tags told D so).
        w.pair(d, b); w.pair(d, c)
        val gid = w.formGroup(a, listOf(b, c, d))
        val idB = a.mgr.memberNames(gid).single { it.name == "B" }.memberId
        val idC = a.mgr.memberNames(gid).single { it.name == "C" }.memberId
        // B posts and leaves (its leaving notice goes too); C posts and is removed.
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "from-b").status)
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        assertEquals(GroupV2SendStatus.DELIVERED, c.mgr.sendDetailed(gid, "from-c").status)
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, c.mgr.memberNames(gid).first { it.isSelf }.slot))
        a.mgr.refresh(gid)
        // D moves past both rosters before it reads.
        d.mgr.refresh(gid)
        assertEquals(setOf("A", "D"), d.names(gid))
        val p = d.mgr.drainPending(gid)
        val byText = p.result.messages.associateBy { it.text }
        assertEquals("B", byText.getValue("from-b").senderAlias)
        assertEquals(idB, byText.getValue("from-b").senderKey)
        assertEquals("C", byText.getValue("from-c").senderAlias)
        assertEquals(idC, byText.getValue("from-c").senderKey)
        val leaving = p.result.events.single { it.kind == GroupV2EventKind.LEAVING_NOTICE }
        assertEquals("B", leaving.name)
        assertEquals(idB, leaving.memberId)
        p.commit()
        // A lock in between: the names come from the vault, not from RAM.
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "after").status)
        d.kill()
        assertEquals(listOf("after"), d.drain(gid))
    }

    @Test
    fun departedSender_nameSurvivesALockBeforeTheRead() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        w.pair(c, b)
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "from-b").status)
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        a.mgr.refresh(gid); c.mgr.refresh(gid)
        c.mgr.scrubInMemory(); c.kill()
        val m = c.mgr.drainPending(gid).result.messages.single { it.text == "from-b" }
        assertEquals("B", m.senderAlias)
    }

    @Test
    fun a_butAPostNobodyReadsWithin24Hours_isGone() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "late").status)
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        w.now += 86_400_000L + 1
        a.mgr.refresh(gid); c.mgr.refresh(gid)
        c.drain(gid)
        assertTrue("late" !in c.texts(gid), "the relay's 24 h lifetime of a group post (contract 2.8)")
    }

    @Test
    fun b_afterALeave_theVaultHoldsNothingAboutTheGroup_afterARemovalTheRecordStays() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        assertTrue(keysNaming(b, gid).isEmpty(), "no record, invite, tombstone or admin note: ${keysNaming(b, gid).size}")
        assertTrue(b.vault.meta.keys.none { it.startsWith(GroupAdminTombstone.PREFIX) })
        assertNull(b.vault.getGroup(gid))
        assertTrue(b.vault.getGroupMembers(gid).isEmpty())
        // Nothing relay-group is left (contract 6.1: no "last nickname" singleton any more).
        assertTrue(b.vault.meta.keys.filter { isGroupV2MetaKey(it) }.isEmpty())
        // A member that was REMOVED (not left) keeps its record until it deletes the group: group id,
        // members, the admin's public key, its own keys (no name of anyone).
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, c.mgr.memberNames(gid).first { it.isSelf }.slot))
        c.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.groupStatus(gid).kind)
        assertNotNull(c.vault.meta[GroupV2MetaKeys.stateKey(gid)])
        assertTrue(c.mgr.memberNames(gid).any { it.isAdmin && it.name == "A" })
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        assertTrue(keysNaming(c, gid).isEmpty())
    }
}
