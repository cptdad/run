package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Security review 2026-11-26, delta pass on 2.0.1, the two fixes for 2.0.2:
//  D01: a member's forged blob whose clear version is above the relay's current
//       version must not stop every other member's drain (it is dropped and
//       acknowledged; the rest is read).
//  D02: leaving while the relay cannot be reached deletes the group from the
//       phone at once (name, members, keys, rows); only the relay half's
//       obligation (slot, member capability, inboxes) waits for the relay.
// ---------------------------------------------------------------------------

class GroupV2Audit202Test {

    private fun memberInbox(p: GroupV2Phone, gid: String): String =
        p.mgr.deliveryInboxes().first { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId

    private fun withVersion(blob: ByteArray, v: Int): ByteArray = blob.copyOf().also { d ->
        // "RG2M" | format | u32 version (big-endian) | ...
        d[5] = (v ushr 24).toByte(); d[6] = (v ushr 16).toByte(); d[7] = (v ushr 8).toByte(); d[8] = v.toByte()
    }

    @Test
    fun d01_forgedBlobAboveTheRelaysVersion_isDroppedAndAcknowledged_andLaterTextsAreRead() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        c.drain(gid)
        // B's post reaches C's inbox; its clear version is then set above the relay's (what a member
        // posting a forged body under the current X-Roster-Version gets fanned out).
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "carrier").status)
        val box = w.relay.inboxes.getValue(memberInbox(c, gid))
        val forged = box.blobs.last()
        forged.data = withVersion(forged.data, w.relay.state(gid)!!.version + 5)
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "after-1").status)
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "after-2").status)
        val got = c.drain(gid)
        assertEquals(setOf("after-1", "after-2"), got.toSet())
        assertFalse("carrier" in c.texts(gid))
        assertTrue(box.blobs.none { it.id == forged.id }, "the forged blob is acknowledged, not left at the head")
    }

    @Test
    fun d01_aNewerRosterTheRelayHas_isStillFetchedAndTheBlobRead() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c))
        c.drain(gid)
        // The admin adds D; C has not seen the new roster when D's first text arrives.
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid)); w.deliver()
        a.mgr.refresh(gid); d.mgr.refresh(gid)
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "under-the-new-roster").status)
        assertTrue("under-the-new-roster" in c.drain(gid))
    }

    @Test
    fun d02_leaveWhileTheRelayIsUnreachable_deletesTheGroupAtOnce_andTheSweepFinishesTheRelayHalf() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "hello").status)
        c.drain(gid)
        assertTrue(c.vault.getGroup(gid) != null)
        val cInbox = memberInbox(c, gid)
        // The leave call never reaches the relay.
        w.relay.faults = { if (it.op == "DELETE member") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        assertFalse(c.mgr.isV2(gid))
        assertNull(c.vault.getGroup(gid), "rows gone")
        assertTrue(c.mgr.leavingGroupIds().isEmpty())
        val left = c.vault.meta.keys.filter { it.contains(gid) }
        assertEquals(listOf(GroupV2MetaKeys.leaveKey(gid)), left, "only the relay half's obligation is left")
        val ob = GroupV2LeaveObligation.decode(c.vault.meta.getValue(GroupV2MetaKeys.leaveKey(gid)))!!
        assertEquals(GroupV2LeaveObligation.LEAVE, ob.kind)
        assertEquals(listOf(cInbox), ob.inboxes.map { it.first })
        // Still on the push surface until the relay half is done (an opt-out / move / wipe deregisters it).
        assertTrue(groupV2InboundInboxes(c.vault).any { it.inboxId == cInbox })
        // The slot is still bound at the relay: the others still list C.
        assertTrue(activeInbox(w, gid, cInbox))
        // A lock / relaunch later, with the relay back: the sweep frees the slot and drops the obligation.
        c.kill()
        w.relay.faults = { null }
        c.mgr.resumePending()
        assertTrue(c.vault.meta.keys.none { it.contains(gid) }, "nothing about the group is left")
        assertFalse(activeInbox(w, gid, cInbox))
        a.mgr.refresh(gid); b.mgr.refresh(gid)
        assertEquals(2, b.mgr.memberNames(gid).size)
    }

    @Test
    fun d02_aRecordLeftLeavingByAnOlderBuild_isDeletedAtTheNextResume_evenWithTheRelayDown() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // Killed right after the LEAVING mark (what a 2.0.1 phone with no relay answer kept).
        assertTrue(c.runKilledAt("leave.marked") { c.mgr.leave(gid) })
        assertTrue(gid in c.mgr.leavingGroupIds())
        // The next unlock deletes it with no relay at all (local only).
        w.relay.faults = { FakeFault.FAIL_BEFORE }
        val before = w.relay.requests
        c.mgr.unlock()
        assertEquals(before, w.relay.requests, "unlock makes no relay call")
        assertNull(c.vault.getGroup(gid))
        assertFalse(c.mgr.isV2(gid))
        w.relay.faults = { if (it.op == "DELETE member") FakeFault.FAIL_BEFORE else null }
        c.mgr.resumePending()
        assertEquals(listOf(GroupV2MetaKeys.leaveKey(gid)), c.vault.meta.keys.filter { it.contains(gid) })
        w.relay.faults = { null }
        c.mgr.sweepAll()
        assertTrue(c.vault.meta.keys.none { it.contains(gid) })
    }

    @Test
    fun d02_anAdminEndingTheGroupWhileTheRelayIsUnreachable_deletesItAtOnce_andTheSweepEndsItAtTheRelay() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        w.relay.faults = { if (it.op == "DELETE group") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.OK, a.mgr.dissolve(gid))
        assertFalse(a.mgr.isV2(gid))
        assertNull(a.vault.getGroup(gid))
        assertEquals(listOf(GroupV2MetaKeys.leaveKey(gid)), a.vault.meta.keys.filter { it.contains(gid) })
        assertEquals(GroupV2LeaveObligation.DISSOLVE, GroupV2LeaveObligation.decode(a.vault.meta.getValue(GroupV2MetaKeys.leaveKey(gid)))!!.kind)
        assertTrue(w.relay.groups.isNotEmpty(), "not ended at the relay yet")
        a.kill()
        w.relay.faults = { null }
        a.mgr.resumePending()
        assertTrue(w.relay.groups.isEmpty())
        assertTrue(a.vault.meta.keys.none { it.contains(gid) })
        b.mgr.refresh(gid)
        assertTrue(b.mgr.groupStatus(gid).kind in setOf(GroupV2StatusKind.REMOVED, GroupV2StatusKind.NEEDS_NEW_INVITE))
    }

    @Test
    fun d02_obligationCodec_roundTripsAndRejectsJunk() {
        val ob = GroupV2LeaveObligation(GroupV2LeaveObligation.DISSOLVE, listOf("c1", "c2", "c3"), listOf("i1" to "r1"))
        val back = GroupV2LeaveObligation.decode(ob.encode())!!
        assertEquals(ob.kind, back.kind); assertEquals(ob.args, back.args); assertEquals(ob.inboxes, back.inboxes)
        val none = GroupV2LeaveObligation.decode(GroupV2LeaveObligation(GroupV2LeaveObligation.LEAVE, listOf("-1", "m"), emptyList()).encode())!!
        assertTrue(none.inboxes.isEmpty())
        for (junk in listOf("", "X|0|0", "L|2|a", "L|0|1|i", "L|0|0|extra", "L|99|0")) assertNull(GroupV2LeaveObligation.decode(junk), junk)
    }

    @Test
    fun d02_anOwedObligationOfTheSameGroup_holdsBackAnAccept_andAnUndecodableOneIsDeletedAtFirstSight() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, d) = w.phones("A", "B", "D")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        // D still owes the relay half of an earlier membership, and the relay does not answer the leave.
        val owed = GroupV2LeaveObligation(GroupV2LeaveObligation.LEAVE, listOf("5", "L9MKlAwBsAZdVvEEBUDe11YpHEBZH2RSIeZKulEjUAQ"), emptyList()).encode()
        d.vault.meta[GroupV2MetaKeys.leaveKey(gid)] = owed
        w.relay.faults = { if (it.op == "DELETE member") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.RETRY_LATER, d.mgr.acceptInvite(gid))
        assertTrue(d.vault.meta.getValue(GroupV2MetaKeys.leaveKey(gid)).startsWith("$owed|e"), "kept (and stamped) inside its lifetime")
        // Build spec 11.6: one this build cannot read can never be run by it: it is deleted at first
        // sight (no relay call), so it does not hold the accept back.
        d.vault.meta[GroupV2MetaKeys.leaveKey(gid)] = "junk"
        w.relay.faults = { null }
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid))
        assertNull(d.vault.meta[GroupV2MetaKeys.leaveKey(gid)])
    }

    private fun activeInbox(w: GroupV2World, gid: String, inbox: String): Boolean =
        w.relay.state(gid)?.slots?.any { it.state == "ACTIVE" && it.inboxId == inbox } == true
}
