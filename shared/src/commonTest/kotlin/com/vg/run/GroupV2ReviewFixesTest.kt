package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The findings of docs/review-relay-groups-2026-11-28.md (sections 1 and 3), one
// test per fix, against the fake group relay. Each test failed on the code as
// reviewed and passes with the fix (see section 4 of the review).
// ---------------------------------------------------------------------------

class GroupV2ReviewFixesTest {

    private fun talk(gid: String, from: GroupV2Phone, text: String, to: List<GroupV2Phone>) {
        assertEquals(GroupV2SendStatus.DELIVERED, from.mgr.sendDetailed(gid, text).status, "send $text by ${from.name}")
        for (p in to) { p.drain(gid); assertTrue(text in p.texts(gid), "${p.name} got $text") }
    }

    private fun slotOf(p: GroupV2Phone, gid: String) = p.mgr.memberNames(gid).first { it.isSelf }.slot

    private fun state(p: GroupV2Phone, gid: String): GroupV2State =
        GroupV2Store.decodeState(gid, p.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

    // ------------------------------------------------------------------ S-H1

    @Test
    fun sH1_relayAnswers404OnGroupRoutesForAWhile_everyGroupComesBack_andARealRemovalStillLands() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c))
        talk(gid, a, "before", listOf(b, c))
        // D is invited before the outage and accepts during it.
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d)))
        w.deliver()

        w.relay.groupRoutesDown = true
        // B wrote a post ahead and died before posting it.
        assertTrue(b.runKilledAt("send.sealed") { b.mgr.sendDetailed(gid, "queued") })
        d.mgr.acceptInvite(gid)
        for (p in listOf(a, b, c, d)) p.mgr.sweepAll()
        // The phones report what the relay says, at once (the screens show it) …
        for (p in listOf(a, b, c)) assertEquals(GroupV2StatusKind.REMOVED, p.mgr.groupStatus(gid).kind, p.name)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, d.mgr.groupStatus(gid).kind)
        // … but nothing irreversible happened on that 404 alone.
        assertEquals(1, state(b, gid).pendingPosts.size, "the written-ahead post is kept")
        val dInbox = d.mgr.deliveryInboxes().single().inboxId
        assertTrue(w.relay.inboxes.containsKey(dInbox), "the joiner's minted inbox is not deleted")
        for (p in listOf(a, b, c)) assertTrue(w.relay.inboxes.containsKey(p.mgr.deliveryInboxes().single().inboxId), p.name)
        assertTrue(state(a, gid).isAdmin, "the admin keeps its capability")

        // The relay knows its groups again: the background sweep alone brings everyone back.
        w.relay.groupRoutesDown = false
        for (p in listOf(a, b, c, d)) p.mgr.sweepAll()
        w.deliver()
        w.settle(gid)
        for (p in listOf(a, b, c, d)) assertEquals(GroupV2StatusKind.OK, p.mgr.groupStatus(gid).kind, p.name)
        assertEquals(4, a.mgr.memberNames(gid).size, "D joined after the outage")
        for (p in listOf(a, c, d)) p.drain(gid)
        assertTrue("queued" in a.texts(gid) && "queued" in c.texts(gid), "the kept post went out")
        talk(gid, a, "after", listOf(b, c, d))
        talk(gid, d, "from-d", listOf(a, b, c))

        // A member that really was removed learns it on its next refresh and stays out.
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slotOf(c, gid)))
        c.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.groupStatus(gid).kind)
        w.now += 2 * 60 * 60 * 1000L
        c.mgr.sweepAll(); c.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.groupStatus(gid).kind)
        // … and can still delete it.
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        assertNull(c.vault.meta[GroupV2MetaKeys.stateKey(gid)])
    }

    // ------------------------------------------------------------------ S-H2

    private fun dropOnce(w: GroupV2World, kind: String) {
        var armed = true
        w.dropControl = { m -> if (armed && m.kind == kind) { armed = false; true } else false }
    }

    @Test
    fun sH2_lostInvite_isReSentBySweepOnTheBackOff_andAtOnceWhenTheAdminAddsAgain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        dropOnce(w, GroupV2Manager.KIND_INVITE)
        val gid = a.mgr.create("G", listOf(a.contactOf(b))).groupId!!
        w.deliver()
        assertEquals(1, w.controlsDropped)
        assertTrue(b.mgr.pendingInvites().isEmpty())
        a.mgr.sweepAll(); w.deliver()
        assertTrue(b.mgr.pendingInvites().isEmpty(), "not before the back-off")
        w.now += GroupV2Manager.RESEND_MIN_MS
        a.mgr.sweepAll(); w.deliver()
        assertEquals(listOf(gid), b.mgr.pendingInvites().map { it.groupId }, "re-sent by the sweep")
        // A repeat of a parked invite does not add a second card.
        w.now += GroupV2Manager.RESEND_MIN_MS
        a.mgr.sweepAll(); w.deliver()
        assertEquals(1, b.mgr.pendingInvites().size)
        // The admin adds C; that invite is lost too; adding C again sends it at once.
        dropOnce(w, GroupV2Manager.KIND_INVITE)
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c)))
        w.deliver()
        assertTrue(c.mgr.pendingInvites().isEmpty())
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c)))
        w.deliver()
        assertEquals(listOf(gid), c.mgr.pendingInvites().map { it.groupId })
        // Both join; nothing doubled.
        assertEquals(GroupV2OpResult.OK, b.mgr.acceptInvite(gid)); w.deliver()
        assertEquals(GroupV2OpResult.OK, c.mgr.acceptInvite(gid)); w.deliver()
        w.settle(gid)
        assertEquals(3, a.mgr.memberNames(gid).size)
        talk(gid, a, "all-three", listOf(b, c))
    }

    @Test
    fun sH2_lostJoin_isAnnouncedAgain_whileTheSlotReadsJoinedButNoRosterHasIt() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = a.mgr.create("G", listOf(a.contactOf(b))).groupId!!
        w.deliver()
        dropOnce(w, GroupV2Manager.KIND_JOIN)
        assertEquals(GroupV2OpResult.OK, b.mgr.acceptInvite(gid))
        w.deliver()
        assertEquals(1, w.controlsDropped)
        w.settle(gid)
        assertEquals(GroupV2StatusKind.JOINING, b.mgr.groupStatus(gid).kind, "stranded without the repeat")
        // A repeat of the invite B accepted (the admin re-sends while it waits) is no new invite.
        w.now += GroupV2Manager.RESEND_MIN_MS
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(b)))
        w.deliver()
        assertTrue(b.mgr.pendingInvites().isEmpty())
        assertTrue(b.vault.meta.keys.none { it.startsWith(GroupV2MetaKeys.INVITE_PREFIX) })
        // B's sweep announces again; the admin adds B.
        b.mgr.sweepAll(); w.deliver()
        w.settle(gid)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertEquals(2, a.mgr.memberNames(gid).size)
        talk(gid, b, "joined-at-last", listOf(a))
    }

    @Test
    fun sH2_lostDecline_theReSentInviteDoesNotPromptAgain_andTheDeclineGoesAgain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = a.mgr.create("G", listOf(a.contactOf(b))).groupId!!
        w.deliver()
        dropOnce(w, GroupV2Manager.KIND_DECLINE)
        assertEquals(GroupV2OpResult.OK, b.mgr.declineInvite(gid))
        w.deliver()
        assertEquals(1, w.controlsDropped)
        assertTrue(b.mgr.pendingInvites().isEmpty())
        w.now += GroupV2Manager.RESEND_MIN_MS
        a.mgr.sweepAll(); w.deliver()
        assertTrue(b.mgr.pendingInvites().isEmpty(), "a declined invite does not prompt again")
        w.deliver()
        // The repeated decline reached the admin: the reservation is withdrawn.
        assertTrue(state(a, gid).invites.isEmpty())
        assertEquals(0, w.relay.state(gid)!!.slots.count { it.state == "RESERVED" })
    }

    // ------------------------------------------------------------------ S-M6 / K-L3

    @Test
    fun sM6_unansweredInvite_doesNotBlockTheHandOff_norTheAdminsLeave() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        // C runs an app without relay groups: every invite to it vanishes.
        w.dropControl = { m -> m.kind == GroupV2Manager.KIND_INVITE && m.to == "C" }
        val gid = a.mgr.create("G", listOf(a.contactOf(b), a.contactOf(c))).groupId!!
        w.deliver()
        assertEquals(GroupV2OpResult.OK, b.mgr.acceptInvite(gid)); w.deliver()
        w.settle(gid)
        assertEquals(listOf(a.contactOf(c)), a.mgr.openInvites(gid))
        assertEquals(GroupV2OpResult.OK, a.mgr.transferAdmin(gid, slotOf(b, gid)))
        assertTrue(a.mgr.openInvites(gid).isEmpty())
        assertEquals(0, w.relay.state(gid)!!.slots.count { it.state == "RESERVED" }, "C's reservation is freed")
        b.mgr.refresh(gid)
        assertTrue(b.mgr.memberNames(gid).single { it.isSelf }.isAdmin)
        assertEquals(GroupV2OpResult.OK, a.mgr.leave(gid))
        b.mgr.refresh(gid)
        assertEquals(1, b.mgr.memberNames(gid).size)
    }

    @Test
    fun kL3_withdrawingAnAnsweredInvite_leavesARecordThatStillDecodes() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c))); w.deliver()
        // C's join arrives, but the roster that would add C does not get through.
        w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        c.mgr.acceptInvite(gid); w.deliver()
        w.relay.faults = { r -> if (r.op == "DELETE slot" || r.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2InviteRec.STAGE_REPORTED, state(a, gid).invites.single().stage)
        assertEquals(GroupV2OpResult.PENDING, a.mgr.withdrawInvite(gid, a.contactOf(c)))
        a.kill()
        val st = GroupV2Store.decodeState(gid, a.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)
        assertNotNull(st, "the written-ahead withdrawal must still decode")
        assertEquals(GroupV2InviteRec.STAGE_WITHDRAWING, st.invites.single().stage)
        w.relay.faults = { null }
        a.mgr.sweepAll()
        assertTrue(state(a, gid).invites.isEmpty())
        talk(gid, a, "still-fine", listOf(b))
    }

    @Test
    fun store_olderFormats_areNotRead_andAreLeftUntouched() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val key = GroupV2MetaKeys.stateKey(gid)
        // Contract 6.1: store formats 1 to 3 (the nickname layouts) are not read. Such a record
        // is treated like any record that does not decode: never "no group", never written over.
        for (fmt in 1..3) {
            val bytes = decodeBase64(a.vault.meta[key]!!)
            val current = bytes[4]
            bytes[4] = fmt.toByte()
            val old = encodeBase64(bytes)
            a.vault.meta[key] = old
            a.kill()
            assertNull(GroupV2Store.decodeState(gid, old), "format $fmt")
            assertTrue(a.mgr.isV2(gid), "an undecodable record still counts as a relay group")
            assertEquals(GroupV2StatusKind.UNKNOWN, a.mgr.groupStatus(gid).kind)
            a.mgr.sweepAll(); a.mgr.resumePending(); a.mgr.unlock()
            assertEquals(old, a.vault.meta[key], "format $fmt record left untouched")
            // Put the current record back for the next round.
            bytes[4] = current
            a.vault.meta[key] = encodeBase64(bytes)
            a.kill()
        }
        talk(gid, a, "current-format", listOf(b))
    }

    // ------------------------------------------------------------------ S-M3

    @Test
    fun sM3_removalReportedPending_survivesAConflictingLeave_andAKill() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c, d))
        val cSlot = slotOf(c, gid)
        // The removal's roster PUT gets no answer: the admin is told it is under way.
        w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.removeMember(gid, cSlot))
        assertTrue(a.mgr.memberNames(gid).none { it.slot == cSlot }, "the screens no longer list C")
        // B leaves before the next sweep (the resumed PUT will meet 409 "slot not joined"), and
        // the admin's app is killed in between (only the vault survives).
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        a.kill()
        w.relay.faults = { null }
        a.mgr.sweepAll()
        w.settle(gid)
        assertTrue(w.relay.state(gid)!!.slots[cSlot].state != "ACTIVE", "C's slot was freed by a committed roster")
        assertEquals(setOf("A", "D"), a.names(gid))
        assertTrue(state(a, gid).removals.isEmpty(), "the intent is done once a roster without C is installed")
        c.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.groupStatus(gid).kind)
        talk(gid, a, "without-c", listOf(d))
        c.drain(gid)
        assertFalse("without-c" in c.texts(gid))
    }

    // ------------------------------------------------------------------ K-L1 / K-L2

    private fun forgedInvite(p: GroupV2Phone, fromContact: String, gid: String) {
        val apk = encodeBase64Url(x25519GenerateKeypair().publicKey)
        val jt = encodeBase64Url(generateSecureRandom(32))
        assertTrue(p.mgr.onControl(fromContact, gid, GroupV2Manager.KIND_INVITE,
            "{\"v\":\"1\",\"name\":\"Fake\",\"slot\":\"9\",\"jt\":\"$jt\",\"as\":\"0\",\"apk\":\"$apk\",\"n\":\"2\"}"))
    }

    @Test
    fun kL1_acceptingTakesTheTappedInvite_aLaterForgedOneNeitherWinsNorErasesIt() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, m) = w.phones("A", "B", "M")
        val gid = a.mgr.create("G", listOf(a.contactOf(b))).groupId!!
        w.deliver()
        // M, a contact of B who learned the group id, sends a later invite with its own parameters.
        w.now += 1000
        forgedInvite(b, b.contactOf(m), gid)
        assertEquals(2, b.mgr.pendingInvites().size)
        // Without saying which card, the accept is ambiguous and refused; nothing changes.
        assertEquals(GroupV2OpResult.BAD_INPUT, b.mgr.acceptInvite(gid))
        assertEquals(2, b.mgr.pendingInvites().size)
        assertNull(b.vault.meta[GroupV2MetaKeys.stateKey(gid)])
        // The card the user tapped (A's) is the one accepted.
        assertEquals(GroupV2OpResult.OK, b.mgr.acceptInvite(gid, b.contactOf(a)))
        w.deliver(); w.settle(gid)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertEquals(2, a.mgr.memberNames(gid).size)
        talk(gid, a, "real-group", listOf(b))
        // A forged card accepted by mistake fails on its own and leaves the real invite in place.
        val (c) = w.phones("C")
        val gid2 = a.mgr.create("G2", listOf(a.contactOf(c))).groupId!!
        w.deliver()
        w.now += 1000
        forgedInvite(c, c.contactOf(m), gid2)
        c.mgr.acceptInvite(gid2, c.contactOf(m))
        w.deliver()
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, c.mgr.groupStatus(gid2).kind)
        assertEquals(listOf(c.contactOf(a)), c.mgr.pendingInvites().filter { it.groupId == gid2 }.map { it.inviterContactId },
            "the admin's real invite is still there")
    }

    @Test
    fun kL2_aRecordThatDoesNotDecode_isNeverOverwrittenByAnAccept() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = a.mgr.create("G", listOf(a.contactOf(b))).groupId!!
        w.deliver()
        val key = GroupV2MetaKeys.stateKey(gid)
        val garbage = encodeBase64("RG2G not a record".encodeToByteArray())
        b.vault.meta[key] = garbage
        val r = b.mgr.acceptInvite(gid, b.contactOf(a))
        assertTrue(r != GroupV2OpResult.OK && r != GroupV2OpResult.PENDING, "refused: $r")
        assertEquals(garbage, b.vault.meta[key], "the bytes are left as they were")
        assertEquals(1, b.mgr.pendingInvites().size, "the invite is kept")
    }

    // ------------------------------------------------------------------ S-M4

    private fun notDelivered(p: GroupV2Phone, gid: String, commit: Boolean): Int {
        val d = p.mgr.drainPending(gid)
        val n = d.result.events.count { it.kind == GroupV2EventKind.SEND_NOT_DELIVERED }
        if (commit) d.commit() else d.abandon()
        return n
    }

    @Test
    fun sM4_notDelivered_survivesSessionEndAndAnAbandonedDrain_andGoesOnceShown() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // B dies between sealing and posting; the member list changes before it comes back.
        assertTrue(b.runKilledAt("send.sealed") { b.mgr.sendDetailed(gid, "cut-off") })
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slotOf(c, gid)))
        b.mgr.sweepAll()
        assertEquals(1, state(b, gid).undelivered, "recorded in the group record, not only in RAM")
        // The session ends before any screen showed it (lock / process recycle).
        b.mgr.scrubInMemory(); b.kill()
        assertEquals(1, notDelivered(b, gid, commit = false), "shown after the session ended")
        assertEquals(1, notDelivered(b, gid, commit = true), "an abandoned drain shows it again")
        assertEquals(0, notDelivered(b, gid, commit = true), "once shown and committed it is gone")
        assertEquals(0, state(b, gid).undelivered)
        assertTrue(a.drain(gid).none { it == "cut-off" })
    }

    @Test
    fun sM4_aPostThatLanded_isNeverReportedNotDelivered_whenItsRecordCouldNotBeCleared() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // The relay takes the post, then the vault refuses the write that clears its written-ahead copy.
        b.mgr.checkpoint = { p -> if (p == "send.posted") b.vault.failPuts = 1 }
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "landed").status)
        b.mgr.checkpoint = {}
        assertEquals(1, state(b, gid).pendingPosts.size, "the copy is still written ahead")
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slotOf(c, gid)))
        b.mgr.sweepAll()
        assertEquals(0, notDelivered(b, gid, commit = true), "it landed: no false alarm")
        assertTrue(state(b, gid).pendingPosts.isEmpty())
        assertEquals(0, state(b, gid).undelivered)
        a.drain(gid)
        assertTrue("landed" in a.texts(gid))
    }

    @Test
    fun sH1_removedPhone_blobsOfANewerVersionAreReleasedNotAcknowledged() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)   // everyone heard from everyone: no daily re-ask under the new version
        // A new roster lands; C posts under it while B is offline (B still holds the old version).
        w.now += GroupV2Manager.RENEW_MS
        a.mgr.refresh(gid); c.mgr.refresh(gid)
        assertEquals(GroupV2SendStatus.DELIVERED, c.mgr.sendDetailed(gid, "newer").status)
        val bInbox = b.mgr.deliveryInboxes().single().inboxId
        w.relay.groupRoutesDown = true
        b.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.REMOVED, b.mgr.groupStatus(gid).kind)
        b.drain(gid)
        assertEquals(1, w.relay.queued(bInbox), "a blob B cannot open yet stays at the relay")
        w.relay.groupRoutesDown = false
        b.mgr.sweepAll()
        b.drain(gid)
        assertTrue("newer" in b.texts(gid))
        assertNotNull(b.vault.getGroup(gid))
        assertFalse(b.mgr.groupStatus(gid).kind == GroupV2StatusKind.REMOVED)
    }
}
