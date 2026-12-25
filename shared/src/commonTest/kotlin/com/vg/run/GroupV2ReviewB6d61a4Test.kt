package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Outside review of commit b6d61a45 (P1 findings in the relay-group shared code):
//  * an admin action is bound to the SELECTED member's key, verified under the lock;
//  * a device move seeds its rotations only from a complete inventory;
//  * a move rotation that can never finish neither stays at the head of the queue
//    nor eats every pass's budget.
// ---------------------------------------------------------------------------

private fun GroupV2Phone.slotOfMember(gid: String, name: String): Int =
    mgr.memberNames(gid).single { !it.isSelf && it.name == name }.slot

private fun GroupV2Phone.idOfMember(gid: String, name: String): String =
    mgr.memberNames(gid).single { !it.isSelf && it.name == name }.memberId

private fun GroupV2Phone.memberInbox(gid: String): GroupV2Inbox =
    mgr.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }

class GroupV2SelectedMemberTest {

    /**
     * B left (A has not noticed), A invited D, and the relay gave D B's freed slot. A's phone still
     * lists B there when the user picks B as the new admin. The hand-off's own refresh then puts D
     * in that slot: the hand-off must not go to D.
     */
    @Test
    fun aHandOffToAMemberWhoseSlotWasReusedMeanwhile_neverGoesToTheReplacement() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        val slotB = a.slotOfMember(gid, "B")
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d)))
        w.deliver()
        assertTrue(d.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING))
        // A records D's join, and the process dies before the refresh that follows it.
        assertTrue(a.runKilledAt("join.reported") { w.deliver() })
        assertEquals(slotB, a.slotOfMember(gid, "B"), "A still lists B in that slot")
        val r = a.mgr.transferAdmin(gid, slotB)
        assertTrue(r == GroupV2OpResult.NOT_FOUND, "the selected member is gone: $r")
        assertTrue(a.mgr.memberNames(gid).single { it.isSelf }.isAdmin, "A is still the admin")
        assertTrue(a.mgr.memberNames(gid).none { it.isAdmin && !it.isSelf }, "D did not become admin")
    }

    @Test
    fun removalAndHandOff_byMemberId_resolveTheKeyUnderTheLock() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        val idB = a.idOfMember(gid, "B")
        val slotB = a.slotOfMember(gid, "B")
        // B leaves; D takes its slot; A's roster now has D where B was.
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        a.mgr.refresh(gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        assertTrue(d.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING)); w.deliver(); w.settle(gid)
        assertEquals(slotB, a.slotOfMember(gid, "D"), "D holds B's old slot")
        // An action for B selected before all that names B, not the slot: nothing happens to D.
        assertEquals(GroupV2OpResult.NOT_FOUND, a.mgr.removeMemberById(gid, idB))
        assertEquals(GroupV2OpResult.NOT_FOUND, a.mgr.transferAdminById(gid, idB))
        assertTrue(a.mgr.memberNames(gid).any { it.name == "D" }, "D is still a member")
        // The real targets work.
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMemberById(gid, a.idOfMember(gid, "C")))
        // A format-8 hand-off: the values go to D first (PENDING), the roster after its acknowledgement.
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdminById(gid, a.idOfMember(gid, "D")))
        w.deliver()
        assertFalse(a.mgr.memberNames(gid).single { it.isSelf }.isAdmin, "D's acknowledgement carried it through")
    }
}

class GroupV2MoveRotationReviewTest {

    /**
     * Review 7baa237 (P1): on iOS a failed query is an empty or SHORTER result, not an error. A pass
     * whose key scan silently misses the group must not seed (and mark done) without it.
     */
    @Test
    fun aScanThatSilentlyMissesAGroup_doesNotMarkTheMoveDone() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val before = b.memberInbox(gid)
        b.vault.hideFromScan = { it == GroupV2MetaKeys.stateKey(gid) }
        pass(w, b)
        pass(w, b)
        b.vault.hideFromScan = { false }
        // Two passes agreed on a list WITHOUT the group (a persistent silent failure); once the scan
        // sees it the inventory differs, so nothing was marked done on the short list.
        assertEquals(before.readCap, b.memberInbox(gid).readCap)
        pass(w, b); pass(w, b)
        assertEquals("bundle-1", b.vault.meta[GroupV2MoveRotation.DONE_KEY])
        assertTrue(before.readCap != b.memberInbox(gid).readCap, "rotated once the scan saw it")
    }

    @Test
    fun aScanThatReturnsNothing_isNotAnEmptyInventory() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val before = b.memberInbox(gid)
        b.vault.hideFromScan = { true }   // the iOS bridge's empty answer to a failed prepare
        pass(w, b); pass(w, b)
        b.vault.hideFromScan = { false }
        assertNull(b.vault.meta[GroupV2MoveRotation.DONE_KEY])
        pass(w, b); pass(w, b)
        assertTrue(before.readCap != b.memberInbox(gid).readCap)
    }

    /** Review 7baa237 (P2): a record that does not decode never blocks the other groups' rotations. */
    @Test
    fun anUndecodableRecord_doesNotBlockTheOthers() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val before = b.memberInbox(gid)
        val bad = "Q".repeat(32)
        b.vault.meta[GroupV2MetaKeys.stateKey(bad)] = encodeBase64("not a record".encodeToByteArray())
        b.kill()
        pass(w, b); pass(w, b)
        assertEquals("bundle-1", b.vault.meta[GroupV2MoveRotation.DONE_KEY])
        assertTrue(before.readCap != b.memberInbox(gid).readCap)
    }

    /**
     * Review 7baa237 (P1): a rotation PUT that timed out lands between the two probes (new refused,
     * then old refused). The marker holds the only copy of the working capability: it is not dropped.
     */
    @Test
    fun aLatePutBetweenTheProbes_keepsTheNewCapability() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val live = b.memberInbox(gid)
        val newCap = encodeBase64Url(generateSecureRandom(32))
        b.vault.meta[GroupV2MoveRotation.PEND_PREFIX + live.inboxId] = "${live.readCap}|$newCap|${w.now}"
        b.vault.meta[GroupV2MoveRotation.DONE_KEY] = "bundle-1"
        b.vault.meta[GroupV2MoveRotation.LIST_KEY] = "$gid|${live.inboxId}"
        var peeks = 0
        w.relay.faults = { r ->
            if (r.op == "GET peek" && r.path.contains(live.inboxId) && ++peeks == 2) w.relay.inboxes[live.inboxId]!!.readCap = newCap
            null
        }
        pass(w, b)
        w.relay.faults = { null }
        assertEquals(newCap, b.memberInbox(gid).readCap, "the group record holds the capability that works")
        assertNull(b.vault.meta[GroupV2MoveRotation.LIST_KEY])
    }

    private fun movedMember(): Triple<GroupV2World, GroupV2Phone, String> {
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        b.mgr.refresh(gid)   // the group is in RAM, as in a running session
        b.vault.meta[MoveMetaKeys.IMPORTED] = "bundle-1"
        return Triple(w, b, gid)
    }

    private fun pass(w: GroupV2World, p: GroupV2Phone) =
        GroupV2MoveRotation.runPass(p.vault, p.mgr, p.api, w.relay, { FakeGroupRelay.BASE }, { w.now })

    @Test
    fun aRecordThatCannotBeReadOnTheFirstPass_isNotSkippedForGood() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val before = b.memberInbox(gid)
        val key = GroupV2MetaKeys.stateKey(gid)
        b.vault.failGets = { it == key }
        pass(w, b)
        b.vault.failGets = { false }
        assertNull(b.vault.meta[GroupV2MoveRotation.DONE_KEY], "an incomplete inventory seeds nothing")
        pass(w, b)
        assertNull(b.vault.meta[GroupV2MoveRotation.DONE_KEY], "one complete inventory is not enough (two passes must agree)")
        pass(w, b)
        assertEquals("bundle-1", b.vault.meta[GroupV2MoveRotation.DONE_KEY])
        val after = b.memberInbox(gid)
        assertEquals(before.inboxId, after.inboxId)
        assertTrue(before.readCap != after.readCap, "the delivery inbox's read capability was rotated")
    }

    @Test
    fun aFailedKeyScanOnTheFirstPass_isNotAnEmptyInventory() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val before = b.memberInbox(gid)
        b.vault.failKeyScan = true
        pass(w, b)
        b.vault.failKeyScan = false
        assertNull(b.vault.meta[GroupV2MoveRotation.DONE_KEY], "a failed scan seeds nothing")
        pass(w, b); pass(w, b)
        assertTrue(before.readCap != b.memberInbox(gid).readCap)
    }

    @Test
    fun rotationsForInboxesThatAreGone_retire_andNeverStarveALiveOne() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val live = b.memberInbox(gid)
        // Four pending rotations of inboxes the relay no longer has (expired / deleted) sit at the
        // head of the queue, the live inbox behind them; seeding is already done.
        val dead = List(GroupV2MoveRotation.BUDGET) { w.relay.mintInbox().inboxId.also { w.relay.loseInbox(it) } }
        val oldCap = encodeBase64Url(generateSecureRandom(32))
        val newCap = encodeBase64Url(generateSecureRandom(32))
        for (ib in dead) b.vault.meta[GroupV2MoveRotation.PEND_PREFIX + ib] = "$oldCap|$newCap"
        b.vault.meta[GroupV2MoveRotation.DONE_KEY] = "bundle-1"
        b.vault.meta[GroupV2MoveRotation.LIST_KEY] = (dead.map { "$gid|$it" } + "$gid|${live.inboxId}").joinToString(",")
        pass(w, b)
        // Refused with both capabilities, but a late PUT is ruled out only after LATE_PUT_MS.
        w.now += GroupV2MoveRotation.LATE_PUT_MS + 1
        pass(w, b)
        pass(w, b)
        assertTrue(live.readCap != b.memberInbox(gid).readCap, "the live inbox was rotated")
        assertNull(b.vault.meta[GroupV2MoveRotation.LIST_KEY], "nothing left in the queue")
        for (ib in dead) assertNull(b.vault.meta[GroupV2MoveRotation.PEND_PREFIX + ib])
        assertNotNull(b.mgr.memberNames(gid).firstOrNull { it.isSelf })
    }

    @Test
    fun anUnresolvedRotation_goesToTheBackOfTheQueue() {
        if (!gv2Up()) return
        val (w, b, gid) = movedMember()
        val live = b.memberInbox(gid)
        val stuck = List(GroupV2MoveRotation.BUDGET) { w.relay.mintInbox().inboxId }
        val oldCap = encodeBase64Url(generateSecureRandom(32))
        val newCap = encodeBase64Url(generateSecureRandom(32))
        for (ib in stuck) b.vault.meta[GroupV2MoveRotation.PEND_PREFIX + ib] = "$oldCap|$newCap"
        b.vault.meta[GroupV2MoveRotation.DONE_KEY] = "bundle-1"
        b.vault.meta[GroupV2MoveRotation.LIST_KEY] = (stuck.map { "$gid|$it" } + "$gid|${live.inboxId}").joinToString(",")
        // The relay does not answer peeks of the stuck inboxes: their outcome stays unknown.
        w.relay.faults = { r -> if (r.op == "GET peek" && stuck.any { r.path.contains(it) }) FakeFault.FAIL_BEFORE else null }
        pass(w, b)
        pass(w, b)
        w.relay.faults = { null }
        assertTrue(live.readCap != b.memberInbox(gid).readCap, "the live inbox was not starved")
        val left = b.vault.meta[GroupV2MoveRotation.LIST_KEY]!!.split(',')
        assertEquals(stuck.map { "$gid|$it" }.toSet(), left.toSet(), "the unresolved ones are kept for later")
    }
}

/** Answers every `POST /ack` with [body] under HTTP 200. */
private class AckAnswer(var body: String) : RelayHttp {
    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = HttpResult(200, this.body, true)
    override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = HttpResult(404, null, false)
    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int) = HttpResult(404, null, false)
    override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int) = HttpResult(404, null, false)
}

class RelayGroupAckResultTest {

    private val inbox = encodeBase64Url(generateSecureRandom(24))
    private val item = GroupAckItem(inbox, encodeBase64Url(generateSecureRandom(32)), encodeBase64Url(generateSecureRandom(16)), emptyList())

    private fun ack(body: String) = RelayGroupApi(AckAnswer(body)) { "http://relay.test" }.ack(listOf(item))

    @Test
    fun anAck_isSettledOnlyWhenItsItemSaysSo() {
        assertTrue(ack("""{"v":1,"results":[{"id":"$inbox","deleted":0,"released":2}]}""") is RelayGroupResult.Ok)
        assertTrue(ack("""{"v":1,"results":[{"id":"$inbox","status":404}]}""") is RelayGroupResult.Rejected)
        assertTrue(ack("""{"v":1,"results":[{"id":"$inbox","status":429}]}""") is RelayGroupResult.RateLimited)
        // Malformed or not matching the request: the settlement is unknown.
        assertTrue(ack("""{"v":1,"results":[]}""") is RelayGroupResult.Transport, "no result for the item")
        assertTrue(ack("""{"v":1,"results":[{"id":"other","deleted":0,"released":0}]}""") is RelayGroupResult.Transport, "another inbox")
        assertTrue(ack("""{"v":1,"results":[{"id":"$inbox","status":500}]}""") is RelayGroupResult.Transport)
        assertTrue(ack("""{"v":1,"results":[{"id":"$inbox"}]}""") is RelayGroupResult.Transport)
        assertTrue(ack("""not json""") is RelayGroupResult.Transport)
    }
}
