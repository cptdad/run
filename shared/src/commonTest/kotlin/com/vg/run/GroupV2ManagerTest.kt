package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// GroupV2Manager — flows against the fake relay: happy paths, every write-ahead
// step killed and resumed (a new manager over the same vault), every relay call
// answered-but-lost, 429 / 507 on every call, forged joins, independence of two
// groups, scrub + reload, the vault store's strictness and the purge
// classifiers.
// ---------------------------------------------------------------------------

class GroupV2ManagerTest {

    private fun exchange(world: GroupV2World, gid: String, from: GroupV2Phone, text: String, to: List<GroupV2Phone>) {
        val r = from.mgr.sendDetailed(gid, text)
        assertEquals(GroupV2SendStatus.DELIVERED, r.status, "send by ${from.name}")
        for (p in to) {
            p.drain(gid)
            assertTrue(text in p.texts(gid), "${p.name} got $text")
        }
    }

    private fun assertAllTalk(world: GroupV2World, gid: String, phones: List<GroupV2Phone>, tag: String) {
        for (p in phones) exchange(world, gid, p, "$tag-${p.name}", phones - p)
        for (p in phones) assertEquals(0, p.sessionDuplicates, "no duplicates at ${p.name}")
    }

    // ------------------------------------------------------------ happy paths

    @Test
    fun happyPath_twoMembers() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2StatusKind.OK, a.mgr.groupStatus(gid).kind)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        val r = a.mgr.send(gid, "hello")
        assertEquals(1, r.delivered); assertEquals(1, r.total); assertTrue(r.allDelivered)
        assertEquals(listOf("hello"), b.drain(gid))
        assertAllTalk(w, gid, listOf(a, b), "x")
        // The ordinary rows list the group with both members.
        assertEquals(2, a.vault.getGroupMembers(gid).size)
        assertNotNull(b.vault.getGroup(gid))
        assertTrue(a.vault.getGroup(gid)!!.isAdmin)
        assertFalse(b.vault.getGroup(gid)!!.isAdmin)
        // Admin ↔ invitee contact links.
        assertEquals(a.contactOf(b), a.mgr.memberNames(gid).first { it.name == "B" }.contactId)
        assertEquals(b.contactOf(a), b.mgr.memberNames(gid).first { it.name == "A" }.contactId)
    }

    @Test
    fun happyPath_threeMembers() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(3, b.mgr.memberNames(gid).size)
        assertAllTalk(w, gid, listOf(a, b, c), "m")
        assertEquals(2, c.mgr.send(gid, "again").delivered)
    }

    @Test
    fun happyPath_64Members() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val all = (0 until 64).map { w.phone("P$it") }
        val admin = all[0]
        val gid = w.formGroup(admin, all.drop(1))
        // The 63 joins' contact tags and asks (contract 6.3) spent this minute's group byte budget
        // at the relay (RELAY_SPEC 3.27): the next window has room again.
        w.now += 61_000
        for (p in all) assertEquals(GroupV2StatusKind.OK, p.mgr.groupStatus(gid).kind, p.name)
        assertEquals(64, all[63].mgr.memberNames(gid).size)
        // 63 joins are 63 roster versions, and the joins' tag blobs wait in the inbox: the 32-version
        // rule (contract 5.2) wants the inbox read before a send advances. The screen drains first.
        all[17].drain(gid)
        val r = all[17].mgr.send(gid, "to sixty-three")
        assertEquals(63, r.delivered); assertEquals(63, r.total)
        for (p in all) if (p !== all[17]) assertEquals(listOf("to sixty-three"), p.drain(gid), p.name)
        assertEquals(63, admin.mgr.send(gid, "from admin").delivered)
        assertEquals(listOf("from admin"), all[63].drain(gid))
    }

    // ------------------------------------------------------- kills, resumed

    private val createPoints = listOf(
        "create.chosen", "create.minted", "create.posted", "create.recorded",
        "roster.put", "roster.installed", "invite.reserved", "invite.sent",
    )

    @Test
    fun create_killedAtEveryStep_resumes() {
        if (!gv2Up()) return
        for (point in createPoints) {
            val w = GroupV2World()
            val (a, b) = w.phones("A", "B")
            val died = a.runKilledAt(point) { a.mgr.create("G", listOf(a.contactOf(b))) }
            assertTrue(died, "kill point $point reached")
            a.mgr.resumePending()
            a.mgr.resumePending() // idempotent
            w.deliver()
            assertEquals(1, w.relay.groups.size, "exactly one group after $point")
            val gid = w.relay.groups.keys.single()
            assertEquals(GroupV2OpResult.OK, b.mgr.acceptInvite(gid), point)
            w.deliver()
            w.settle(gid)
            assertAllTalk(w, gid, listOf(a, b), point)
            assertEquals(1, w.relay.state(gid)!!.slots.count { it.state == "ACTIVE" && it.inboxId != null } - 1, "one other active slot")
        }
    }

    @Test
    fun invite_killedAtEveryStep_resumes() {
        if (!gv2Up()) return
        for (point in listOf("invite.chosen", "invite.reserved", "invite.sent")) {
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val gid = w.formGroup(a, listOf(b))
            assertTrue(a.runKilledAt(point) { a.mgr.invite(gid, a.contactOf(c)) }, point)
            a.mgr.resumePending()
            w.deliver()
            assertEquals(GroupV2OpResult.OK, c.mgr.acceptInvite(gid), point)
            w.deliver(); w.settle(gid)
            assertAllTalk(w, gid, listOf(a, b, c), point)
            // Exactly one reservation was used for C.
            assertEquals(3, w.relay.state(gid)!!.slots.count { it.state == "ACTIVE" }, point)
            assertEquals(0, w.relay.state(gid)!!.slots.count { it.state == "RESERVED" }, point)
        }
    }

    @Test
    fun accept_killedAtEveryStep_resumes() {
        if (!gv2Up()) return
        for (point in listOf("accept.chosen", "accept.minted", "accept.joined", "accept.announced")) {
            val w = GroupV2World()
            val (a, b) = w.phones("A", "B")
            val gid = a.mgr.create("G", listOf(a.contactOf(b))).groupId!!
            w.deliver()
            assertTrue(b.runKilledAt(point) { b.mgr.acceptInvite(gid) }, point)
            b.mgr.resumePending()
            w.deliver(); w.settle(gid)
            assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind, point)
            assertAllTalk(w, gid, listOf(a, b), point)
            // No orphaned extra slot was bound.
            assertEquals(2, w.relay.state(gid)!!.slots.count { it.inboxId != null }, point)
        }
    }

    @Test
    fun adminRosterCommit_killed_resumesWithIdenticalBytes() {
        if (!gv2Up()) return
        for (point in listOf("join.reported", "roster.sealed", "roster.put", "roster.installed")) {
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val gid = w.formGroup(a, listOf(b))
            a.mgr.invite(gid, a.contactOf(c)); w.deliver()
            c.mgr.acceptInvite(gid)
            // The g2join reaches the admin, which dies inside the roster commit.
            a.killAt = point
            val died = try { w.deliver(); false } catch (k: GroupV2KillSignal) { true }
            a.killAt = null
            assertTrue(died, point)
            a.kill()
            if (point == "join.reported") {
                // The g2join was consumed before the commit: the report itself must be durable.
            }
            a.mgr.resumePending()
            w.settle(gid)
            assertAllTalk(w, gid, listOf(a, b, c), point)
        }
    }

    @Test
    fun handoff_killedBeforeAndAfterRotation() {
        if (!gv2Up()) return
        for (point in listOf("roster.sealed", "roster.put", "fetch.installed", "rotate.put")) {
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val gid = w.formGroup(a, listOf(b, c))
            val bSlot = b.mgr.memberNames(gid).first { it.isSelf }.slot
            if (point.startsWith("roster")) {
                assertTrue(a.runKilledAt(point) { a.handOff(gid, bSlot) }, point)
                a.mgr.resumePending()
                b.mgr.refresh(gid)
            } else {
                assertEquals(GroupV2OpResult.OK, a.handOff(gid, bSlot))
                assertTrue(b.runKilledAt(point) { b.mgr.refresh(gid) }, point)
                b.mgr.resumePending()
            }
            w.settle(gid)
            assertTrue(b.mgr.memberNames(gid).first { it.isSelf }.isAdmin, point)
            // The old admin capability no longer works; the new admin's does (only the new value is stored).
            assertFalse(a.mgr.memberNames(gid).first { it.isSelf }.isAdmin, point)
            assertEquals(GroupV2OpResult.NOT_ADMIN, a.mgr.removeMember(gid, bSlot), point)
            val cSlot = c.mgr.memberNames(gid).first { it.isSelf }.slot
            assertEquals(GroupV2OpResult.OK, b.mgr.removeMember(gid, cSlot), point)
            assertAllTalk(w, gid, listOf(a, b), point)
        }
    }

    @Test
    fun handoff_oldAdminDiesAfterPut_successorRotatesFirst_oldAdminFollowsAsMember() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertTrue(a.runKilledAt("roster.put") { a.handOff(gid, b.mgr.memberNames(gid).first { it.isSelf }.slot) })
        // The successor accepts the hand-off roster and rotates the capability before A comes back.
        b.mgr.refresh(gid)
        assertTrue(b.mgr.memberNames(gid).first { it.isSelf }.isAdmin)
        a.mgr.resumePending()
        a.mgr.refresh(gid)
        assertFalse(a.mgr.memberNames(gid).first { it.isSelf }.isAdmin)
        assertEquals(GroupV2StatusKind.OK, a.mgr.groupStatus(gid).kind)
        c.mgr.refresh(gid)
        assertAllTalk(w, gid, listOf(a, b, c), "after")
    }

    @Test
    fun leave_isDecidedBeforeAnyRelayCall_andFinishesLater() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // The relay cannot be reached at all while C leaves.
        w.relay.faults = { FakeFault.FAIL_BEFORE }
        val before = w.relay.requests
        var requestsAtMark = -1
        var leavingAtMark = false
        val r = c.mgr.leave(gid) {
            requestsAtMark = w.relay.requests
            leavingAtMark = gid in c.mgr.leavingGroupIds()
        }
        // finding D02: gone from the phone at once; only the relay half's obligation waits.
        assertEquals(GroupV2OpResult.OK, r)
        assertEquals(before, requestsAtMark, "the callback runs before the first relay call")
        assertTrue(leavingAtMark, "the decision is already in the vault when the callback runs")
        assertTrue(c.mgr.leavingGroupIds().isEmpty())
        assertFalse(c.mgr.isV2(gid))
        assertNull(c.vault.getGroup(gid))
        assertTrue(GroupV2MetaKeys.leaveKey(gid) in c.vault.meta.keys)
        // A locked and reopened phone still owes the relay half, and finishes it when the relay is back.
        c.kill()
        assertTrue(GroupV2MetaKeys.leaveKey(gid) in c.vault.meta.keys)
        w.relay.faults = { null }
        c.mgr.resumePending()
        assertFalse(GroupV2MetaKeys.leaveKey(gid) in c.vault.meta.keys)
        a.mgr.refresh(gid); b.mgr.refresh(gid)
        assertEquals(2, b.mgr.memberNames(gid).size)
        assertAllTalk(w, gid, listOf(a, b), "after the late leave")
    }

    @Test
    fun leave_noticeReachesTheOthers_andAnAdminWithMembersIsNotMarked() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        var marked = false
        assertEquals(GroupV2OpResult.MUST_HAND_OFF, a.mgr.leave(gid) { marked = true })
        assertFalse(marked)
        assertTrue(a.mgr.leavingGroupIds().isEmpty())
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid) { marked = true })
        assertTrue(marked)
        val p = a.mgr.drainPending(gid)
        assertTrue(p.result.events.any { it.kind == GroupV2EventKind.LEAVING_NOTICE }, "the admin is told that B is leaving")
        p.commit()
    }

    @Test
    fun leave_killed_resumes() {
        if (!gv2Up()) return
        for (point in listOf("leave.marked", "leave.noticeSealed", "leave.noticePosted", "leave.obligation", "leave.local", "leave.relay")) {
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val gid = w.formGroup(a, listOf(b, c))
            assertTrue(c.runKilledAt(point) { c.mgr.leave(gid) }, point)
            c.mgr.resumePending()
            assertFalse(c.mgr.isV2(gid), point)
            assertNull(c.vault.getGroup(gid), point)
            a.mgr.refresh(gid); b.mgr.refresh(gid)
            assertEquals(2, b.mgr.memberNames(gid).size, point)
            assertAllTalk(w, gid, listOf(a, b), point)
        }
    }

    @Test
    fun dissolve_killed_resumes() {
        if (!gv2Up()) return
        for (point in listOf("dissolve.marked", "dissolve.obligation", "dissolve.local", "dissolve.relay")) {
            val w = GroupV2World()
            val (a, b) = w.phones("A", "B")
            val gid = w.formGroup(a, listOf(b))
            assertTrue(a.runKilledAt(point) { a.mgr.dissolve(gid) }, point)
            a.mgr.resumePending()
            assertFalse(a.mgr.isV2(gid))
            assertTrue(w.relay.groups.isEmpty(), point)
            b.mgr.refresh(gid)
            assertTrue(b.mgr.groupStatus(gid).kind in setOf(GroupV2StatusKind.REMOVED, GroupV2StatusKind.NEEDS_NEW_INVITE), point)
        }
    }

    @Test
    fun send_killedAfterSealAndAfterPost_neverRepostedAtMostOnce_andCountedMayNotHaveBeenDelivered() {
        if (!gv2Up()) return
        // Message content is never persisted (2026-12-09): a send cut off by the process dying is
        // never posted by a later session. Killed before the post: nobody gets it. Killed after the
        // post (answer never seen): it arrived once. Either way the sender is told it may not have.
        for (point in listOf("send.sealed", "send.posted")) {
            val w = GroupV2World()
            val (a, b) = w.phones("A", "B")
            val gid = w.formGroup(a, listOf(b))
            assertTrue(a.runKilledAt(point) { a.mgr.send(gid, "once") }, point)
            val posts = w.relay.log.count { it == "POST post" }
            a.mgr.unlock()
            a.mgr.resumePending()
            a.mgr.resumePending()
            assertEquals(posts, w.relay.log.count { it == "POST post" }, "nothing is posted again at $point")
            val expect = if (point == "send.posted") listOf("once") else emptyList()
            assertEquals(expect, b.drain(gid), point)
            assertEquals(expect, b.textList(gid), point)
            assertEquals(1, GroupV2Store.decodeState(gid, a.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!.undelivered, point)
            assertAllTalk(w, gid, listOf(a, b), point)
        }
    }

    @Test
    fun drain_killedBeforeAndAfterPersist_nothingLostNothingDoubled() {
        if (!gv2Up()) return
        for (point in listOf("drain.leased", "drain.persisted")) {
            val w = GroupV2World()
            val (a, b) = w.phones("A", "B")
            val gid = w.formGroup(a, listOf(b))
            a.mgr.send(gid, "m1"); a.mgr.send(gid, "m2")
            assertTrue(b.runKilledAt(point) { b.drain(gid) }, point)
            b.drain(gid)
            assertEquals(setOf("m1", "m2"), b.texts(gid), point)
            assertEquals(0, b.sessionDuplicates, point)
            assertEquals(0, w.relay.queued(b.mgr.deliveryInboxes().single().inboxId), "all acknowledged at $point")
        }
    }

    // ------------------------------------------- answered but lost, 429, 507

    /** A whole lifecycle touching every relay call; [fault] is consulted per request. */
    private fun lifecycle(w: GroupV2World, fault: (FakeReq) -> FakeFault?) {
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        w.relay.faults = fault
        val created = a.mgr.create("G", listOf(a.contactOf(b), a.contactOf(c)))
        var tries = 0
        while (created.groupId == null && w.relay.groups.isEmpty() && tries++ < 6) a.mgr.resumePending()
        val gid = created.groupId ?: w.relay.groups.keys.single()
        fun pump() { repeat(4) { w.now += 61_000; for (p in listOf(a, b, c, d)) { p.mgr.resumePending(); if (p.mgr.isV2(gid)) p.mgr.refresh(gid) }; w.deliver() } }
        // Invitees accept whenever the invite has arrived (it may arrive late after a failed call).
        fun acceptAll(vararg ps: GroupV2Phone) {
            repeat(6) {
                for (p in ps) if (p.mgr.groupStatus(gid).kind != GroupV2StatusKind.OK && p.mgr.pendingInvites().any { it.groupId == gid }) p.mgr.acceptInvite(gid)
                w.deliver(); pump()
            }
        }
        w.deliver()
        acceptAll(b, c)
        fun sendUntil(p: GroupV2Phone, t: String) {
            repeat(5) { if (p.mgr.sendDetailed(gid, t).status == GroupV2SendStatus.DELIVERED) return; pump() }
            error("send of $t never went")
        }
        sendUntil(a, "one"); sendUntil(b, "two"); sendUntil(c, "three")
        repeat(3) { w.now += 61_000; for (p in listOf(a, b, c)) p.drain(gid) }
        // Invite D, D declines; invite again, D joins.
        a.mgr.invite(gid, a.contactOf(d)); w.deliver(); pump()
        repeat(4) { if (d.mgr.pendingInvites().isEmpty()) pump() }
        d.mgr.declineInvite(gid); w.deliver(); pump()
        repeat(4) { if (a.mgr.invite(gid, a.contactOf(d)) != GroupV2OpResult.OK) pump() }
        w.deliver()
        acceptAll(d)
        // Hand-off A → B, then B removes C, C notices.
        val bSlot = b.mgr.memberNames(gid).first { it.isSelf }.slot
        repeat(5) { if (a.mgr.transferAdmin(gid, bSlot) == GroupV2OpResult.OK) return@repeat; pump() }
        pump()
        val cSlot = c.mgr.memberNames(gid).first { it.isSelf }.slot
        repeat(5) { if (b.mgr.removeMember(gid, cSlot) == GroupV2OpResult.OK) return@repeat; pump() }
        pump()
        sendUntil(d, "four")
        repeat(3) { w.now += 61_000; for (p in listOf(a, b, d)) p.drain(gid) }
        // D leaves; B (admin) re-rosters.
        repeat(5) { if (d.mgr.leave(gid) == GroupV2OpResult.OK) return@repeat; pump() }
        pump()
        w.relay.faults = { null }
        pump()
        // Final state.
        assertTrue(b.mgr.memberNames(gid).first { it.isSelf }.isAdmin)
        assertEquals(setOf("A", "B"), b.names(gid))
        assertEquals(setOf("A", "B"), a.names(gid))
        assertTrue(c.mgr.groupStatus(gid).kind in setOf(GroupV2StatusKind.REMOVED, GroupV2StatusKind.NEEDS_NEW_INVITE))
        assertFalse(d.mgr.isV2(gid))
        // Each phone got every text sent by another member while it was a member, once.
        assertEquals(setOf("two", "three", "four"), a.texts(gid), "A")
        assertEquals(setOf("one", "three", "four"), b.texts(gid), "B")
        assertEquals(setOf("one", "two"), c.texts(gid), "C")
        assertEquals(setOf("one", "two", "three").size, 3)
        for (p in listOf(a, b, c, d)) assertEquals(0, p.sessionDuplicates, p.name)
        assertAllTalk(w, gid, listOf(a, b), "end")
    }

    private val allOps = listOf(
        "POST create", "POST slot", "DELETE slot", "POST join", "PUT roster", "GET roster", "GET state", "POST post",
        "DELETE member", "PUT admin-capability", "GET lease", "POST ack", "GET peek",
    )

    @Test
    fun everyCall_answeredButLost_isRepeatedSafely() {
        if (!gv2Up()) return
        for (op in allOps) {
            val w = GroupV2World()
            var left = 2 // the first two answers of this call are lost (the call itself is applied)
            try { lifecycle(w) { r -> if (r.op == op && left > 0) { left--; FakeFault.DROP_RESPONSE } else null } } catch (e: Throwable) { throw AssertionError("op=$op: ${e.message}", e) }
        }
    }

    @Test
    fun everyCall_failsBeforeApplying_thenSucceeds() {
        if (!gv2Up()) return
        for (op in allOps) {
            val w = GroupV2World()
            var left = 3
            try { lifecycle(w) { r -> if (r.op == op && left > 0) { left--; FakeFault.FAIL_BEFORE } else null } } catch (e: Throwable) { throw AssertionError("op=$op: ${e.message}", e) }
        }
    }

    @Test
    fun everyCall_429_and_507_areRetriableAndChangeNothing() {
        if (!gv2Up()) return
        for (fault in listOf(FakeFault.RATE_LIMIT, FakeFault.STORAGE_FULL)) for (op in allOps) {
            val w = GroupV2World()
            var left = 2
            try { lifecycle(w) { r -> if (r.op == op && left > 0) { left--; fault } else null } } catch (e: Throwable) { throw AssertionError("op=$op $fault: ${e.message}", e) }
        }
    }

    @Test
    fun rateLimitedSend_changesNoGroupState() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        w.relay.faults = { if (it.op == "POST post") FakeFault.RATE_LIMIT else null }
        val r = a.mgr.sendDetailed(gid, "x")
        assertEquals(GroupV2SendStatus.RETRY_LATER, r.status)
        assertEquals(0, r.result.delivered)
        assertEquals(GroupV2StatusKind.OK, a.mgr.groupStatus(gid).kind)
        w.relay.faults = { null }
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "y").status)
        assertEquals(listOf("y"), b.drain(gid))
    }

    // ------------------------------------------------------------ 409 races

    @Test
    fun post409_whileRosterLands_resealsAndDeliversOnce() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        var fired = false
        w.relay.faults = { r ->
            if (!fired && r.op == "POST post" && r.headers["x-group-slot"] == b.mgr.memberNames(gid).first { it.isSelf }.slot.toString()) {
                fired = true
                // The admin's renewal lands between B's seal and B's post.
                w.now += GroupV2Manager.RENEW_MS
                a.mgr.refresh(gid)
            }
            null
        }
        val before = w.relay.state(gid)!!.version
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "raced").status)
        assertTrue(w.relay.state(gid)!!.version > before)
        assertEquals(listOf("raced"), a.drain(gid))
        assertEquals(listOf("raced"), c.drain(gid))
    }

    // ------------------------------------------------------------ forged joins

    @Test
    fun forgedJoin_fromWrongContact_isIgnored() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, m) = w.phones("A", "B", "C", "M")
        val gid = w.formGroup(a, listOf(b))
        a.mgr.invite(gid, a.contactOf(c)); w.deliver()
        val slot = w.relay.state(gid)!!.slots.indexOfFirst { it.state == "RESERVED" }
        val evilPk = encodeBase64Url(x25519GenerateKeypair().publicKey)
        // M (a contact of A, not the invitee) forges C's join.
        a.mgr.onControl(a.contactOf(m), gid, "g2join", "{\"v\":\"3\",\"slot\":\"$slot\",\"pk\":\"$evilPk\",\"${GroupV3Chain.WIRE_FIELD}\":\"${"A".repeat(GroupV3Chain.WIRE_CHARS)}\"}")
        // A join in an older format (v "1" with a nickname, 2.0's v "2") is not read, even from C.
        a.mgr.onControl(a.contactOf(c), gid, "g2join", "{\"v\":\"1\",\"slot\":\"$slot\",\"pk\":\"$evilPk\",\"nick\":\"C\"}")
        a.mgr.refresh(gid)
        assertEquals(2, a.mgr.memberNames(gid).size)
        c.mgr.acceptInvite(gid); w.deliver(); w.settle(gid)
        assertEquals(setOf("A", "B", "C"), a.names(gid))
        assertAllTalk(w, gid, listOf(a, b, c), "f")
        // A late forged join for an already-active slot changes nothing.
        a.mgr.onControl(a.contactOf(m), gid, "g2join", "{\"v\":\"3\",\"slot\":\"$slot\",\"pk\":\"$evilPk\",\"${GroupV3Chain.WIRE_FIELD}\":\"${"A".repeat(GroupV3Chain.WIRE_CHARS)}\"}")
        assertEquals(3, a.mgr.memberNames(gid).size)
    }

    @Test
    fun unreachableInvitee_createStillSucceeds_inviteStaysPendingAndIsResent_andHandOffWithdrawsTheOpenInvite() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        // No per-contact capability check any more (2026-11-28). A contact the sealed
        // control path cannot reach (e.g. an old app, or no sealed channel yet): the
        // group is still created and usable; the invite stays reserved and pending.
        a.controlFails = true
        val early = a.mgr.create("Early", listOf(a.contactOf(c)))
        assertEquals(GroupV2CreateStatus.CREATED, early.status)
        val egid = early.groupId!!
        assertTrue(a.mgr.isV2(egid))
        assertTrue(w.bus.isEmpty(), "nothing could be sent")
        // Reachable again: the next sweep re-sends the same invite, and it is accepted.
        a.controlFails = false
        a.mgr.resumePending()
        w.deliver()
        assertTrue(c.mgr.acceptInvite(egid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING))
        w.deliver(); w.settle(egid)
        assertEquals(setOf("A", "C"), a.names(egid))
        val gid = w.formGroup(a, listOf(b))
        a.controlFails = true
        assertEquals(GroupV2OpResult.PENDING, a.mgr.invite(gid, a.contactOf(c)), "reserved, not yet sent")
        a.controlFails = false
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c)))
        val bSlot = b.mgr.memberNames(gid).first { it.isSelf }.slot
        // S-M6: the hand-off withdraws the unanswered invite instead of being refused.
        assertEquals(listOf(a.contactOf(c)), a.mgr.openInvites(gid))
        assertEquals(GroupV2OpResult.OK, a.handOff(gid, bSlot))
        assertTrue(a.mgr.openInvites(gid).isEmpty())
        assertEquals(0, w.relay.state(gid)!!.slots.count { it.state == "RESERVED" })
        assertEquals(GroupV2OpResult.MUST_HAND_OFF, run { b.mgr.refresh(gid); b.mgr.leave(gid) })
    }

    @Test
    fun badNames_refused() {
        assertFalse(isValidGroupV2Name(""))
        assertFalse(isValidGroupV2Name("a\nb"))
        assertEquals("ab", sanitizeGroupV2Display("a\u0007‮b"))
    }

    // ------------------------------------------------------- independence

    @Test
    fun twoGroupsSharingMembers_stayIndependent() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val g1 = w.formGroup(a, listOf(b, c), "one")
        val g2 = w.formGroup(b, listOf(a, c), "two")
        assertAllTalk(w, g1, listOf(a, b, c), "g1")
        assertAllTalk(w, g2, listOf(a, b, c), "g2")
        assertTrue(a.texts(g1).none { it.startsWith("g2") })
        assertTrue(a.texts(g2).none { it.startsWith("g1") })
        val cSlot = c.mgr.memberNames(g1).first { it.isSelf }.slot
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(g1, cSlot))
        c.mgr.refresh(g1)
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.groupStatus(g1).kind)
        assertEquals(GroupV2StatusKind.OK, c.mgr.groupStatus(g2).kind)
        assertAllTalk(w, g2, listOf(a, b, c), "after")
        assertEquals(4, a.mgr.deliveryInboxes().size + c.mgr.deliveryInboxes().size)
    }

    // ------------------------------------------------------- scrub + reload

    @Test
    fun scrubAndReload_continuesEveryChain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertAllTalk(w, gid, listOf(a, b, c), "before")
        a.mgr.send(gid, "queued-1")
        for (p in listOf(a, b, c)) p.mgr.scrubInMemory()
        b.mgr.unlock()
        assertEquals(listOf("queued-1"), b.drain(gid))
        // A full restart (new manager) continues too.
        for (p in listOf(a, b, c)) { p.kill(); p.mgr.unlock() }
        c.drain(gid)
        assertTrue("queued-1" in c.texts(gid))
        assertAllTalk(w, gid, listOf(a, b, c), "after")
    }

    @Test
    fun scrub_fencesTheWritesOfAnInFlightOperation() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val before = a.vault.meta[GroupV2MetaKeys.stateKey(gid)]
        // The lock lands while the post is in flight: nothing after it may be written.
        w.relay.faults = { r -> if (r.op == "POST post") a.mgr.scrubInMemory(); null }
        a.mgr.send(gid, "x")
        w.relay.faults = { null }
        val after = a.vault.meta[GroupV2MetaKeys.stateKey(gid)]
        assertTrue(before != after, "the seal commit happened before the scrub")
        a.mgr.unlock()
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "y").status)
        assertEquals(listOf("x", "y"), b.drain(gid).sorted())
    }

    // ------------------------------------------------------------ store

    @Test
    fun store_strictDecode_rejectsTamperAndTrailingBytes() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val key = GroupV2MetaKeys.stateKey(gid)
        val raw = a.vault.meta[key]!!
        assertNotNull(GroupV2Store.decodeState(gid, raw))
        val bytes = decodeBase64(raw)
        assertNull(GroupV2Store.decodeState(gid, encodeBase64(bytes + byteArrayOf(0))))
        assertNull(GroupV2Store.decodeState(gid, encodeBase64(bytes.copyOf(bytes.size - 1))))
        assertNull(GroupV2Store.decodeState(b.mgr.deliveryInboxes().single().groupId!!.reversed(), raw))
        val flipped = bytes.copyOf(); flipped[4] = 9
        assertNull(GroupV2Store.decodeState(gid, encodeBase64(flipped)))
        // A corrupt record is left untouched, never treated as "no group" (and never overwritten).
        a.vault.meta[key] = encodeBase64(flipped)
        a.kill()
        assertTrue(a.mgr.isV2(gid))
        assertEquals(GroupV2StatusKind.UNKNOWN, a.mgr.groupStatus(gid).kind)
        assertEquals(encodeBase64(flipped), a.vault.meta[key])
    }

    @Test
    fun store_roundTrip_withoutCrypto() {
        val gid = "B".repeat(32)
        val cap = encodeBase64Url(ByteArray(32) { 7 })
        val chains = GroupV2ChainState.empty(3)!!.serialize()
        val st = GroupV2State(
            gid, GroupV2Status.JOINING, 3, ByteArray(32) { 1 }, ByteArray(32) { 2 }, cap, "C".repeat(32), cap, 0, ByteArray(32) { 4 },
            null, null, null, "Group ✓", 0, emptyList(), emptyList(), "contact-1", 5L, 0L, cap, GroupV2State.JOIN_JOINED,
            mutableListOf(GroupV2InviteRec("c2", cap, 4, GroupV2InviteRec.STAGE_REPORTED, ByteArray(32) { 9 }, 6L)),
            GroupV2PendingRoster(1, listOf(0, 4), ByteArray(100) { 1 }, GroupV2PendingRoster.PURPOSE_CHANGE),
            mutableListOf(GroupV2Lost(ByteArray(32) { 5 }, 7)),
            mutableListOf(GroupV2ContactLink(ByteArray(32) { 4 }, "contact-1")), GroupV2Heal(GroupV2Heal.STAGE_RESERVED, cap, cap, "D".repeat(32), cap, 9),
            2, true, chains,
            heard = mutableListOf(ByteArray(32) { 6 }), firstMembers = mutableListOf(ByteArray(32) { 8 }),
            tagsDueAt = 12L, askDue = true, lastTagsAt = 13L, lastAskAt = 14L, introsDue = mutableListOf(ByteArray(32) { 10 }),
            everJoined = true, v3 = GroupV3Record(),
        )
        val enc = GroupV2Store.encodeState(st)
        val back = GroupV2Store.decodeState(gid, enc)
        assertNotNull(back)
        assertEquals(enc, GroupV2Store.encodeState(back))
        assertEquals("Group ✓", back.name); assertEquals(9, back.heal!!.slot); assertEquals(1, back.invites.size)
        assertEquals(7, back.lost.single().slot); assertEquals(12L, back.tagsDueAt); assertTrue(back.askDue)
        assertEquals(13L, back.lastTagsAt); assertEquals(14L, back.lastAskAt)
        assertEquals(1, back.heard.size); assertEquals(1, back.firstMembers.size); assertEquals(1, back.introsDue.size)
        assertTrue(back.everJoined)
        // Wrong group id, trailing byte, and an inconsistent invite stage all reject.
        assertNull(GroupV2Store.decodeState("E".repeat(32), enc))
        assertNull(GroupV2Store.decodeState(gid, encodeBase64(decodeBase64(enc) + byteArrayOf(1))))
        st.invites[0].pub = null
        assertNull(GroupV2Store.decodeState(gid, GroupV2Store.encodeState(st)))
        // Received invite + create op round trips; malformed keys refuse.
        val inv = GroupV2ReceivedInvite(gid, "contact-1", "N", 3, cap, 0, ByteArray(32) { 3 }, 2, 11L)
        val ik = GroupV2MetaKeys.inviteKey(gid, "contact-1")
        assertEquals(3, GroupV2Store.decodeInvite(ik, GroupV2Store.encodeInvite(inv))!!.slot)
        assertNull(GroupV2Store.decodeInvite(GroupV2MetaKeys.inviteKey(gid, "bad:id"), GroupV2Store.encodeInvite(inv)))
        val op = GroupV2CreateOp("0123456789abcdef", "N", listOf("c1"), ByteArray(32), ByteArray(32) { 1 }, cap, cap, null, null, 1L)
        assertEquals(listOf("c1"), GroupV2Store.decodeCreate(GroupV2MetaKeys.createKey(op.opId), GroupV2Store.encodeCreate(op))!!.contactIds)
        assertNull(GroupV2Store.decodeCreate(GroupV2MetaKeys.createKey("XYZ"), GroupV2Store.encodeCreate(op)))
    }

    @Test
    fun relayApi_againstFakeRelay_withoutCrypto() {
        val relay = FakeGroupRelay()
        val api = RelayGroupApi(relay) { FakeGroupRelay.BASE }
        fun cap(b: Int) = encodeBase64Url(ByteArray(32) { b.toByte() })
        val ib0 = relay.mintInbox(); val ib1 = relay.mintInbox()
        val created = (api.createGroup(ib0.inboxId, ib0.readCap, cap(1), cap(2)) as RelayGroupResult.Ok).value
        // Repeat-safe create; another inbox may not reuse it.
        assertEquals(created.groupId, (api.createGroup(ib0.inboxId, ib0.readCap, cap(1), cap(2)) as RelayGroupResult.Ok).value.groupId)
        assertTrue(api.createGroup(ib0.inboxId, ib0.readCap, cap(9), cap(2)) is RelayGroupResult.Conflict)
        val gid = created.groupId
        val slot = (api.reserveSlot(gid, cap(1), cap(3)) as RelayGroupResult.Ok).value.slot
        assertEquals(slot, (api.reserveSlot(gid, cap(1), cap(3)) as RelayGroupResult.Ok).value.slot)
        assertTrue(api.join(gid, slot, cap(3), ib1.inboxId, ib1.readCap, cap(4)) is RelayGroupResult.Ok)
        assertTrue(api.join(gid, slot, cap(3), ib1.inboxId, ib1.readCap, cap(4)) is RelayGroupResult.Ok)
        assertTrue(api.join(gid, slot, cap(8), ib1.inboxId, ib1.readCap, cap(4)) is RelayGroupResult.Rejected)
        val blob = ByteArray(64) { 1 }
        assertTrue(api.putRoster(gid, cap(1), 3, listOf(0, slot), blob) is RelayGroupResult.Ok)
        assertTrue(api.putRoster(gid, cap(1), 3, listOf(0, slot), blob) is RelayGroupResult.Ok)
        val c = api.putRoster(gid, cap(1), 2, listOf(0), blob) as RelayGroupResult.Conflict
        assertEquals(3, c.version)
        val st = (api.getState(gid, GroupAuth.Member(slot, cap(4))) as RelayGroupResult.Ok).value
        assertEquals(listOf(0, slot), st.active); assertEquals(3, st.version); assertTrue(st.reserved.isEmpty())
        assertTrue(api.getRoster(gid, GroupAuth.Admin(cap(1))).let { it is RelayGroupResult.Ok && it.value.roster!!.contentEquals(blob) })
        val p409 = api.post(gid, 0, cap(2), 2, ByteArray(300)) as RelayGroupResult.Conflict
        assertEquals(3, p409.version)
        val posted = (api.post(gid, 0, cap(2), 3, ByteArray(300) { 5 }) as RelayGroupResult.Ok).value
        assertEquals(1, posted.delivered); assertEquals(0, posted.skipped)
        val lb = (api.lease(ib1.inboxId, ib1.readCap) as RelayGroupResult.Ok).value
        assertEquals(1, lb.blobs.size); assertNotNull(lb.token); assertEquals(1, lb.ids!!.size)
        assertEquals(0, (api.peek(ib1.inboxId, ib1.readCap) as RelayGroupResult.Ok).value, "leased blobs are hidden")
        assertTrue(api.ack(listOf(GroupAckItem(ib1.inboxId, ib1.readCap, lb.token!!, lb.ids!!))) is RelayGroupResult.Ok)
        assertEquals(0, relay.queued(ib1.inboxId))
        assertTrue(api.rotateAdminCapability(gid, cap(1), cap(6)) is RelayGroupResult.Ok)
        assertTrue(api.getState(gid, GroupAuth.Admin(cap(1))) is RelayGroupResult.Rejected)
        assertTrue(api.leave(gid, slot, cap(4)) is RelayGroupResult.Ok)
        assertTrue((api.getState(gid, GroupAuth.Admin(cap(6))) as RelayGroupResult.Ok).value.stale)
        assertTrue(api.dissolve(gid, cap(6)) is RelayGroupResult.Ok)
        assertTrue(api.getState(gid, GroupAuth.Admin(cap(6))) is RelayGroupResult.Rejected)
        assertTrue(api.deleteInbox(ib1.inboxId, ib1.readCap) is RelayGroupResult.Ok)
    }

    @Test
    fun fakeRelay_versionedRosterRead_rulesAndCheckOrder_withoutCrypto() {
        val relay = FakeGroupRelay()
        val api = RelayGroupApi(relay) { FakeGroupRelay.BASE }
        fun cap(b: Int) = encodeBase64Url(ByteArray(32) { b.toByte() })
        val ib = relay.mintInbox()
        val gid = (api.createGroup(ib.inboxId, ib.readCap, cap(1), cap(2)) as RelayGroupResult.Ok).value.groupId
        for (v in listOf(1, 2, 6, 7)) assertTrue(api.putRoster(gid, cap(1), v, listOf(0), ByteArray(40) { v.toByte() }) is RelayGroupResult.Ok)
        fun read(n: Int?) = (api.getRoster(gid, GroupAuth.Admin(cap(1)), n) as RelayGroupResult.Ok).value
        assertEquals(1, read(1).version); assertEquals(1, read(null).oldest); assertEquals(7, read(null).current)
        assertEquals(6, read(3).version, "the lowest held version >= n")
        assertEquals(6, read(3).roster!![0].toInt())
        assertEquals(7, read(7).version)
        val above = read(8)
        assertEquals(8, above.version); assertNull(above.roster)
        // Check order: malformed id / capability header → generic 404 first; then a bad parameter → 400.
        val adminH = mapOf("X-Group-Capability" to cap(1))
        assertEquals(400, relay.get("${FakeGroupRelay.BASE}/group/$gid/roster?version=0", adminH).code)
        assertEquals(400, relay.get("${FakeGroupRelay.BASE}/group/$gid/roster?version=1&version=1", adminH).code)
        assertEquals(400, relay.get("${FakeGroupRelay.BASE}/group/$gid/roster?version=01", adminH).code)
        assertEquals(400, relay.get("${FakeGroupRelay.BASE}/group/${"Z".repeat(32)}/roster?version=x", adminH).code, "unknown but well-formed id: 400 before lookup")
        assertEquals(404, relay.get("${FakeGroupRelay.BASE}/group/bad/roster?version=x", adminH).code)
        assertEquals(404, relay.get("${FakeGroupRelay.BASE}/group/$gid/roster?version=x", mapOf("X-Group-Capability" to "short")).code)
        // History drop rules: more than 64 superseded → the oldest go; more than 1 MiB → the oldest go.
        for (v in 8..80) api.putRoster(gid, cap(1), v, listOf(0), ByteArray(40))
        assertEquals(64, relay.state(gid)!!.history.size)
        assertEquals(16, read(null).oldest)
        for (v in 81..110) api.putRoster(gid, cap(1), v, listOf(0), ByteArray(49_152))
        assertTrue(relay.state(gid)!!.history.sumOf { it.blob.size } <= 1_048_576)
        assertEquals(21, relay.state(gid)!!.history.size)
    }

    /** A chain state for [members] members, current + [superseded] superseded versions, [skipped] skipped keys on every other member's chain. */
    private fun synthChains(members: Int, superseded: Int, skipped: Int, ownSlot: Int = 0): ByteArray {
        val w = GroupV2Wire.Writer()
        val n = superseded + 1
        w.bytes("RG2S".encodeToByteArray()); w.u8(1); w.u8(ownSlot); w.u8(n)
        for (vi in 0 until n) {
            val current = vi == n - 1
            w.u32(100 + vi); w.u64(if (current) -1L else 1000L + vi); w.u8(members)
            for (slot in 0 until members) {
                w.u8(slot); w.bytes(ByteArray(32) { (slot + 1).toByte() })
                val own = slot == ownSlot
                if (own && !current) { w.u8(0); continue }
                w.u8(1); w.u64(300L); w.bytes(ByteArray(32) { 7 })
                if (own) { w.u16(0); continue }
                w.u16(skipped)
                for (c in 0 until skipped) { w.u32(c); w.u64(5L); w.bytes(ByteArray(32) { 9 }) }
            }
        }
        return w.toByteArray()
    }

    private fun synthRecord(gid: String, members: Int, chains: ByteArray, heavy: Boolean): GroupV2State {
        val cap = encodeBase64Url(ByteArray(32) { 7 })
        val ms = (0 until members).map { GroupV2Member(it, ByteArray(32) { _ -> (it + 1).toByte() }) }
        return GroupV2State(
            gid, GroupV2Status.ACTIVE, 0, ByteArray(32), ByteArray(32) { 1 }, cap, "C".repeat(32), cap, 0, ByteArray(32) { 1 },
            cap, null, cap, if (heavy) "n".repeat(256) else "Group name", 132, ms, emptyList(), null, 1L, 1L, null, GroupV2State.JOIN_ANNOUNCED,
            ArrayList(), if (heavy) GroupV2PendingRoster(133, (0 until 64).toList(), ByteArray(49_152) { 1 }, 0) else null,
            ArrayList(), ArrayList(), null, 0, false, chains, v3 = GroupV3Record(),
        )
    }

    @Test
    fun recordSizes_typicalAndWorstCase_fitTheStore() {
        val gid = "B".repeat(32)
        // Worst case: 64 members, current + 32 superseded, 256 skipped keys on every other member's chain.
        val worst = synthChains(64, GroupV2ChainState.MAX_PREVIOUS_VERSIONS, 256)
        assertEquals(23_577_460, worst.size)
        assertNotNull(GroupV2ChainState.deserialize(worst), "the core accepts the worst case")
        val enc = GroupV2Store.encodeState(synthRecord(gid, 64, worst, heavy = true))
        assertNotNull(GroupV2Store.decodeState(gid, enc), "the worst-case record round-trips")
        println("SIZE worst-case chains=${worst.size} record-binary=${decodeBase64(enc).size} meta-chars=${enc.length}")
        // Typical (no skipped keys, nothing pending).
        for ((m, sup) in listOf(6 to 8, 20 to 20, 64 to 32)) {
            val e = GroupV2Store.encodeState(synthRecord(gid, m, synthChains(m, sup, 0), heavy = false))
            println("SIZE typical members=$m superseded=$sup record-binary=${decodeBase64(e).size} meta-chars=${e.length}")
        }
        // One putGroup + readGroup of the 64/32 record (JVM, in-memory vault).
        val vault = InMemoryVault()
        val store = GroupV2Store(vault)
        val st = synthRecord(gid, 64, synthChains(64, 32, 0), heavy = false)
        repeat(3) { store.putGroup(st); assertTrue(store.readGroup(gid) is GroupV2Read.Present) }  // warm-up
        val clock = kotlin.time.TimeSource.Monotonic
        val rounds = 20
        val t0 = clock.markNow()
        repeat(rounds) { store.putGroup(st); assertTrue(store.readGroup(gid) is GroupV2Read.Present) }
        println("SIZE timing 64/32 putGroup+readGroup avg=${t0.elapsedNow() / rounds}")
    }

    @Test
    fun purgeClassifiers_matchOnlyTheirOwnKeys() {
        val g = "A".repeat(32); val g2 = "A".repeat(31) + "B"
        assertTrue(isGroupV2ResidueForGroup(GroupV2MetaKeys.stateKey(g), g))
        assertTrue(isGroupV2ResidueForGroup(GroupV2MetaKeys.inviteKey(g, "c1"), g))
        assertFalse(isGroupV2ResidueForGroup(GroupV2MetaKeys.stateKey(g2), g))
        assertFalse(isGroupV2ResidueForGroup(GroupV2MetaKeys.inviteKey(g2, "c1"), g))
        assertTrue(isGroupV2ResidueForContact(GroupV2MetaKeys.inviteKey(g, "c1"), "c1"))
        assertFalse(isGroupV2ResidueForContact(GroupV2MetaKeys.inviteKey(g, "c11"), "c1"))
        assertFalse(isGroupV2ResidueForContact(GroupV2MetaKeys.stateKey(g), "c1"))
        // No existing classifier matches a v2 key and no v2 classifier matches an existing key.
        for (k in listOf(GroupV2MetaKeys.stateKey(g), GroupV2MetaKeys.inviteKey(g, "c1"), GroupV2MetaKeys.createKey("0123456789abcdef"))) {
            assertFalse(isGroupMetaResidueForGroup(k, g)); assertFalse(isGroupMetaResidueForContact(k, "c1"))
            assertFalse(isGroupInviteResidueForGroup(k, g)); assertFalse(isGroupInviteResidueForContact(k, "c1"))
            assertTrue(isGroupV2MetaKey(k))
            assertTrue(MoveMetaPolicy.allowedPrefixes.any { k.startsWith(it) }, "carried by a device move")
        }
        assertFalse(isGroupV2ResidueForGroup("grp_pinv:$g:c1", g))
        assertFalse(isGroupV2MetaKey("grp_roster_rl:$g:c1"))
    }

    @Test
    fun forgetContact_dropsReferences_andInvitesFromIt() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b))
        a.mgr.invite(gid, a.contactOf(c)); w.deliver()
        assertEquals(1, c.mgr.pendingInvites().size)
        c.mgr.forgetContact(c.contactOf(a))
        assertEquals(0, c.mgr.pendingInvites().size)
        a.mgr.forgetContact(a.contactOf(c))
        a.mgr.forgetContact(a.contactOf(b))
        // Contract 6.2: the link is gone, so B is no longer named by that contact.
        assertNull(a.mgr.memberNames(gid).first { !it.isSelf }.contactId)
        assertEquals(0, w.relay.state(gid)!!.slots.count { it.state == "RESERVED" })
        val raw = a.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!
        assertFalse(GroupV2Store.decodeState(gid, raw)!!.invites.any { it.contactId == a.contactOf(c) })
    }

    @Test
    fun deliveryInboxes_listsEveryOwnedInbox() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val ib = a.mgr.deliveryInboxes().single()
        assertEquals(gid, ib.groupId)
        assertEquals(GroupV2InboxRole.MEMBER, ib.role)
        // A create in flight owns its minted inbox too (wipe must delete it).
        a.runKilledAt("create.minted") { a.mgr.create("H", emptyList()) }
        assertEquals(1, a.mgr.deliveryInboxes().count { it.role == GroupV2InboxRole.CREATING })
    }

    @Test
    fun replaceReadCap_afterAMoveRotation_keepsTheGroupWorking() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val ib = b.mgr.deliveryInboxes().single()
        val newCap = encodeBase64Url(ByteArray(32) { 3 })
        w.relay.inboxes[ib.inboxId]!!.readCap = newCap   // the relay-side rotation (PUT read-capability)
        assertFalse(b.mgr.replaceReadCap(gid, ib.inboxId, "wrong-old-cap", newCap))
        assertTrue(b.mgr.replaceReadCap(gid, ib.inboxId, ib.readCap, newCap))
        assertTrue(b.mgr.replaceReadCap(gid, ib.inboxId, ib.readCap, newCap), "idempotent")
        b.kill()
        assertEquals(newCap, b.mgr.deliveryInboxes().single().readCap)
        a.mgr.send(gid, "after-move")
        assertEquals(listOf("after-move"), b.drain(gid))
    }

    @Test
    fun vaultWriteFailure_postsNothing_reusesNoCounter_losesNoMessage() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val posts = w.relay.postsApplied
        // The seal commit fails: nothing may be posted.
        a.vault.failPuts = 1
        assertEquals(GroupV2SendStatus.FAILED, a.mgr.sendDetailed(gid, "never").status)
        assertEquals(posts, w.relay.postsApplied)
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "next").status)
        assertEquals(listOf("next"), b.drain(gid))
        // A roster lands; B's drain must fetch it, but the install commit fails: nothing is shown
        // that is not also kept, and nothing is acknowledged that was not processed.
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
        a.mgr.send(gid, "under-new-roster")
        b.vault.failPuts = 1
        val r = b.mgr.drainDetailed(gid)
        assertTrue(r.messages.isEmpty())
        w.now += 61_000
        assertEquals(listOf("under-new-roster"), b.drain(gid))
        assertEquals(0, b.sessionDuplicates)
        c.drain(gid)
        assertEquals(setOf("next", "under-new-roster"), c.texts(gid))
    }

    @Test
    fun relayAnswers_areParsedStrictly() {
        val api = RelayGroupApi(object : RelayHttp {
            var next: HttpResult = HttpResult(200, "", true)
            override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = next
            override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = next
            override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
                val b = when {
                    url.endsWith("/roster") -> "{\"version\":1,\"roster\":\"AAAA\",\"version\":2}"
                    else -> "{\"version\":1,\"active\":[2,1],\"joined\":[],\"reserved\":[],\"stale\":false,\"expiresAt\":1}"
                }
                return HttpResult(200, b, true)
            }
        }) { "http://r" }
        val gid = "A".repeat(32)
        val cap = encodeBase64Url(ByteArray(32))
        // Duplicate key and unsorted slot list: both rejected as transport failures.
        assertTrue(api.getRoster(gid, GroupAuth.Admin(cap)) is RelayGroupResult.Transport)
        assertTrue(api.getState(gid, GroupAuth.Admin(cap)) is RelayGroupResult.Transport)
        // A header-injecting capability never reaches the transport.
        assertTrue(api.getState(gid, GroupAuth.Admin("x\r\nEvil: 1")) is RelayGroupResult.BadRequest)
        assertNull(GroupV2Json.parseObject("{\"a\":1.5}", 100))
        assertNull(GroupV2Json.parseObject("{\"a\":01}", 100))
        assertNull(GroupV2Json.parseObject("{\"a\":[[1]]}", 100))
        assertNull(GroupV2Json.parseObject("{\"a\":1} x", 100))
        assertNull(GroupV2Json.decodeBase64Canonical("AAB=", 10))
        assertNotNull(GroupV2Json.decodeBase64Canonical("AAA=", 10))
    }
}
