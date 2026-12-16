package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The relay's limits of 2026-11-28 (docs/RELAY_SPEC.md 3.27), mirrored by
// FakeGroupRelay, and the app's behaviour against each: a 429 or a 503 is never
// read as "gone" and never destroys state; a group the relay removed because it
// held no slot is a status on the phone, and its record stays until the user
// deletes it.
// ---------------------------------------------------------------------------

class GroupV2RelayLimitsTest {

    private fun state(p: GroupV2Phone, gid: String): GroupV2State =
        GroupV2Store.decodeState(gid, p.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

    private fun send(p: GroupV2Phone, gid: String, text: String) = p.mgr.sendDetailed(gid, text).status

    // ------------------------------------------------------- a group lives only while it holds a slot

    @Test
    fun groupWithNoSlotLeft_isRemovedAtOnce_andThePhoneKeepsItsRecordUntilTheUserDeletes() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        assertNotNull(w.relay.state(gid), "the admin's slot still holds the group")
        // The admin's delivery inbox is lost (expired): the group's last slot goes, and the group with it.
        w.relay.loseInbox(a.mgr.deliveryInboxes().single().inboxId)
        a.mgr.refresh(gid)
        assertNull(w.relay.state(gid))
        assertEquals(1, w.relay.groupsRemoved)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, a.mgr.groupStatus(gid).kind)
        assertNotNull(a.vault.meta[GroupV2MetaKeys.stateKey(gid)], "the record (and the history) stay")
        assertNotNull(a.vault.getGroup(gid))
        assertEquals(GroupV2SendStatus.NOT_MEMBER, send(a, gid, "into the void"))
        // The user can still delete it.
        assertEquals(GroupV2OpResult.OK, a.mgr.leave(gid))
        assertNull(a.vault.meta[GroupV2MetaKeys.stateKey(gid)])
    }

    @Test
    fun aReservedSlotKeepsTheGroup_soTheAdminHeals_andALapsedReservationRemovesIt() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c)))
        w.deliver()
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        w.relay.loseInbox(a.mgr.deliveryInboxes().single().inboxId)
        a.mgr.refresh(gid)
        assertNotNull(w.relay.state(gid), "C's reservation kept the group")
        assertEquals(GroupV2StatusKind.OK, a.mgr.groupStatus(gid).kind, "so the admin healed into a new slot")
        assertTrue(a.activeAt(gid))
        // The relay rule on its own: a group whose only slot is a reservation goes when it lapses.
        val ib = w.relay.mintInbox()
        val ac = encodeBase64Url(generateSecureRandom(32))
        val g2 = (a.api.createGroup(ib.inboxId, ib.readCap, ac, encodeBase64Url(generateSecureRandom(32))) as RelayGroupResult.Ok).value.groupId
        assertTrue(a.api.reserveSlot(g2, ac, encodeBase64Url(generateSecureRandom(32))) is RelayGroupResult.Ok)
        assertTrue(a.api.deleteInbox(ib.inboxId, ib.readCap) is RelayGroupResult.Ok)
        assertNotNull(w.relay.state(g2))
        w.now += GroupV2Manager.RESERVATION_MS
        assertEquals(RelayGroupResult.Rejected, a.api.getState(g2, GroupAuth.Admin(ac)))
        assertNull(w.relay.state(g2))
    }

    // ------------------------------------------------------- 503 groups unavailable

    @Test
    fun groupsUnavailable503_changesNothing_andEverythingResumesAfterwards() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(GroupV2SendStatus.DELIVERED, send(a, gid, "before"))
        // B sealed a post and died before posting it (no bytes are kept: it is never posted).
        assertTrue(b.runKilledAt("send.sealed") { b.mgr.sendDetailed(gid, "queued") })
        val before = listOf(a, b, c).associate { it.name to state(it, gid).version }
        w.relay.groupsUnavailable = true
        for (p in listOf(a, b, c)) { p.mgr.sweepAll(); p.mgr.refresh(gid) }
        for (p in listOf(a, b, c)) {
            assertEquals(GroupV2StatusKind.OK, p.mgr.groupStatus(gid).kind, "${p.name}: a 503 is not a removal")
            assertEquals(before[p.name], state(p, gid).version)
            assertTrue(w.relay.inboxes.containsKey(p.mgr.deliveryInboxes().single().inboxId))
        }
        assertTrue(state(a, gid).isAdmin)
        assertEquals(1, state(b, gid).undelivered, "the cut-off send is counted, nothing more is kept")
        assertEquals(GroupV2SendStatus.RETRY_LATER, send(c, gid, "during"))
        // The inbox routes still answer: what was queued before can be read.
        c.drain(gid)
        assertTrue("before" in c.texts(gid))
        // The groups are back: sending works; the cut-off send never goes out.
        w.relay.groupsUnavailable = false
        for (p in listOf(a, b, c)) { p.mgr.resumePending(); p.mgr.sweepAll() }
        a.drain(gid); c.drain(gid)
        assertTrue("queued" !in a.texts(gid) && "queued" !in c.texts(gid))
        assertEquals(GroupV2SendStatus.DELIVERED, send(c, gid, "after"))
        a.drain(gid); b.drain(gid)
        assertTrue("after" in a.texts(gid) && "after" in b.texts(gid))
    }

    // ------------------------------------------------------- one create per inbox per day

    @Test
    fun oneCreatePerInboxPerDay_atTheRelay_andTheAppNeverMeetsIt() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        // The relay rule, directly.
        val ib = w.relay.mintInbox()
        val cap = { encodeBase64Url(generateSecureRandom(32)) }
        val ac = cap(); val mc = cap()
        val g1 = (a.api.createGroup(ib.inboxId, ib.readCap, ac, mc) as RelayGroupResult.Ok).value.groupId
        assertTrue(a.api.createGroup(ib.inboxId, ib.readCap, ac, mc) is RelayGroupResult.Ok, "a repeat is not counted")
        assertTrue(a.api.dissolve(g1, ac) is RelayGroupResult.Ok)
        assertNull(w.relay.state(g1))
        assertEquals(RelayGroupResult.RateLimited, a.api.createGroup(ib.inboxId, ib.readCap, cap(), cap()))
        w.now += 86_400_000L
        assertTrue(a.api.createGroup(ib.inboxId, ib.readCap, cap(), cap()) is RelayGroupResult.Ok)
        // The app mints a fresh delivery inbox for every group: two creates in a row both work.
        assertEquals(GroupV2CreateStatus.CREATED, a.mgr.create("One", listOf(a.contactOf(b))).status)
        assertEquals(GroupV2CreateStatus.CREATED, a.mgr.create("Two", listOf(a.contactOf(b))).status)
    }

    @Test
    fun createAnswered429_isKeptWrittenAhead_andFinishedLater() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        w.relay.faults = { r -> if (r.op == "POST create") FakeFault.RATE_LIMIT else null }
        assertEquals(GroupV2CreateStatus.RETRY_LATER, a.mgr.create("G", listOf(a.contactOf(b))).status)
        assertTrue(a.vault.meta.keys.any { it.startsWith(GroupV2MetaKeys.CREATE_PREFIX) }, "the create is kept")
        assertTrue(w.relay.groups.isEmpty())
        w.relay.faults = { null }
        a.mgr.sweepAll()
        assertEquals(1, w.relay.groups.size)
        assertTrue(a.vault.meta.keys.none { it.startsWith(GroupV2MetaKeys.CREATE_PREFIX) })
    }

    // ------------------------------------------------------- charged-byte budgets of posts

    @Test
    fun postOverTheSlotByteBudget_is429_nothingIsDestroyed_andTheNextWindowDelivers() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.now = (w.now / 60_000L + 1) * 60_000L   // start of a fresh window
        assertEquals(GroupV2SendStatus.DELIVERED, send(b, gid, "first"))
        // B's own slot (the joins' contact tags charged the other slots in earlier windows).
        val bSlot = b.mgr.memberNames(gid).single { it.isSelf }.slot
        val oneCharge = w.relay.state(gid)!!.slotBytes[bSlot]!!.second
        w.relay.postBytesPerSlot = oneCharge + oneCharge / 2   // room for one post per window
        assertEquals(GroupV2SendStatus.RETRY_LATER, send(b, gid, "second"))
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind, "a 429 is not a removal")
        assertEquals(0, state(b, gid).undelivered, "a refused post is reported to the sender, not counted")
        // A send killed before its post is never posted later (no bytes are kept), budget or not.
        assertTrue(b.runKilledAt("send.sealed") { b.mgr.sendDetailed(gid, "resumed") })
        b.mgr.resumePending(); b.mgr.sweepAll()
        assertEquals(1, state(b, gid).undelivered)
        // The next window has room again.
        w.now += 60_000L
        b.mgr.resumePending(); b.mgr.sweepAll()
        assertEquals(1, state(b, gid).undelivered, "still counted until a drain shows it")
        w.now += 60_000L
        assertEquals(GroupV2SendStatus.DELIVERED, send(b, gid, "third"))
        a.drain(gid); c.drain(gid)
        for (p in listOf(a, c)) {
            assertTrue(p.texts(gid).containsAll(listOf("first", "third")), p.name)
            assertTrue("second" !in p.texts(gid))
            assertTrue("resumed" !in p.texts(gid), "${p.name}: a cut-off send is never posted later")
        }
    }

    @Test
    fun postOverTheGroupByteBudget_is429ForTheNextSender() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.now = (w.now / 60_000L + 1) * 60_000L
        assertEquals(GroupV2SendStatus.DELIVERED, send(a, gid, "one"))
        val charge = w.relay.state(gid)!!.groupBytes.second
        w.relay.postBytesPerGroup = charge + charge / 2
        assertEquals(GroupV2SendStatus.RETRY_LATER, send(b, gid, "two"))
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        w.now += 60_000L
        assertEquals(GroupV2SendStatus.DELIVERED, send(b, gid, "three"))
    }

    // ------------------------------------------------------- group-post lifetime capped at 24 h

    @Test
    fun groupPostTtl_isCappedAt24h_andAnExpiredBlobBreaksNothing() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val st = state(a, gid)
        val ibB = b.mgr.deliveryInboxes().single().inboxId
        // A raw post asking for 7 days is lowered to the default lifetime.
        val sealedVersion = st.version
        st.wipe()
        assertEquals(GroupV2SendStatus.DELIVERED, send(a, gid, "seed"))
        val blob = w.relay.inboxes[ibB]!!.blobs.last().data
        val sa = state(a, gid)
        val r = w.relay.post(
            "${FakeGroupRelay.BASE}/group/$gid?ttl=604800", blob, "application/octet-stream",
            mapOf("X-Member-Capability" to sa.memberCap, "X-Group-Slot" to sa.ownSlot.toString(), "X-Roster-Version" to sealedVersion.toString()), 60,
        )
        sa.wipe()
        assertEquals(202, r.code)
        assertTrue(w.relay.inboxes[ibB]!!.blobs.all { it.expiresAt <= w.now + 86_400_000L })
        // B is away for longer than a day: the queued blobs are gone (the relay's lifetime), and
        // B's group still works.
        w.now += 86_400_000L + 1
        assertTrue(b.drain(gid).isEmpty())
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertEquals(GroupV2SendStatus.DELIVERED, send(c, gid, "fresh"))
        assertEquals(listOf("fresh"), b.drain(gid))
    }
}
