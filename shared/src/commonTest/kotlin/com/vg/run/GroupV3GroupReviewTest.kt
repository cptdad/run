package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Format-8 groups (Rún 3.0, stage 3b): the defects an independent read found,
// and the gaps it listed — handed-in values, a successor's pending key, parked
// older-format invites, the shut-out state, absence deadlines at a reused slot,
// the hand-off freeze, a self-heal after a relay roll-back.
// ---------------------------------------------------------------------------

class GroupV3GroupReviewTest {

    private fun rec(p: GroupV2Phone, gid: String): GroupV2State =
        (GroupV2Store(p.vault).readGroup(gid) as GroupV2Read.Present).state

    private fun slot(p: GroupV2Phone, gid: String) = rec(p, gid).ownSlot

    private fun three(w: GroupV2World): Pair<String, List<GroupV2Phone>> {
        val (a, b, c) = w.phones("A", "B", "C")
        return w.formGroup(a, listOf(b, c)) to listOf(a, b, c)
    }

    private fun allTalk(gid: String, phones: List<GroupV2Phone>, tag: String) {
        for (p in phones) {
            assertEquals(GroupV2SendStatus.DELIVERED, p.mgr.sendDetailed(gid, "$tag-${p.name}").status, p.name)
            for (q in phones - p) { q.drain(gid); assertTrue("$tag-${p.name}" in q.texts(gid), "${q.name} got it") }
        }
    }

    private fun assertChainsAgree(gid: String, admin: GroupV2Phone, members: List<GroupV2Phone>) {
        val t = rec(admin, gid).v3!!.table!!
        for (p in listOf(admin) + members) {
            val r = rec(p, gid)
            val own = r.v3!!.ownChain!!
            assertEquals(r.version + 1L, own.index, p.name)
            assertTrue(t.get(r.ownPub)!!.sameAs(own), "admin and ${p.name} agree")
        }
    }

    // ------------------------------------------------------------ 1: handed-in values

    @Test
    fun staleHandoffValues_atOrBelowTheInstalledVersion_areDropped() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, b) = all
        w.settleTags(gid)
        val hvs = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_VALUES) { hvs.add(m); true } else false }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        assertEquals(1, hvs.size)
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid))
        w.dropControl = { false }
        a.mgr.renewNow(gid); a.mgr.renewNow(gid); w.settle(gid)
        w.bus.clear()
        b.mgr.onControl(hvs[0].fromContact, gid, hvs[0].kind, hvs[0].body)
        assertNull(rec(b, gid).v3!!.handedIn, "nothing at or below the installed version is stored")
        assertTrue(w.bus.none { it.kind == GroupV2Manager.KIND_HANDOFF_ACK }, "not acknowledged")
    }

    @Test
    fun handedValues_areNeverReplacedByALowerIndex() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, b, c) = all
        w.settleTags(gid)
        val hvs = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_VALUES) { hvs.add(m); true } else false }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid))
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))     // B is not refreshed: still one version behind
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver()
        assertEquals(2, hvs.size)
        b.mgr.onControl(hvs[1].fromContact, gid, hvs[1].kind, hvs[1].body)
        val newer = rec(b, gid).v3!!.handedIn!!.values.index
        b.mgr.onControl(hvs[0].fromContact, gid, hvs[0].kind, hvs[0].body)
        assertEquals(newer, rec(b, gid).v3!!.handedIn!!.values.index, "the stale lower index does not replace")
        // B catches up one version (below the held index): the values stay; the hand-off completes.
        w.dropControl = { false }
        b.mgr.refresh(gid)
        assertNotNull(rec(b, gid).v3!!.handedIn)
        w.deliver()
        w.settle(gid)
        assertTrue(rec(b, gid).isAdmin)
        assertChainsAgree(gid, b, listOf(a, c))
    }

    @Test
    fun handedValues_erasedAfterEightDays() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, b) = all
        w.settleTags(gid)
        w.dropControl = { m -> m.kind == GroupV2Manager.KIND_HANDOFF_ACK }
        a.mgr.transferAdmin(gid, slot(b, gid)); w.deliver()
        assertNotNull(rec(b, gid).v3!!.handedIn)
        w.now += GroupV2Manager.HANDED_IN_LIFE_MS + 1
        b.mgr.refresh(gid)
        assertNull(rec(b, gid).v3!!.handedIn)
    }

    @Test
    fun handedValues_erasedByANonAdminInstallAtOrAboveTheirIndex() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, b) = all
        w.settleTags(gid)
        w.dropControl = { m -> m.kind == GroupV2Manager.KIND_HANDOFF_ACK }
        a.mgr.transferAdmin(gid, slot(b, gid)); w.deliver()
        val idx = rec(b, gid).v3!!.handedIn!!.values.index
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid))
        a.mgr.renewNow(gid)
        b.mgr.refresh(gid)
        assertTrue(rec(b, gid).version >= idx)
        assertNull(rec(b, gid).v3!!.handedIn, "erased by the install")
    }

    // ------------------------------------------------------------ 2: successor holding a pending key

    @Test
    fun successorWithItsOwnPendingKey_canSeal() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, b, c) = all
        w.settleTags(gid)
        w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 1
        w.dropControl = { m -> m.kind == GroupV2Manager.KIND_NEW_KEY }
        a.mgr.renewMemberKeys(gid); w.deliver()
        val pending = assertNotNull(rec(b, gid).pending, "B started its renewal").pub
        // B's answer never reaches A, so the renewal is still open when B takes over.
        val before = rec(a, gid).version
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, slot(b, gid)))
        w.deliver(); w.settle(gid)
        w.dropControl = { false }
        assertTrue(rec(b, gid).isAdmin)
        // As admin B carries its renewal through: it seals the own-key roster with that key.
        assertTrue(rec(b, gid).ownPub.contentEquals(pending), "the renewal it had started went through")
        assertNull(rec(b, gid).pending)
        assertTrue(rec(b, gid).version >= before + 2, "hand-off roster, then a roster sealed by the new admin")
        assertChainsAgree(gid, b, listOf(a, c))
        allTalk(gid, all, "p")
    }

    // ------------------------------------------------------------ 3: parked older-format invite

    @Test
    fun parkedOlderFormatInvite_isRemovedWhenRead_andNeverAccepted() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = a.mgr.create("New", listOf(a.contactOf(b))).groupId!!
        w.deliver()
        val key = GroupV2MetaKeys.inviteKey(gid, w.contactId("B", "A"))
        val parked = assertNotNull(b.vault.getMeta(key), "a format-8 invite is parked")
        // The same invite as 2.0 parked it (format byte 1).
        b.vault.putMeta(key, encodeBase64(decodeBase64(parked).also { it[4] = 1 }))
        b.kill()
        assertTrue(b.mgr.pendingInvites().none { it.groupId == gid })
        assertEquals(GroupV2OpResult.NOT_FOUND, b.mgr.acceptInvite(gid))
        assertNull(b.vault.getMeta(key), "removed from the vault")
        assertTrue(b.vault.metaKeys().none { it.startsWith(GroupV2MetaKeys.STATE_PREFIX) }, "no membership made")
    }

    // ------------------------------------------------------------ 4: shut-out state

    @Test
    fun garbageAtHeldPlusOne_isNotWritten_andTheNextGoodRosterClearsTheState() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, _, c) = all
        val v = rec(c, gid).version
        a.mgr.renewNow(gid); a.mgr.renewNow(gid)
        // The relay serves garbage in C's wrap of v + 1.
        val h = w.relay.state(gid)!!.history.first { it.version == v + 1 }
        val rb = GroupV2Wire.decodeRosterBlob(h.blob)!!
        val cSlot = slot(c, gid)
        val wraps = rb.wraps.map { if (it.slot == cSlot) GroupV2Wrap(it.slot, ByteArray(it.wrap.size) { 9 }) else it }
        h.blob = GroupV2Wire.encodeRosterBlob(GroupV2RosterBlob(rb.version, rb.authorSlot, rb.authorPub, rb.headerBytes, wraps, rb.bodyCiphertext))!!
        c.mgr.refresh(gid)
        assertEquals(v + 2, rec(c, gid).version, "the newest genuine roster installed")
        assertFalse(c.mgr.groupStatus(gid).shutOut, "cleared by the good roster")
        assertFalse(rec(c, gid).v3!!.shutOut)
        w.settle(gid)
        allTalk(gid, all, "g")
    }

    // ------------------------------------------------------------ 5: deadline at a reused slot

    @Test
    fun newMemberAtAReusedSlot_startsItsOwnDeadline() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, _, c) = all
        val d = w.phone("D")
        val cSlot = slot(c, gid)
        val old = rec(a, gid).v3!!.absence.first { it.slot == cSlot }.until
        w.now += 10L * 24 * 60 * 60 * 1000
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        a.mgr.invite(gid, a.contactOf(d)); w.deliver()
        d.mgr.acceptInvite(gid); w.deliver()
        assertEquals(cSlot, slot(d, gid), "the relay gave D the slot C left")
        assertTrue(rec(a, gid).members.any { it.slot == cSlot && it.pub.contentEquals(rec(d, gid).ownPub) })
        val dl = rec(a, gid).v3!!.absence.first { it.slot == cSlot }.until
        assertEquals(w.now + GroupV3Absence.LIMIT_MS, dl)
        assertTrue(dl > old)
    }

    // ------------------------------------------------------------ the freeze

    @Test
    fun freeze_joinKeyAnswerAndAbsenceRemoval_waitWhileAHandoffIsOpen() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, b, c) = all
        val d = w.phone("D")
        w.settleTags(gid)
        val held = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_JOIN || m.kind == GroupV2Manager.KIND_NEW_KEY) { held.add(m); true } else false }
        a.mgr.invite(gid, a.contactOf(d)); w.deliver()
        d.mgr.acceptInvite(gid); w.deliver()
        w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 1
        a.mgr.renewMemberKeys(gid); w.deliver()
        val join = held.first { it.kind == GroupV2Manager.KIND_JOIN }
        val key = held.first { it.kind == GroupV2Manager.KIND_NEW_KEY && it.fromContact == w.contactId("A", "C") }
        w.dropControl = { m -> m.kind == GroupV2Manager.KIND_HANDOFF_VALUES }
        // Freeze: a hand-off to B is open.
        val st = rec(a, gid)
        st.v3!!.handoff = GroupV3Handoff(rec(b, gid).ownPub, ByteArray(16) { 1 }, st.version + 1L, w.now, w.now, false)
        GroupV2Store(a.vault).putGroup(st)
        a.kill()
        a.mgr.onControl(join.fromContact, gid, join.kind, join.body)
        val dPub = rec(d, gid).ownPub
        assertFalse(rec(a, gid).v3!!.table!!.holds(dPub), "join not taken")
        assertTrue(rec(a, gid).invites.none { it.pub?.contentEquals(dPub) == true })
        a.mgr.onControl(key.fromContact, gid, key.kind, key.body)
        assertTrue(rec(a, gid).keyReqs.none { it.newPub != null }, "key answer not taken")
        val members = rec(a, gid).members.size
        try {
            GroupV3DebugKnobs.absenceOverrideMs = 0L
            w.now += 1
            a.mgr.refresh(gid)
        } finally {
            GroupV3DebugKnobs.absenceOverrideMs = null
        }
        assertEquals(members, rec(a, gid).members.size)
        assertTrue(rec(a, gid).removals.isEmpty(), "no absence removal")
        assertNotNull(rec(a, gid).v3!!.handoff)
        assertFalse(c.mgr.groupStatus(gid).shutOut)
    }

    // ------------------------------------------------------------ self-heal under a relay roll-back

    @Test
    fun selfHeal_afterARelayRollback_sealsAboveTheInstalledVersion() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all) = three(w)
        val (a, b, c) = all
        a.mgr.renewNow(gid); w.settle(gid)
        val v = rec(a, gid).version
        val oldInbox = a.mgr.deliveryInboxes().single().inboxId
        // The relay is rolled back to before the last roster.
        while (w.relay.state(gid)!!.version >= v) w.relay.rollback(gid, 1)
        w.relay.loseInbox(oldInbox)
        a.mgr.refresh(gid); w.settle(gid)
        assertTrue(a.mgr.deliveryInboxes().single().inboxId != oldInbox, "healed: a new slot with a new inbox")
        assertTrue(rec(a, gid).version > v, "sealed above the installed version")
        assertChainsAgree(gid, a, listOf(b, c))
        allTalk(gid, all, "heal")
    }

    // ------------------------------------------------------------ debug override

    @Test
    fun absenceOverride_ignoredOutsideADebugBuild() {
        assertNull(GroupV3Absence.overrideFor(false, 5L))
        assertEquals(5L, GroupV3Absence.overrideFor(true, 5L))
        assertNull(GroupV3Absence.overrideFor(true, null))
    }
}
