package com.vg.run

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// GroupV2 scenarios: offline members across rosters and hand-offs, removal,
// leave → stale → re-roster, blob reordering / duplication / loss, a full inbox,
// a lying relay (old roster, withheld roster, tampered rosters and messages),
// lost delivery inboxes (member and admin), relay roll-back by 1 and 5 roster
// versions, and the seeded 1 000-message run with kills and lost answers.
// ---------------------------------------------------------------------------

class GroupV2ScenarioTest {

    private fun slotOf(p: GroupV2Phone, gid: String) = p.mgr.memberNames(gid).first { it.isSelf }.slot

    private fun talk(gid: String, from: GroupV2Phone, text: String, to: List<GroupV2Phone>) {
        assertEquals(GroupV2SendStatus.DELIVERED, from.mgr.sendDetailed(gid, text).status, "send $text by ${from.name}")
        for (p in to) { p.drain(gid); assertTrue(text in p.texts(gid), "${p.name} got $text") }
    }

    private fun renew(w: GroupV2World, admin: GroupV2Phone, gid: String) {
        w.now += GroupV2Manager.RENEW_MS
        val v = w.relay.state(gid)!!.version
        admin.mgr.refresh(gid)
        assertTrue(w.relay.state(gid)!!.version > v, "renewal committed")
    }

    // ----------------------------------------------------- offline members

    @Test
    fun memberOffline_acrossFourRosters_catchesUpWithOneFetch() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        talk(gid, a, "before", listOf(b, c))
        // C is offline (no calls) while four weekly rosters land; A and B keep talking (B drains in between).
        // Four, not five: a format-8 admin removes a member after 30 days without a sign of life.
        repeat(4) { i ->
            w.now += GroupV2Manager.RENEW_MS
            a.mgr.refresh(gid)
            b.mgr.refresh(gid)
            talk(gid, a, "r$i", listOf(b))
        }
        val held = GroupV2Store.decodeState(gid, c.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!.version
        c.mgr.refresh(gid)
        val now = GroupV2Store.decodeState(gid, c.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!.version
        assertEquals(held + 4, now)
        c.drain(gid)
        // The newest roster's messages are readable; texts under rosters C never held cannot be
        // (the relay keeps only the newest roster — reported as a contract limitation).
        assertTrue("r3" in c.texts(gid))
        talk(gid, c, "back", listOf(a, b))
        assertEquals(GroupV2StatusKind.OK, c.mgr.groupStatus(gid).kind)
    }

    private fun handoffsWhileOffline(n: Int): Pair<GroupV2World, String> {
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c, d))
        // A format-8 hand-off sends its values over the pairwise channel: B and C must be contacts
        // that know each other's member keys.
        w.pair(b, c)
        w.settleTags(gid)
        talk(gid, a, "start", listOf(b, c, d))
        // A → B, then B and C alternate: the offline member's pin (A) appears only in the first record.
        val ring = listOf(a, b, c)
        var from = a
        repeat(n) {
            val to = if (from === b) c else b
            assertEquals(GroupV2OpResult.OK, from.handOff(gid, slotOf(to, gid)), "hand-off $it")
            to.mgr.refresh(gid)
            for (p in ring) p.mgr.refresh(gid)
            assertTrue(to.mgr.memberNames(gid).first { m -> m.isSelf }.isAdmin)
            from = to
        }
        return w to gid
    }

    @Test
    fun memberOffline_acrossOneTwoAndEightHandoffs_followsThePinChain() {
        if (!gv2Up()) return
        for (n in listOf(1, 2, 8)) {
            val (w, gid) = handoffsWhileOffline(n)
            val d = w.phone("D")
            d.mgr.refresh(gid)
            assertEquals(GroupV2StatusKind.OK, d.mgr.groupStatus(gid).kind, "after $n hand-offs")
            val admins = d.mgr.memberNames(gid).filter { it.isAdmin }
            assertEquals(1, admins.size)
            talk(gid, d, "d-after-$n", w.phones("A", "B", "C"))
            talk(gid, w.phone("A"), "a-after-$n", listOf(d))
        }
    }

    @Test
    fun memberOffline_acrossTwelveHandoffs_withHistory_followsEveryStep() {
        if (!gv2Up()) return
        // 5.2: one version at a time, every hand-off record is walked in its own roster.
        val (w, gid) = handoffsWhileOffline(12)
        val d = w.phone("D")
        d.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.OK, d.mgr.groupStatus(gid).kind)
        talk(gid, d, "d-after-12", w.phones("A", "B", "C"))
    }

    @Test
    fun memberOffline_acrossNineHandoffs_historyDropped_needsANewInvite() {
        if (!gv2Up()) return
        val (w, gid) = handoffsWhileOffline(9)
        w.relay.dropHistory(gid)
        val d = w.phone("D")
        d.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, d.mgr.groupStatus(gid).kind)
        assertEquals(GroupV2SendStatus.NOT_MEMBER, d.mgr.sendDetailed(gid, "x").status)
    }

    // ------------------------------------------------------- removal / leave

    @Test
    fun removal_cutsTheMemberOff_andRekeysTheRest() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        talk(gid, a, "all", listOf(b, c))
        val v0 = w.relay.state(gid)!!.version
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, slotOf(c, gid)))
        assertTrue(w.relay.state(gid)!!.version > v0)
        // The removed member's send and reads fail; it shows "removed".
        assertEquals(GroupV2SendStatus.NOT_MEMBER, c.mgr.sendDetailed(gid, "still here?").status)
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.groupStatus(gid).kind)
        b.mgr.refresh(gid)
        talk(gid, b, "without-c", listOf(a))
        c.drain(gid)
        assertFalse("without-c" in c.texts(gid))
        assertEquals(2, b.mgr.memberNames(gid).size)
        // History kept: the group row stays on the removed phone.
        assertNotNull(c.vault.getGroup(gid))
    }

    @Test
    fun leave_setsStale_adminReRosters() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        assertTrue(w.relay.state(gid)!!.stale)
        a.drain(gid) // the leaving notice
        val v = w.relay.state(gid)!!.version
        a.mgr.refresh(gid)
        assertFalse(w.relay.state(gid)!!.stale)
        assertTrue(w.relay.state(gid)!!.version > v)
        c.mgr.refresh(gid)
        assertEquals(setOf("A", "C"), c.names(gid))
        talk(gid, c, "two of us", listOf(a))
        assertFalse(b.mgr.isV2(gid))
    }

    @Test
    fun leaveThenImmediateInvite_reusesTheSlot_rosterHasTheNewcomer() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c))
        val bSlot = slotOf(b, gid)
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        // The admin invites D before it has re-rostered: the relay hands D B's freed slot.
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d)))
        w.deliver()
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid))
        w.deliver(); w.settle(gid)
        assertEquals(bSlot, slotOf(d, gid))
        assertEquals(setOf("A", "C", "D"), a.names(gid))
        talk(gid, d, "new-in-old-slot", listOf(a, c))
        talk(gid, c, "hello-d", listOf(a, d))
    }

    @Test
    fun leavingNotice_reachesTheOthersAsAnEvent() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        b.mgr.leave(gid)
        val r = a.mgr.drainDetailed(gid)
        assertTrue(r.events.any { it.kind == GroupV2EventKind.LEAVING_NOTICE && it.name == "B" })
        a.mgr.sendScreenshotNotice(gid)
    }

    // ------------------------------------------------ blobs: order, dups, loss

    @Test
    fun reorderedDuplicatedAndDroppedBlobs() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        repeat(10) { a.mgr.send(gid, "m$it") }
        val ib = b.mgr.deliveryInboxes().single().inboxId
        w.relay.shuffleInbox(ib, Random(7))
        w.relay.duplicateInbox(ib)
        w.relay.dropFromInbox(ib, 0)
        b.drain(gid)
        // Every text whose blob survived arrives exactly once; duplicates are dropped as repeats.
        val got = b.textList(gid)
        assertEquals(got.size, got.toSet().size)
        assertEquals(10, got.size, "the dropped blob still had its duplicate")
        assertEquals(0, b.sessionDuplicates)
        assertEquals(0, w.relay.queued(ib), "processed and dropped blobs are all acknowledged")
    }

    @Test
    fun fullInbox_skippedCountsAsUndelivered() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.relay.inboxMaxBlobs = 2
        a.mgr.send(gid, "1"); a.mgr.send(gid, "2")
        c.drain(gid)
        val r = a.mgr.send(gid, "3")
        assertEquals(1, r.delivered)
        assertEquals(2, r.total)
        assertEquals(1, r.undelivered)
        assertFalse(r.allDelivered)
    }

    // ------------------------------------------------------- lying relay

    @Test
    fun tamperedMessage_isDroppedAndAcknowledged() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        w.settleTags(gid)   // the joins' contact tags are read first, so the inbox holds only these three
        a.mgr.send(gid, "good-1"); a.mgr.send(gid, "evil"); a.mgr.send(gid, "good-2")
        val ib = b.mgr.deliveryInboxes().single().inboxId
        w.relay.tamperInbox(ib) { it == 1 }
        b.drain(gid)
        assertEquals(setOf("good-1", "good-2"), b.texts(gid))
        assertEquals(0, w.relay.queued(ib))
        talk(gid, a, "after", listOf(b))
    }

    @Test
    fun oldRoster_andTamperedStoredRoster_changeNothing() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val first = w.relay.rosterHistory(gid).first { it.first == 1 }
        w.relay.serveRoster[gid] = first
        renew(w, a, gid)
        w.relay.serveRoster.remove(gid)
        w.relay.serveRoster[gid] = first
        b.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind, "an old roster is ignored")
        w.relay.serveRoster.remove(gid)
        b.mgr.refresh(gid)
        talk(gid, b, "fine", listOf(a, c))
        // A tampered copy of the roster this phone already holds: STALE, nothing changes.
        w.relay.tamperStoredRoster(gid)
        c.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.OK, c.mgr.groupStatus(gid).kind)
    }

    @Test
    fun tamperedNewerRoster_putsTheGroupInNeedsANewInvite() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        renew(w, a, gid)
        w.relay.tamperStoredRoster(gid)
        b.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, b.mgr.groupStatus(gid).kind)
        assertEquals(GroupV2SendStatus.NOT_MEMBER, b.mgr.sendDetailed(gid, "x").status)
    }

    @Test
    fun withheldRoster_releasesWithoutAck_thenCatchesUp() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)   // nothing silent left queued: the count below is the one message
        renew(w, a, gid)
        c.mgr.refresh(gid)
        talk(gid, c, "under-new", listOf(a))
        w.relay.withholdRoster.add(gid)
        val r = b.mgr.drainDetailed(gid)
        assertTrue(r.stopped)
        assertTrue(r.messages.isEmpty())
        val ib = b.mgr.deliveryInboxes().single().inboxId
        assertEquals(1, w.relay.queued(ib), "released, not acknowledged")
        w.relay.withholdRoster.clear()
        b.drain(gid)
        assertEquals(setOf("under-new"), b.texts(gid))
        assertEquals(0, w.relay.queued(ib))
    }

    // ------------------------------------------------- lost delivery inboxes

    @Test
    fun memberInboxLost_needsANewInvite_thenComesBackWithHistoryKept() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val ib = b.mgr.deliveryInboxes().single().inboxId
        w.relay.loseInbox(ib)
        b.drain(gid)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, b.mgr.groupStatus(gid).kind)
        a.mgr.refresh(gid) // stale → re-roster without B
        assertEquals(2, a.mgr.memberNames(gid).size)
        c.mgr.refresh(gid)
        talk(gid, a, "without-b", listOf(c))
        // A new invite replaces B's identity for the same group id; the group row stays.
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(b)))
        w.deliver()
        assertTrue(b.mgr.pendingInvites().single().replacesExisting)
        assertEquals(GroupV2OpResult.OK, b.mgr.acceptInvite(gid))
        w.deliver(); w.settle(gid)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertNotNull(b.vault.getGroup(gid))
        talk(gid, b, "b-is-back", listOf(a, c))
        assertEquals(1, b.mgr.deliveryInboxes().size)
    }

    @Test
    fun removedThenInvitedAgain_whileOffline_theInviteWaitsUntilThePhoneKnowsItIsOut() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // B is offline: A removes it and invites it again before B has asked the relay anything.
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, a.mgr.memberNames(gid).first { it.name == "B" }.slot))
        c.mgr.refresh(gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(b)))
        // The invite reaches B first. B still believes it is a member: nothing is shown yet.
        w.deliver()
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertTrue(b.mgr.pendingInvites().isEmpty())
        // The relay tells B it is out: the invite that waited is there.
        b.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.REMOVED, b.mgr.groupStatus(gid).kind)
        assertTrue(b.mgr.pendingInvites().single().replacesExisting)
        assertEquals(GroupV2OpResult.OK, b.mgr.acceptInvite(gid))
        w.deliver(); w.settle(gid)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertEquals(3, a.mgr.memberNames(gid).size)
        talk(gid, b, "b-is-back-again", listOf(a, c))
    }

    @Test
    fun adminInboxLost_adminHealsItself_withANewSlot() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val oldInbox = a.mgr.deliveryInboxes().single().inboxId
        w.relay.loseInbox(oldInbox)
        a.mgr.refresh(gid)
        assertTrue(a.mgr.deliveryInboxes().single().inboxId != oldInbox, "a new delivery inbox")
        assertTrue(a.mgr.memberNames(gid).first { it.isSelf }.isAdmin)
        b.mgr.refresh(gid); c.mgr.refresh(gid)
        talk(gid, a, "healed", listOf(b, c))
        talk(gid, b, "to-healed", listOf(a, c))
        assertEquals(GroupV2StatusKind.OK, a.mgr.groupStatus(gid).kind)
    }

    @Test
    fun adminInboxLost_healsIntoADifferentSlot_chainsCopeWithTheNewOwnSlot() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        assertEquals(GroupV2OpResult.OK, a.handOff(gid, slotOf(c, gid)))
        c.mgr.refresh(gid)
        assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
        c.mgr.refresh(gid); a.mgr.refresh(gid)
        val oldSlot = slotOf(c, gid)
        w.relay.loseInbox(c.mgr.deliveryInboxes().single().inboxId)
        c.mgr.refresh(gid)
        val newSlot = slotOf(c, gid)
        assertTrue(newSlot != oldSlot, "own slot moved under the same member key")
        assertTrue(c.mgr.memberNames(gid).first { it.isSelf }.isAdmin)
        a.mgr.refresh(gid)
        talk(gid, c, "from-new-slot", listOf(a))
        talk(gid, a, "to-new-slot", listOf(c))
        // A restart over the vault continues the new own slot's chains.
        c.kill(); c.mgr.unlock()
        talk(gid, a, "after-restart", listOf(c))
        talk(gid, c, "after-restart-c", listOf(a))
    }

    @Test
    fun adminHeal_killedAtEveryStep_resumes() {
        if (!gv2Up()) return
        for (point in listOf("heal.chosen", "heal.minted", "heal.reserved", "heal.joined", "roster.sealed", "roster.put", "roster.installed")) {
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val gid = w.formGroup(a, listOf(b, c))
            assertEquals(GroupV2OpResult.OK, a.handOff(gid, slotOf(c, gid)))
            c.mgr.refresh(gid)
            assertEquals(GroupV2OpResult.OK, b.mgr.leave(gid))
            c.mgr.refresh(gid); a.mgr.refresh(gid)
            w.relay.loseInbox(c.mgr.deliveryInboxes().single().inboxId)
            assertTrue(c.runKilledAt(point) { c.mgr.refresh(gid) }, point)
            c.mgr.resumePending()
            c.mgr.refresh(gid)
            assertTrue(c.mgr.memberNames(gid).first { it.isSelf }.isAdmin, point)
            assertEquals(1, c.mgr.deliveryInboxes().size, point)
            a.mgr.refresh(gid)
            talk(gid, c, "healed-$point", listOf(a))
            talk(gid, a, "back-$point", listOf(c))
            // Exactly two bound slots: no orphaned reservation or join from the interrupted heal.
            assertEquals(2, w.relay.state(gid)!!.slots.count { it.state == "ACTIVE" }, point)
            assertEquals(0, w.relay.state(gid)!!.slots.count { it.state == "JOINED" }, point)
        }
    }

    @Test
    fun adminInboxLost_discoveredByADrain_alsoHeals() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        w.relay.loseInbox(a.mgr.deliveryInboxes().single().inboxId)
        a.drain(gid)
        b.mgr.refresh(gid)
        talk(gid, b, "x", listOf(a))
    }

    // ---------------------------------------------------------- roll-back

    private fun rollbackScenario(commits: Int) {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c))
        // Renewals so there is history to roll back over; D joins in the LAST commit.
        repeat(commits - 1) { renew(w, a, gid); b.mgr.refresh(gid); c.mgr.refresh(gid) }
        a.mgr.invite(gid, a.contactOf(d)); w.deliver()
        d.mgr.acceptInvite(gid); w.deliver(); w.settle(gid)
        talk(gid, a, "pre", listOf(b, c, d))
        val held = w.relay.state(gid)!!.version
        w.relay.rollback(gid, commits)
        assertEquals(held - commits, w.relay.state(gid)!!.version)
        // A member neither accepts the lower version nor posts; it waits for the admin.
        val r = b.mgr.sendDetailed(gid, "while-behind")
        assertEquals(GroupV2SendStatus.WAITING_FOR_ADMIN, r.status)
        assertEquals(GroupV2StatusKind.WAITING_FOR_ADMIN, b.mgr.groupStatus(gid).kind)
        // The admin heals with held + 1 for the slots the relay still has.
        a.mgr.refresh(gid)
        assertEquals(held + 1, w.relay.state(gid)!!.version)
        assertEquals(listOf("D"), a.mgr.groupStatus(gid).needNewInvite)
        // Members carry on.
        b.mgr.refresh(gid); c.mgr.refresh(gid)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        talk(gid, b, "after-heal", listOf(a, c))
        // D's slot is gone: D cannot continue and sees it.
        d.mgr.refresh(gid)
        assertTrue(d.mgr.groupStatus(gid).kind in setOf(GroupV2StatusKind.REMOVED, GroupV2StatusKind.NEEDS_NEW_INVITE))
        // D comes back through a new invite, history (the group row) kept.
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid)); w.deliver(); w.settle(gid)
        assertNotNull(d.vault.getGroup(gid))
        assertTrue(a.mgr.groupStatus(gid).needNewInvite.isEmpty())
        talk(gid, d, "d-back", listOf(a, b, c))
    }

    @Test
    fun relayRolledBackByOneRosterVersion() = rollbackScenario(1)

    @Test
    fun relayRolledBackByFiveRosterVersions() = rollbackScenario(5)

    // ------------------------------------- revision 4: no loss across rosters

    @Test
    fun memberOffline_acrossTwoFiveAndTwelveRosters_receivesEveryMessageInOrder() {
        if (!gv2Up()) return
        for (n in listOf(2, 5, 12)) for (refreshFirst in listOf(false, true)) {
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val gid = w.formGroup(a, listOf(b, c))
            val expect = ArrayList<String>()
            // C is offline; a message under every version, a roster after each.
            for (i in 0..n) {
                val t = "n$n-v$i"
                assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, t).status)
                expect.add(t)
                if (i < n) { assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid)); b.mgr.refresh(gid) }
            }
            // A refresh first must not throw away the keys of versions whose blobs still wait.
            if (refreshFirst) c.mgr.refresh(gid)
            val got = c.drain(gid)
            assertEquals(expect, got, "n=$n refreshFirst=$refreshFirst: every message, in order")
            assertEquals(0, c.sessionDuplicates)
            assertEquals(GroupV2StatusKind.OK, c.mgr.groupStatus(gid).kind)
            talk(gid, c, "back-$n", listOf(a, b))
        }
    }

    @Test
    fun lostLeaseAnswer_whileOneThreeAndSixRostersLand_nothingLostNothingDoubled() {
        if (!gv2Up()) return
        for (k in listOf(1, 3, 6)) {
            val w = GroupV2World()
            val (a, b) = w.phones("A", "B")
            val gid = w.formGroup(a, listOf(b))
            val expect = HashSet<String>()
            repeat(3) { a.mgr.send(gid, "early-$it"); expect.add("early-$it") }
            val ib = b.mgr.deliveryInboxes().single().inboxId
            var dropped = false
            // B's leased retrieve is applied but its answer dies: those blobs hide for 60 s.
            w.relay.faults = { r -> if (!dropped && r.op == "GET lease" && r.path.contains(ib)) { dropped = true; FakeFault.DROP_RESPONSE } else null }
            assertTrue(b.drain(gid).isEmpty())
            w.relay.faults = { null }
            repeat(k) { i ->
                assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
                a.mgr.send(gid, "r$k-$i"); expect.add("r$k-$i")
                b.mgr.refresh(gid)
                b.drain(gid)
            }
            w.now += 61_000
            b.drain(gid)
            assertEquals(expect, b.texts(gid), "k=$k")
            assertEquals(expect.size, b.textList(gid).size)
            assertEquals(0, b.sessionDuplicates)
            assertEquals(0, w.relay.queued(ib))
        }
    }

    @Test
    fun newMemberAddedAtV_firstOnlineAfterTwoMoreRosters_receivesAllThree() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, d) = w.phones("A", "B", "D")
        val gid = w.formGroup(a, listOf(b))
        a.mgr.invite(gid, a.contactOf(d)); w.deliver()
        d.mgr.acceptInvite(gid)
        w.deliver()                         // A commits version v with D in it; D goes offline now
        assertTrue(d.activeAt(gid))
        a.mgr.send(gid, "under-v")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-v1")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-v2")
        d.mgr.refresh(gid)                  // the join walk: from oldest, first acceptable, then up
        assertEquals(GroupV2StatusKind.OK, d.mgr.groupStatus(gid).kind)
        assertEquals(listOf("under-v", "under-v1", "under-v2"), d.drain(gid))
    }

    @Test
    fun historyDroppedByTheRelay_continuesFromOldest_losesOnlyTheMissingVersions() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        a.mgr.send(gid, "under-held")
        a.mgr.renewNow(gid); a.mgr.send(gid, "gone-1")
        a.mgr.renewNow(gid); a.mgr.send(gid, "gone-2")
        a.mgr.renewNow(gid); a.mgr.send(gid, "kept-3")
        val cur = w.relay.state(gid)!!.version
        w.relay.dropHistory(gid, keepFrom = cur)
        b.drain(gid)
        assertEquals(setOf("under-held", "kept-3"), b.texts(gid))
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        talk(gid, b, "still-in", listOf(a))
    }

    @Test
    fun skippedVersionInTheMiddleOfTheHistory_memberAdvancesThroughEveryServedVersion() {
        if (!gv2Up()) return
        // The coordinator's shape (1, 2, then 6 after a roll-back heal, then 7), shifted by one
        // because the member joins at 2: B holds 2, the relay ends with 2, 3, 7, 8 (4..6 lost by
        // the roll-back), and B advances 3 → 7 → 8 reading the messages of each.
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val held = w.relay.state(gid)!!.version
        assertEquals(2, held)
        a.mgr.send(gid, "under-2")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-3")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-4")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-5")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-6")
        w.relay.rollback(gid, 3)                       // the relay is back at 3
        assertEquals(3, w.relay.state(gid)!!.version)
        a.mgr.refresh(gid)                             // heal: held 6 + 1 = 7, skipping 4..6 on the relay
        assertEquals(7, w.relay.state(gid)!!.version)
        a.mgr.send(gid, "under-7")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-8")
        assertEquals(listOf(1, 2, 3, 7), w.relay.state(gid)!!.history.map { it.version })
        b.drain(gid)
        assertEquals(setOf("under-2", "under-3", "under-7", "under-8"), b.texts(gid))
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        talk(gid, b, "after", listOf(a))
    }

    @Test
    fun replacedRosterNotKeptByTheRelay_behavesLikeDroppedHistory() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        a.mgr.send(gid, "under-held")
        w.relay.historyNotKept.add(gid)                // the relay-wide history pool is full
        a.mgr.renewNow(gid); a.mgr.send(gid, "gone-1")
        a.mgr.renewNow(gid); a.mgr.send(gid, "gone-2")
        w.relay.historyNotKept.remove(gid)
        a.mgr.renewNow(gid); a.mgr.send(gid, "kept-3")
        b.drain(gid)
        // Only the rosters replaced while the pool was full are missing: "gone-1" is lost, "gone-2"'s
        // roster was replaced after the pool recovered and is still served.
        assertEquals(setOf("under-held", "gone-2", "kept-3"), b.texts(gid))
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        talk(gid, b, "still-in", listOf(a))
    }

    @Test
    fun groupFormedByTwentyJoins_adminNeverDrains_earlyMemberOffline_noDeferral_nothingLost() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val admin = w.phone("A")
        val joiners = (1..20).map { w.phone("M$it") }
        val diag = ArrayList<String>()
        for (p in listOf(admin) + joiners) p.mgr.onDiag = { d -> if ("deferred" in d) diag.add("${p.name}: $d") }
        val gid = admin.mgr.create("Twenty", emptyList()).groupId!!
        val sent = ArrayList<Pair<String, Set<String>>>()   // in send order: text → recipients
        fun members() = (listOf(admin) + joiners).filter { it.activeAt(gid) }
        fun send(p: GroupV2Phone, t: String) {
            val o = p.mgr.sendDetailed(gid, t)
            assertEquals(GroupV2SendStatus.DELIVERED, o.status, "send $t by ${p.name}")
            sent.add(t to members().filter { it !== p }.map { it.name }.toSet())
        }
        val offline = joiners[0]
        for ((i, j) in joiners.withIndex()) {
            assertEquals(GroupV2OpResult.OK, admin.mgr.invite(gid, admin.contactOf(j)), "invite ${j.name}")
            w.deliver()
            assertEquals(GroupV2OpResult.OK, j.mgr.acceptInvite(gid))
            w.deliver()                                   // the admin commits a roster with the joiner (never deferred)
            assertTrue(j.activeAt(gid), "${j.name} joined at once")
            j.mgr.refresh(gid)
            // Texts under every version: the admin, and an online earlier member.
            send(admin, "a$i")
            if (i > 1) send(joiners[1 + (i * 7) % i], "m$i")
            assertTrue(offline.activeAt(gid))
        }
        assertTrue(diag.isEmpty(), "nothing was deferred: $diag")
        assertEquals(21, members().size)
        // Everyone drains now (the admin for the first time, the early member back from offline).
        for (p in listOf(admin) + joiners) p.drain(gid)
        for (p in listOf(admin) + joiners) {
            val expect = sent.filter { p.name in it.second }.map { it.first }
            assertEquals(expect, p.received[gid]?.let { _ -> p.drainOrder[gid] } ?: emptyList<String>(), "${p.name}: every text, once, in order")
        }
    }

    @Test
    fun tamperedIntermediateRoster_isSkippedOnceToTheNewest_groupStaysOk() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val h = w.relay.state(gid)!!.version
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-tampered")
        a.mgr.renewNow(gid); a.mgr.send(gid, "under-newest")
        w.relay.tamperHistory(gid, h + 1)
        b.drain(gid)
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertTrue("under-newest" in b.texts(gid))
        talk(gid, b, "fine", listOf(a))
    }

    @Test
    fun killAtEveryStepInsideAMultiVersionAdvance_resumes() {
        if (!gv2Up()) return
        for (viaRefresh in listOf(false, true)) for (hit in 1..4) {
            val w = GroupV2World()
            val (a, b) = w.phones("A", "B")
            val gid = w.formGroup(a, listOf(b))
            val expect = ArrayList<String>()
            for (i in 0..4) {
                a.mgr.send(gid, "k$i"); expect.add("k$i")
                if (i < 4) a.mgr.renewNow(gid)
            }
            assertTrue(b.runKilledAt("fetch.installed", hit) { if (viaRefresh) b.mgr.refresh(gid) else b.drain(gid) }, "hit $hit")
            b.mgr.resumePending()
            w.now += 61_000
            b.drain(gid)
            assertEquals(expect.toSet(), b.texts(gid), "viaRefresh=$viaRefresh hit=$hit")
            assertEquals(expect.size, b.textList(gid).size)
            assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        }
    }

    @Test
    fun relayRolledBackPastTheAdminRotation_newAdminRecoversWithTheKeptCapability() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.pair(b, c); w.settleTags(gid)                     // B hands on to C later (pairwise values)
        assertEquals(GroupV2OpResult.OK, a.handOff(gid, slotOf(b, gid)))
        b.mgr.refresh(gid)                                  // accepts + rotates
        val rotated = w.relay.state(gid)!!.adminCap
        w.relay.rollback(gid, 0)                            // back to the snapshot of the hand-off commit
        assertTrue(w.relay.state(gid)!!.adminCap != rotated, "the relay lost the rotation")
        assertEquals(GroupV2OpResult.OK, b.mgr.renewNow(gid))
        assertEquals(rotated, w.relay.state(gid)!!.adminCap, "rotated again to the same new value")
        c.mgr.refresh(gid); a.mgr.refresh(gid)
        talk(gid, c, "after-recovery", listOf(a, b))
        // The kept value dies with the next hand-off.
        assertEquals(GroupV2OpResult.OK, b.handOff(gid, slotOf(c, gid)))
        val raw = b.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!
        assertEquals(null, GroupV2Store.decodeState(gid, raw)!!.adminCapKept)
    }

    @Test
    fun handOffThenTheOldAdminLeavesAtOnce_theNewAdminDropsIt() {
        if (!gv2Up()) return
        // The sequence of the physical run of 2026-11-28 (cross:multi3 step 12): A removes C and
        // hands off to B; B invites C again; B hands off to C and leaves as a plain member.
        // C, the new admin, must end with a two-member group it still administers.
        for (successorRefreshes in 0..2) for (leaverRefreshes in 0..2) {
            val tag = "successorRefreshes=$successorRefreshes leaverRefreshes=$leaverRefreshes"
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val gid = w.formGroup(a, listOf(b, c))
            assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, a.mgr.memberNames(gid).first { it.name == "C" }.slot), tag)
            b.mgr.refresh(gid); c.mgr.refresh(gid)
            assertEquals(GroupV2OpResult.OK, a.handOff(gid, slotOf(b, gid)), tag)
            b.mgr.refresh(gid); a.mgr.refresh(gid)
            assertEquals(GroupV2OpResult.OK, b.mgr.invite(gid, b.contactOf(c)), tag)
            w.deliver()
            c.drain(gid)
            assertTrue(c.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING), tag)
            w.deliver(); w.settle(gid)
            assertEquals(3, b.mgr.memberNames(gid).size, tag)
            assertEquals(GroupV2OpResult.OK, b.handOff(gid, slotOf(c, gid)), tag)
            repeat(successorRefreshes) { c.mgr.refresh(gid) }
            // The one that handed off keeps its group screen open: it drains and refreshes before it leaves.
            repeat(leaverRefreshes) { b.drain(gid); b.mgr.refresh(gid) }
            val requestsBefore = w.relay.requests
            assertTrue(b.mgr.leave(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING), tag)
            assertTrue(w.relay.requests > requestsBefore, "the leave reached the relay ($tag)")
            repeat(4) { c.mgr.refresh(gid); a.mgr.refresh(gid); b.mgr.resumePending(); w.deliver() }
            assertFalse(b.mgr.isV2(gid), tag)
            assertEquals(2, c.mgr.memberNames(gid).size, "the new admin dropped the one that left ($tag)")
            assertEquals(2, a.mgr.memberNames(gid).size, tag)
            assertTrue(c.mgr.memberNames(gid).first { it.isSelf }.isAdmin, tag)
            talk(gid, c, "two-left-$successorRefreshes-$leaverRefreshes", listOf(a))
        }
    }

    @Test
    fun lapsedReservation_invitee_deletesItsMintedInbox() {
        if (!gv2Up()) return
        for (kill in listOf(false, true)) {
            val w = GroupV2World()
            val (a, b, d) = w.phones("A", "B", "D")
            val gid = w.formGroup(a, listOf(b))
            a.mgr.invite(gid, a.contactOf(d)); w.deliver()
            val g = w.relay.state(gid)!!
            g.slots.first { it.state == "RESERVED" }.reservedUntil = 0      // the reservation lapses
            val before = w.relay.inboxes.keys.toSet()
            if (kill) {
                assertTrue(d.runKilledAt("accept.lapsed") { d.mgr.acceptInvite(gid) })
                d.mgr.resumePending()
            } else d.mgr.acceptInvite(gid)
            assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, d.mgr.groupStatus(gid).kind)
            // A refused join alone deletes nothing (S-H1: it may be a relay that does not know its
            // groups just now); the minted inbox goes once the reservation cannot exist any more.
            assertEquals(1, d.mgr.deliveryInboxes().size, "kill=$kill")
            d.mgr.sweepAll()
            assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, d.mgr.groupStatus(gid).kind)
            w.now += GroupV2Manager.RESERVATION_MS
            d.mgr.resumePending()
            assertTrue(d.mgr.deliveryInboxes().isEmpty(), "kill=$kill")
            assertEquals(before, w.relay.inboxes.keys.toSet(), "the minted inbox is gone at the relay")
        }
    }

    // --------------------------------------------- the seeded 1 000-message run

    @Test
    fun thousandMessages_membersAddedAndRemoved_randomKillsAndLostAnswers_exactlyOnce() {
        if (!gv2Up()) return
        // Seeded: a failure names its seed and replays exactly.
        for (seed in listOf(20261128, 7, 42, 99, 314159)) {
            try { thousandMessages(seed) } catch (e: Throwable) { throw AssertionError("seed $seed: ${e.message}", e) }
        }
    }

    private fun thousandMessages(seed: Int) {
        val w = GroupV2World(seed)
        val rnd = Random(seed)
        val phones = w.phones("A", "B", "C", "D", "E", "F", "G")
        val admin = phones[0]
        val gid = w.formGroup(admin, phones.subList(1, 5))
        val drops = HashMap<String, Int>()
        val diag = ArrayList<String>()
        fun hook() { for (q in phones) { q.mgr.onDrop = { r -> drops["${q.name}:$r"] = (drops["${q.name}:$r"] ?: 0) + 1 }; q.mgr.onDiag = { d -> diag.add("${q.name}: $d"); if (diag.size > 40) diag.removeAt(0) } } }
        hook()
        var lastDropped = false
        w.relay.faults = { r ->
            val lossy = r.op == "POST post" || r.op == "GET lease" || r.op == "POST ack" || r.op == "PUT roster" || r.op == "GET roster"
            if (lossy && !lastDropped && rnd.nextInt(100) < 6) { lastDropped = true; FakeFault.DROP_RESPONSE } else { lastDropped = false; null }
        }
        fun members() = phones.filter { it.activeAt(gid) }
        fun refreshAll() { for (q in phones) if (q.mgr.isV2(gid)) q.mgr.refresh(gid) }
        val sent = HashMap<String, Set<String>>()
        val notes = HashMap<String, String>()
        var notLost = 0
        var i = 0
        var guard = 0
        var removals = 0
        var additions = 0
        while (i < 1000 && guard++ < 30_000) {
            w.now += 1_000
            val roll = rnd.nextInt(100)
            when {
                roll < 52 -> {
                    val m = members()
                    val p = m[rnd.nextInt(m.size)]
                    val text = "t$i"
                    val kill = if (rnd.nextInt(100) < 4) listOf("send.sealed", "send.posted")[rnd.nextInt(2)] else null
                    var delivered = false
                    if (kill != null) {
                        var st: GroupV2SendStatus? = null
                        val loudBefore = w.relay.loudPostsApplied
                        val died = p.runKilledAt(kill) { st = p.mgr.sendDetailed(gid, text).status }
                        hook()
                        val took = w.relay.loudPostsApplied > loudBefore
                        val posts = w.relay.loudPostsApplied
                        p.mgr.resumePending()
                        // Message content is never persisted (2026-12-09): nothing is posted again.
                        assertEquals(posts, w.relay.loudPostsApplied, "a cut-off send is never posted again")
                        if (died && !took) {
                            // Killed before the relay took it: reported to the user as "may not have
                            // been delivered"; never received by anyone.
                            notLost++
                            sent[text] = emptySet()
                            i++
                            continue
                        }
                        notes[text] = "kill=$kill died=$died st=$st took=$took by=${p.name}"
                        delivered = died || st == GroupV2SendStatus.DELIVERED
                    }
                    var tries = 0
                    val seen = ArrayList<String>()
                    while (!delivered && tries++ < 15) {
                        diag.clear()
                        val o = p.mgr.sendDetailed(gid, text)
                        val dsend = diag.filter { it.startsWith(p.name) }.toList()
                        if (o.status == GroupV2SendStatus.DELIVERED) delivered = true
                        else {
                            val rec = GroupV2Store.decodeState(gid, p.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!
                            val hist = w.relay.state(gid)!!.history.map { it.version }
                            seen.add("${o.status}/held=${rec.version}/slot=${rec.ownSlot}/und=${rec.undelivered}/v=${w.relay.state(gid)?.version}/hist=$hist/q=${w.relay.queued(rec.inboxId!!)}/rb=${rec.relayBehind}/st=${rec.status}/d=$dsend")
                            w.now += 30_000; refreshAll(); diag.clear(); p.drain(gid)   // the user tries again a little later
                            seen.add("drain:" + diag.filter { it.startsWith(p.name) } + " qAfter=" + w.relay.queued(p.mgr.deliveryInboxes().first { it.groupId == gid }.inboxId) + " leased=" + w.relay.inboxes[p.mgr.deliveryInboxes().first { it.groupId == gid }.inboxId]!!.blobs.map { it.token != null && it.leaseUntil > w.now })
                        }
                    }
                    assertTrue(delivered, "send $text by ${p.name}: $seen diag=${diag.takeLast(10)}")
                    sent[text] = members().filter { it !== p }.map { it.name }.toSet()
                    if (text !in notes) notes[text] = "by=${p.name} tries=$tries"
                    i++
                }
                roll < 85 -> {
                    val p = phones[rnd.nextInt(phones.size)]
                    if (!p.mgr.isV2(gid)) continue
                    val kill = if (rnd.nextInt(100) < 5) listOf("drain.leased", "drain.persisted", "fetch.installed")[rnd.nextInt(3)] else null
                    if (kill != null) { p.runKilledAt(kill) { p.drain(gid) }; hook() } else p.drain(gid)
                }
                roll < 90 -> {
                    // DRAIN_FIRST: the renewal would evict a kept version while blobs wait — the UI drains, then renews.
                    var r = admin.mgr.renewNow(gid)
                    var n = 0
                    while (r != GroupV2OpResult.OK && n++ < 5) {
                        if (r == GroupV2OpResult.DRAIN_FIRST) { w.now += 61_000; admin.drain(gid) } else admin.mgr.resumePending()
                        r = admin.mgr.renewNow(gid)
                    }
                    refreshAll()
                }
                roll < 93 -> {
                    // Remove a random non-admin member (keep at least 3).
                    val m = members().filter { it !== admin }
                    if (m.size < 3) continue
                    val x = m[rnd.nextInt(m.size)]
                    val slot = x.mgr.memberNames(gid).first { it.isSelf }.slot
                    admin.drain(gid)   // a removal is never deferred: the admin's screen has read its inbox
                    // KNOWN GAP (reported): once removed, X's member capability is dead, so X can never
                    // read a roster it had not fetched yet; blobs sealed under it stay unreadable. X is
                    // online here, reads its inbox and follows the roster before the removal lands.
                    var cu = 0
                    do {
                        w.now += 61_000; x.drain(gid); x.mgr.refresh(gid)
                        val held = GroupV2Store.decodeState(gid, x.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!.version
                    } while (held < w.relay.state(gid)!!.version && cu++ < 6)
                    var n = 0
                    while (x.activeAt(gid) && n++ < 6) { admin.mgr.removeMember(gid, slot); admin.mgr.resumePending() }
                    assertFalse(x.activeAt(gid), "removed")
                    removals++
                    refreshAll()
                }
                roll < 96 -> {
                    // Add a phone that is not a member (new, or removed earlier).
                    val out = phones.filter { it !== admin && !it.activeAt(gid) }
                    if (out.isEmpty()) continue
                    val x = out[rnd.nextInt(out.size)]
                    // A removed phone reads what it still has before it accepts again (accepting replaces its identity).
                    w.now += 61_000
                    if (x.mgr.isV2(gid)) x.drain(gid)
                    var n = 0
                    val trace = ArrayList<String>()
                    while (!x.activeAt(gid) && n++ < 20) {
                        diag.clear()
                        val ir = admin.mgr.invite(gid, admin.contactOf(x)); w.deliver()
                        var ar: GroupV2OpResult? = null
                        if (x.mgr.pendingInvites().any { it.groupId == gid }) {
                            ar = x.mgr.acceptInvite(gid)
                            // A lease whose settlement was lost holds for the relay's longest lease (review 7baa237).
                            if (ar == GroupV2OpResult.DRAIN_FIRST || ar == GroupV2OpResult.RETRY_LATER) { w.now += GroupV2Manager.LEASE_UNKNOWN_MS + 1; x.drain(gid); ar = x.mgr.acceptInvite(gid) }
                        }
                        w.deliver(); admin.mgr.refresh(gid); x.mgr.resumePending()
                        if (!x.activeAt(gid)) { w.now += 61_000; admin.drain(gid); admin.mgr.refresh(gid) }
                        trace.add("inv=$ir acc=$ar xs=${x.mgr.groupStatus(gid).kind} d=${diag.takeLast(4)}")
                    }
                    if (!x.activeAt(gid)) println("DEBUG add ${x.name}: $trace")
                    assertTrue(x.activeAt(gid), "added")
                    additions++
                    refreshAll()
                }
                roll < 98 -> { val p = phones[rnd.nextInt(phones.size)]; p.kill(); hook(); p.mgr.resumePending(); p.mgr.unlock() }
                else -> phones[rnd.nextInt(phones.size)].mgr.scrubInMemory()
            }
        }
        assertEquals(1000, i)
        assertTrue(removals > 0 && additions > 0, "membership changed during the run")
        println("RUN seed=$seed removals=$removals additions=$additions reportedNotDelivered=$notLost")
        w.relay.faults = { null }
        w.now += 61_000
        for (p in phones) { p.mgr.resumePending(); repeat(3) { if (p.mgr.isV2(gid)) p.drain(gid) } }
        for (p in phones) {
            val expect = sent.filterValues { p.name in it }.keys
            if (expect != p.texts(gid)) {
                val missing = (expect - p.texts(gid)).sortedBy { it.drop(1).toInt() }
                println("DEBUG seed=$seed ${p.name} status=${p.mgr.groupStatus(gid)} missing=${missing.size} first=${missing.take(6).map { it + "{" + notes[it] + "}" }} extra=${(p.texts(gid) - expect).take(6)} drops=$drops")
            }
            assertEquals(expect, p.texts(gid), "${p.name} received exactly what was sent to it while a member")
            assertEquals(p.textList(gid).size, p.texts(gid).size, "${p.name}: one copy each")
        }
    }
}
