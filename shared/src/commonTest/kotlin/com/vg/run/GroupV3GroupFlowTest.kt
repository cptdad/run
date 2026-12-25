package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Rún 3.0 build stage 3b: format-8 relay groups driven through GroupV2Manager
// against the fake relay. Every roster is wrapped per member under that member's
// one-way key chain; the tests read the STORED group records back (decoded from
// the vault) to show what a copy of a phone's vault could and could not open.
// ---------------------------------------------------------------------------

class GroupV3GroupFlowTest {

    private fun rec(p: GroupV2Phone, gid: String): GroupV2State =
        (GroupV2Store(p.vault).readGroup(gid) as GroupV2Read.Present).state

    private fun gidBytes(gid: String) = GroupV2Wire.groupIdBytes(gid)!!

    private fun exchange(gid: String, from: GroupV2Phone, text: String, to: List<GroupV2Phone>) {
        val r = from.mgr.sendDetailed(gid, text)
        assertEquals(GroupV2SendStatus.DELIVERED, r.status, "send by ${from.name}")
        for (p in to) {
            p.drain(gid)
            assertTrue(text in p.texts(gid), "${p.name} got $text")
        }
    }

    private fun allTalk(gid: String, phones: List<GroupV2Phone>, tag: String) {
        for (p in phones) exchange(gid, p, "$tag-${p.name}", phones - p)
    }

    /**
     * The admin's table and every phone's own chain agree: each phone holds its chain at
     * `installed + 1`, and the admin's table holds the very same value for that key.
     */
    private fun assertChainsAgree(gid: String, admin: GroupV2Phone, members: List<GroupV2Phone>) {
        val a = rec(admin, gid)
        val t = a.v3!!.table!!
        assertEquals(a.version, t.installedVersion, "table at the installed version")
        for (p in listOf(admin) + members) {
            val r = rec(p, gid)
            assertEquals(a.version, r.version, "${p.name} installed the admin's version")
            val own = r.v3!!.ownChain!!
            assertEquals(r.version + 1L, own.index, "${p.name} holds its chain at installed + 1")
            val held = assertNotNull(t.get(r.ownPub), "admin holds ${p.name}'s chain")
            assertTrue(held.sameAs(own), "admin and ${p.name} committed the same next value")
            assertFalse(r.v3!!.shutOut, "${p.name} not shut out")
        }
    }

    private fun threeGroup(w: GroupV2World): Triple<String, List<GroupV2Phone>, GroupV2Phone> {
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        return Triple(gid, listOf(a, b, c), a)
    }

    // ------------------------------------------------------------ create → invite → accept → talk

    @Test
    fun formatEight_threePhones_createInviteAcceptPostRead() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        for (p in all) assertEquals(GroupV2StatusKind.OK, p.mgr.groupStatus(gid).kind, p.name)
        allTalk(gid, all, "m")
        // The relay holds a format-8 roster: "RG2R" then the format byte 8.
        val blob = w.relay.state(gid)!!.roster!!
        assertEquals(GroupV2Wire.ROSTER_FMT_V3, blob[4].toInt())
        assertNotNull(GroupV2Wire.decodeRosterBlob(blob))
        // 2.0's roster header (format byte 1) is refused.
        assertNull(GroupV2Wire.decodeRosterBlob(blob.copyOf().also { it[4] = 1 }), "an older-format roster is refused")
        // Every record is format 8.
        for (p in all) {
            val r = rec(p, gid)
            assertNotNull(r.v3, p.name)
            assertEquals(GroupV2Store.STATE_FMT_V8, decodeBase64(p.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)[4].toInt(), p.name)
        }
        assertChainsAgree(gid, a, all - a)
        assertEquals("format=8;role=admin;chain=1;members=3", a.mgr.debugV3GroupState(gid))
        assertEquals("format=8;role=member;chain=1;members=3", all[1].mgr.debugV3GroupState(gid))
    }

    @Test
    fun anUnknownGroup_debugStateIsNull() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        w.formGroup(a, listOf(b))
        assertNull(a.mgr.debugV3GroupState("Z".repeat(32)))
    }

    // ------------------------------------------------------------ every admin roster path

    @Test
    fun everyAdminRosterPath_sealsAndInstalls_withTheSameNextValue() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val gid = w.formGroup(a, listOf(b, c))
        assertChainsAgree(gid, a, listOf(b, c))
        // Invite accept (a later member).
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d)))
        w.deliver()
        d.mgr.acceptInvite(gid); w.deliver(); w.settle(gid)
        assertChainsAgree(gid, a, listOf(b, c, d))
        // Fresh roster (the renewal path).
        val v0 = rec(a, gid).version
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid)); w.settle(gid)
        assertEquals(v0 + 1, rec(a, gid).version)
        assertChainsAgree(gid, a, listOf(b, c, d))
        // The 7-day renewal through the refresh.
        w.now += GroupV2Manager.RENEW_MS + 1
        w.settle(gid)
        assertTrue(rec(a, gid).version > v0 + 1)
        assertChainsAgree(gid, a, listOf(b, c, d))
        // Removal: the removed member's chain is erased from the table.
        val dPub = rec(d, gid).ownPub
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, rec(d, gid).ownSlot)); w.settle(gid)
        assertFalse(rec(a, gid).v3!!.table!!.holds(dPub), "removed key's chain erased")
        assertChainsAgree(gid, a, listOf(b, c))
        // Leave handling.
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid)); w.deliver(); w.settle(gid)
        a.mgr.refresh(gid); w.settle(gid)
        assertChainsAgree(gid, a, listOf(b))
        allTalk(gid, listOf(a, b), "after")
    }

    @Test
    fun memberKeyRenewal_keepsChainsInStep() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        w.settleTags(gid)
        w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 1
        val bOld = rec(all[1], gid).ownPub
        a.mgr.renewMemberKeys(gid); w.deliver()
        repeat(3) { w.now += GroupV2Manager.KEY_ROSTER_GAP_MS + 1; for (p in all) p.drain(gid); w.deliver(); w.settle(gid) }
        a.mgr.renewMemberKeys(gid); w.deliver(); w.settle(gid)
        val bNew = rec(all[1], gid).ownPub
        assertFalse(bNew.contentEquals(bOld), "B's key was renewed")
        assertFalse(rec(a, gid).v3!!.table!!.holds(bOld), "replaced key's chain erased")
        assertNull(rec(all[1], gid).v3!!.pendingChain)
        assertChainsAgree(gid, a, all - a)
        allTalk(gid, all, "rk")
    }

    // ------------------------------------------------------------ a vault copy after install

    @Test
    fun vaultCopyAfterInstall_cannotOpenTheInstalledWrap_memberAndAdmin() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val b = all[1]
        // Copies taken BEFORE the next roster: they can open it (positive control).
        val bBefore = rec(b, gid)
        val aBefore = rec(a, gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid)); w.settle(gid)
        val g = w.relay.state(gid)!!
        val v = g.version
        val blob = g.roster!!
        val rb = GroupV2Wire.decodeRosterBlob(blob)!!
        val bodyHash = sha256(rb.bodyCiphertext)
        val gb = gidBytes(gid)
        fun openB(held: GroupV3MemberChainValue, adminSide: GroupV2State?): GroupV3MemberOpenResult {
            val kw = if (adminSide == null) GroupV2Crypto.derivePairKeys(gb, bBefore.ownPriv, bBefore.ownPub, aBefore.ownPub)!!
            else GroupV2Crypto.derivePairKeys(gb, adminSide.ownPriv, adminSide.ownPub, bBefore.ownPub)!!
            val wrap = rb.wraps.first { it.slot == bBefore.ownSlot }.wrap
            return try { GroupV3MemberSide.open(gb, held, v, kw.wrapKey, rb.headerBytes, bBefore.ownSlot, bodyHash, wrap) } finally { kw.wipe() }
        }
        assertTrue(openB(bBefore.v3!!.ownChain!!, null) is GroupV3MemberOpenResult.Opened, "the copy before install opens v")
        // The member's record after install (deserialized from the vault): already past.
        val bAfter = rec(b, gid)
        assertEquals(v, bAfter.version)
        assertEquals(GroupV3MemberOpenResult.AlreadyPast, openB(bAfter.v3!!.ownChain!!, null))
        val res = GroupV2Crypto.acceptRosterV3(gb, blob, bAfter.ownPriv, bAfter.ownPub, bAfter.ownSlot, bAfter.adminPin, v - 1, bAfter.v3!!.ownChain!!)
        assertEquals(GroupV2RosterReject.CHAIN_PAST, (res as GroupV2RosterResult.Rejected).reason)
        // The admin's record after install: its table entry for B and its own chain are past v too.
        val aAfter = rec(a, gid)
        assertEquals(GroupV3MemberOpenResult.AlreadyPast, openB(aAfter.v3!!.table!!.get(bBefore.ownPub)!!, aAfter))
        val own = GroupV2Crypto.acceptRosterV3(gb, blob, aAfter.ownPriv, aAfter.ownPub, aAfter.ownSlot, aAfter.ownPub, v - 1, aAfter.v3!!.ownChain!!)
        assertEquals(GroupV2RosterReject.CHAIN_PAST, (own as GroupV2RosterResult.Rejected).reason)
        val ownT = GroupV2Crypto.acceptRosterV3(gb, blob, aAfter.ownPriv, aAfter.ownPub, aAfter.ownSlot, aAfter.ownPub, v - 1, aAfter.v3!!.table!!.get(aAfter.ownPub)!!)
        assertEquals(GroupV2RosterReject.CHAIN_PAST, (ownT as GroupV2RosterResult.Rejected).reason)
    }

    // ------------------------------------------------------------ crashes between PUT and install

    @Test
    fun adminKilledBetweenPutAndInstall_replaysTheWrittenAheadRoster() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val v = rec(a, gid).version
        assertTrue(a.runKilledAt("roster.put") { a.mgr.renewNow(gid) })
        assertEquals(v + 1, w.relay.state(gid)!!.version, "the relay took the PUT")
        val held = rec(a, gid)
        assertEquals(v, held.version, "not installed yet")
        assertEquals(v + 1, held.pendingRoster!!.version)
        a.mgr.refresh(gid); w.settle(gid)
        assertEquals(v + 1, rec(a, gid).version, "same version, converged")
        assertChainsAgree(gid, a, all - a)
        allTalk(gid, all, "k")
    }

    @Test
    fun memberInstallCommitLost_convergesOnTheNextFetch() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val b = all[1]
        val before = rec(b, gid).v3!!.ownChain!!
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
        b.vault.failPuts = 1
        b.mgr.refresh(gid)
        val still = rec(b, gid).v3!!.ownChain!!
        assertTrue(still.sameAs(before), "nothing stepped without the install commit")
        b.kill()
        w.settle(gid)
        assertChainsAgree(gid, a, all - a)
        allTalk(gid, all, "c")
    }

    // ------------------------------------------------------------ relay roll-back and a lying relay

    @Test
    fun relayRollback_adminSealsAboveEveryHeldIndex_andAllConverge() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid)); w.settle(gid)
        val v = rec(a, gid).version
        w.relay.rollback(gid, 1)
        assertEquals(v - 1, w.relay.state(gid)!!.version)
        a.mgr.refresh(gid); w.settle(gid)
        assertTrue(rec(a, gid).version > v, "sealed above the installed version, never at it again")
        assertChainsAgree(gid, a, all - a)
        allTalk(gid, all, "rb")
    }

    @Test
    fun relayLeadRule_fourFollowed_moreRefused() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, _, a) = threeGroup(w)
        val t = rec(a, gid).v3!!.table!!
        val inst = t.installedVersion
        assertEquals(inst + 5, (t.sealVersion(inst + 4) as GroupV3SealVersion.Version).version)
        assertEquals(GroupV3SealVersion.RelayTooFarAhead, t.sealVersion(inst + 5))
    }

    @Test
    fun relayLyingFarAhead_nothingIsSealedOrStepped() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, _, a) = threeGroup(w)
        val g = w.relay.state(gid)!!
        val rosterBefore = g.roster!!.copyOf()
        val tableBefore = rec(a, gid).v3!!.table!!.encode()
        val vBefore = rec(a, gid).version
        g.version += 10
        a.mgr.refresh(gid)
        assertTrue(g.roster!!.contentEquals(rosterBefore), "nothing was PUT")
        val after = rec(a, gid)
        assertEquals(vBefore, after.version)
        assertNull(after.pendingRoster, "nothing written ahead")
        assertTrue(after.v3!!.table!!.encode().contentEquals(tableBefore), "no chain stepped")
    }

    // ------------------------------------------------------------ late g2key

    @Test
    fun lateKeyAnswer_afterRemovalAndAfterRenewal_changesNothing() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val (_, b, c) = all
        w.settleTags(gid)
        w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 1
        val keys = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_NEW_KEY) { keys.add(m); true } else false }
        a.mgr.renewMemberKeys(gid); w.deliver()
        repeat(2) { for (p in all) p.drain(gid); w.deliver() }
        w.dropControl = { false }
        val cKey = keys.firstOrNull { it.fromContact == w.contactId(a.name, c.name) }
        val bKey = keys.firstOrNull { it.fromContact == w.contactId(a.name, b.name) }
        assertNotNull(cKey, "C answered"); assertNotNull(bKey, "B answered")
        // After removal: C's answer comes in late.
        a.mgr.removeMember(gid, rec(c, gid).ownSlot); w.settle(gid)
        if (cKey != null) {
            val before = rec(a, gid).v3!!.table!!.encode()
            a.mgr.onControl(cKey.fromContact, gid, cKey.kind, cKey.body)
            assertTrue(rec(a, gid).v3!!.table!!.encode().contentEquals(before), "late key after removal not taken")
        }
        // After renewal: B's answer delivered, renewed, then delivered once more.
        if (bKey != null) {
            a.mgr.onControl(bKey.fromContact, gid, bKey.kind, bKey.body)
            a.mgr.renewMemberKeys(gid); w.deliver(); w.settle(gid)
            for (p in listOf(a, b)) p.drain(gid)
            w.settle(gid)
            val before = rec(a, gid).v3!!.table!!.encode()
            a.mgr.onControl(bKey.fromContact, gid, bKey.kind, bKey.body)
            assertTrue(rec(a, gid).v3!!.table!!.encode().contentEquals(before), "late key after renewal not taken again")
        }
        assertChainsAgree(gid, a, listOf(b))
        allTalk(gid, listOf(a, b), "late")
    }

    // ------------------------------------------------------------ shut out

    @Test
    fun memberWithoutAChainAtTheAdmin_isShutOut_othersContinue() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val (_, b, c) = all
        // The admin's table loses C's chain (as if it could never be taken).
        val st = rec(a, gid)
        val cPub = rec(c, gid).ownPub
        assertTrue(st.v3!!.table!!.forget(cPub))
        GroupV2Store(a.vault).putGroup(st)
        a.kill()
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
        w.settle(gid)
        val after = rec(a, gid)
        assertTrue(after.members.none { it.pub.contentEquals(cPub) }, "C left out")
        assertChainsAgree(gid, a, listOf(b))
        allTalk(gid, listOf(a, b), "s")
    }

    @Test
    fun memberWhoseChainCannotOpen_isShutOut_andTheFlagIsExposed() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val (_, b, c) = all
        // C's own chain is replaced by one the admin never saw.
        val st = rec(c, gid)
        val foreign = GroupV3MemberChainValue.fromPs(gidBytes(gid), st.ownPub, ByteArray(32) { 7 })!!
        val stepped = (foreign.stepTo(gidBytes(gid), st.v3!!.ownChain!!.index) as GroupV3StepResult.Stepped).value
        st.v3!!.ownChain = stepped
        GroupV2Store(c.vault).putGroup(st)
        c.kill()
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
        c.mgr.refresh(gid)
        assertTrue(c.mgr.groupStatus(gid).shutOut)
        assertFalse(rec(c, gid).v3!!.shutOut, "never written: the roster could not be verified")
        assertEquals("format=8;role=member;chain=0;members=3", c.mgr.debugV3GroupState(gid))
        w.settle(gid)
        allTalk(gid, listOf(a, b), "o")
    }

    // ------------------------------------------------------------ hand-off (13.6)

    private fun bySlot(p: GroupV2Phone, gid: String) = rec(p, gid).ownSlot

    @Test
    fun handoff_happyPath_successorTakesTheChains_outgoingErasesItsTable() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val (_, b, c) = all
        w.settleTags(gid)
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, bySlot(b, gid)))
        assertNotNull(rec(a, gid).v3!!.handoff, "frozen")
        w.deliver()
        w.settle(gid)
        assertTrue(rec(b, gid).isAdmin, "B is admin")
        assertFalse(rec(a, gid).isAdmin)
        assertNull(rec(a, gid).v3!!.table, "outgoing table erased after the acknowledged install")
        assertNull(rec(a, gid).v3!!.handoff)
        assertNull(rec(b, gid).v3!!.handedIn, "handed values used up")
        assertChainsAgree(gid, b, listOf(a, c))
        // The new admin can seal: a fresh roster opens for everyone.
        assertEquals(GroupV2OpResult.OK, b.mgr.renewNow(gid)); w.settle(gid)
        assertChainsAgree(gid, b, listOf(a, c))
        allTalk(gid, all, "h")
        assertEquals("format=8;role=admin;chain=1;members=3", b.mgr.debugV3GroupState(gid))
    }

    @Test
    fun handoff_lostAcknowledgement_isAnsweredByTheNextCopy() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val b = all[1]
        var dropped = 0
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_ACK && dropped == 0) { dropped++; true } else false }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, bySlot(b, gid)))
        w.deliver()
        assertEquals(1, dropped)
        assertTrue(rec(a, gid).isAdmin, "still admin: no acknowledgement")
        assertNotNull(rec(b, gid).v3!!.handedIn, "values stored on the successor")
        w.now += GroupV2Manager.RESEND_MIN_MS + 1
        a.mgr.refresh(gid); w.deliver(); w.settle(gid)
        assertTrue(rec(b, gid).isAdmin)
        assertChainsAgree(gid, b, all - b)
    }

    @Test
    fun handoff_cancel_marksRenewal_andAStaleAckIsIgnored() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val (_, b, c) = all
        w.settleTags(gid)
        val acks = ArrayList<GroupV2World.BusMsg>()
        w.dropControl = { m -> if (m.kind == GroupV2Manager.KIND_HANDOFF_ACK) { acks.add(m); true } else false }
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, bySlot(b, gid)))
        w.deliver()
        assertEquals(1, acks.size)
        // Membership is frozen.
        assertEquals(GroupV2OpResult.RETRY_LATER, a.mgr.removeMember(gid, bySlot(c, gid)))
        assertEquals(GroupV2OpResult.RETRY_LATER, a.mgr.invite(gid, a.contactOf(w.phone("D"))))
        // Cancel: the hand-off ends, every other member's key is due for renewal.
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid))
        assertNull(rec(a, gid).v3!!.handoff)
        assertTrue(rec(a, gid).v3!!.renewDue)
        // The stale acknowledgement of the cancelled hand-off changes nothing.
        a.mgr.onControl(acks[0].fromContact, gid, acks[0].kind, acks[0].body)
        assertNull(rec(a, gid).v3!!.handoff)
        assertTrue(rec(a, gid).isAdmin)
        // A new hand-off (new nonce): the old acknowledgement does not complete it.
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, bySlot(b, gid)))
        a.mgr.onControl(acks[0].fromContact, gid, acks[0].kind, acks[0].body)
        assertFalse(rec(a, gid).v3!!.handoff!!.acked, "replayed stale acknowledgement ignored")
        assertEquals(GroupV2OpResult.OK, a.mgr.cancelAdminHandoff(gid))
        // The renewal mark sends key requests at the next refresh.
        w.dropControl = { false }
        w.bus.clear()
        w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 1
        a.mgr.refresh(gid)
        assertTrue(w.bus.any { it.kind == GroupV2Manager.KIND_RENEW_KEY }, "key requests sent after the cancel")
        assertFalse(rec(a, gid).v3!!.renewDue)
        w.deliver(); w.settle(gid)
        allTalk(gid, all, "x")
    }

    @Test
    fun handoff_newAdminMarksEveryKeyDue() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val b = all[1]
        w.settleTags(gid)
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, bySlot(b, gid)))
        w.deliver()
        // B installs the hand-off roster.
        b.mgr.refresh(gid)
        assertTrue(rec(b, gid).isAdmin)
        val r = rec(b, gid)
        // Deadlines restart at the new admin's first install.
        assertEquals((r.members.map { it.slot } - r.ownSlot).toSet(), r.v3!!.absence.map { it.slot }.toSet())
        w.bus.clear()
        w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 1
        b.mgr.refresh(gid)
        assertTrue(w.bus.any { it.kind == GroupV2Manager.KIND_RENEW_KEY }, "the new admin asks for new keys")
        assertFalse(rec(b, gid).v3!!.renewDue)
    }

    // ------------------------------------------------------------ absence

    @Test
    fun absence_pureDecision() {
        val ds = listOf(GroupV3Deadline(1, 1_000L), GroupV3Deadline(2, 10_000L))
        val c = GroupV3Absence.check(ds, listOf(1, 2), 1_000L, null)
        assertEquals(listOf(1), c.due)
        assertTrue(c.lowered.isEmpty())
        val o = GroupV3Absence.check(ds, listOf(1, 2), 500L, 100L)
        assertEquals(mapOf(1 to 600L, 2 to 600L), o.lowered)
        assertTrue(o.due.isEmpty())
        assertEquals(1_000L, GroupV3Absence.effective(1_000L, 900L, 5_000L), "the override never raises")
        // A message's deadline counts from at most 48 h after its version's install.
        assertEquals(100L + GroupV3Absence.GRACE_MS + GroupV3Absence.LIMIT_MS,
            GroupV3Absence.afterMessage(100L + 10 * GroupV3Absence.GRACE_MS, 100L))
    }

    @Test
    fun absence_memberWithoutSignOfLife_isRemoved_withTheDebugOverride() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, all, a) = threeGroup(w)
        val (_, b, c) = all
        // The join-time contact tags are messages too (a sign of life): read them first.
        w.settleTags(gid)
        val r = rec(a, gid)
        assertEquals(2, r.v3!!.absence.size, "one deadline per other member")
        try {
            GroupV3DebugKnobs.absenceOverrideMs = 1_000L
            a.mgr.refresh(gid)
            // B shows a sign of life: its message, opened and committed in the admin's drain.
            w.now += 500
            exchange(gid, b, "alive", listOf(a))
            w.now += 600
            GroupV3DebugKnobs.absenceOverrideMs = null
            a.mgr.refresh(gid); w.settle(gid)
        } finally {
            GroupV3DebugKnobs.absenceOverrideMs = null
        }
        val after = rec(a, gid)
        val cPub = rec(c, gid).ownPub
        assertTrue(after.members.none { it.pub.contentEquals(cPub) }, "C removed after its deadline")
        assertTrue(after.members.any { it.pub.contentEquals(rec(b, gid).ownPub) }, "B kept by its sign of life")
        allTalk(gid, listOf(a, b), "ab")
    }

    // ------------------------------------------------------------ older-format invite

    @Test
    fun olderFormatInvite_isRefusedByAThreePhone() {
        // 2.0's g2inv (v "1") is never parked: declined at once (best effort), nothing stored.
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        a.contactOf(b)
        val gid = encodeBase64Url(generateSecureRandom(GroupV2Wire.GROUP_ID_BYTES))
        val apk = encodeBase64Url(x25519GenerateKeypair().publicKey)
        val jt = encodeBase64Url(generateSecureRandom(32))
        val body = "{\"v\":\"1\",\"name\":\"Old\",\"slot\":\"1\",\"jt\":\"$jt\",\"as\":\"0\",\"apk\":\"$apk\",\"n\":\"1\"}"
        assertTrue(b.mgr.onControl(w.contactId("B", "A"), gid, GroupV2Manager.KIND_INVITE, body))
        assertTrue(b.mgr.pendingInvites().none { it.groupId == gid }, "not parked")
        assertTrue(b.vault.metaKeys().none { it.startsWith(GroupV2MetaKeys.INVITE_PREFIX) }, "nothing stored")
        assertTrue(w.bus.any { it.kind == GroupV2Manager.KIND_DECLINE && it.gid == gid }, "declined at once")
        assertEquals(GroupV2OpResult.NOT_FOUND, b.mgr.acceptInvite(gid))
    }

    // ------------------------------------------------------------ no `ps` in any stored record

    @Test
    fun noWrapSecretIsEverStored() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val handed = ArrayList<ByteArray>()
        val (a, b, c) = w.phones("A", "B", "C")
        for (p in listOf(a, b, c)) p.random = { n -> generateSecureRandom(n).also { if (n == 32) handed.add(it.copyOf()) } }
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 1
        a.mgr.renewMemberKeys(gid); w.deliver(); w.settle(gid)
        // And a hand-off: the values go to B, B becomes admin.
        assertEquals(GroupV2OpResult.PENDING, a.mgr.transferAdmin(gid, rec(b, gid).ownSlot))
        w.deliver(); w.settle(gid)
        assertTrue(rec(b, gid).isAdmin)
        assertTrue(handed.isNotEmpty(), "wrap secrets were made")
        for (p in listOf(a, b, c)) {
            for (k in p.vault.metaKeys()) {
                val v = p.vault.getMeta(k) ?: continue
                val raw = try { decodeBase64(v) } catch (_: Throwable) { null }
                for (ps in handed) {
                    assertFalse(v.contains(encodeBase64Url(ps)), "${p.name} $k holds a ps (b64url)")
                    if (raw != null) assertFalse(contains(raw, ps), "${p.name} $k holds a ps")
                }
            }
        }
    }

    private fun contains(hay: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || hay.size < needle.size) return false
        outer@ for (i in 0..hay.size - needle.size) {
            for (j in needle.indices) if (hay[i + j] != needle[j]) continue@outer
            return true
        }
        return false
    }

    // ------------------------------------------------------------ store codec

    @Test
    fun recordFormatEight_roundTrips_andAnOlderRecordDoesNotDecode() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (gid, _, a) = threeGroup(w)
        val st = rec(a, gid)
        val enc = GroupV2Store.encodeState(st)
        assertEquals(GroupV2Store.STATE_FMT_V8, decodeBase64(enc)[4].toInt())
        val back = assertNotNull(GroupV2Store.decodeState(gid, enc))
        assertTrue(back.v3!!.table!!.encode().contentEquals(st.v3!!.table!!.encode()))
        assertTrue(back.v3!!.ownChain!!.sameAs(st.v3!!.ownChain!!))
        assertEquals(st.v3!!.absence.map { it.slot to it.until }, back.v3!!.absence.map { it.slot to it.until })
        // The same bytes under an older format byte (2.0's 4 to 7): not read, left to the first unlock.
        for (f in 4..7) {
            val raw = decodeBase64(enc).also { it[4] = f.toByte() }
            assertNull(GroupV2Store.decodeState(gid, encodeBase64(raw)), "format $f")
            assertEquals(f, V3OldData.stateFormatOf(encodeBase64(raw)))
        }
        // A record without its format-8 part is never written.
        st.v3 = null
        assertTrue(runCatching { GroupV2Store.encodeState(st) }.isFailure)
    }

    // ------------------------------------------------------------ 2.0 join shapes

    @Test
    fun aJoinCarryingPs_orOfVersion2_isRefused_andNothingIsStored() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c))); w.deliver()
        assertTrue(c.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING))
        val joins = w.bus.filter { it.to == "A" && it.kind == GroupV2Manager.KIND_JOIN }
        w.bus.removeAll(joins)
        val join = joins.single()
        assertTrue(join.body.contains("\"v\":\"3\"") && join.body.endsWith("}"))
        val cPub = rec(c, gid).ownPub
        val key = GroupV2MetaKeys.stateKey(gid)
        val before = a.vault.meta[key]
        val withPs = join.body.dropLast(1) + ",\"ps\":\"${encodeBase64Url(ByteArray(32) { 5 })}\"}"
        val v2 = join.body.replace("\"v\":\"3\"", "\"v\":\"2\"")
        val v2Ps = v2.dropLast(1) + ",\"ps\":\"${encodeBase64Url(ByteArray(32) { 5 })}\"}"
        for (body in listOf(withPs, v2, v2Ps)) {
            a.mgr.onControl(join.fromContact, gid, GroupV2Manager.KIND_JOIN, body)
            assertEquals(before, a.vault.meta[key], "nothing stored")
            assertFalse(rec(a, gid).v3!!.table!!.holds(cPub), "no chain taken")
        }
        // The genuine join is taken.
        a.mgr.onControl(join.fromContact, gid, GroupV2Manager.KIND_JOIN, join.body)
        assertTrue(rec(a, gid).v3!!.table!!.holds(cPub))
    }
}
