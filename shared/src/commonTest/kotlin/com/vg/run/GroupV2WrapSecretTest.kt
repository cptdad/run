package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Contract revision 8 (docs/relay-groups-wire.md section 9):
//  * wrap secrets — a member key comes with a random secret that only ever travels in the
//    pairwise channel (g2join / g2key); the roster wrap of such a key cannot be opened from
//    the X25519 keys alone (a recorded roster stays closed if X25519 is broken later);
//  * the admin's own key is renewed (a hand-off record to its own slot);
//  * the button leaves a member alone whose key was renewed less than a day ago.
// ---------------------------------------------------------------------------

private fun GroupV2Phone.rec(gid: String): GroupV2State =
    GroupV2Store.decodeState(gid, vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

private fun GroupV2Phone.key(gid: String): ByteArray = rec(gid).ownPub

private fun GroupV2Phone.slot(gid: String): Int = rec(gid).ownSlot

private fun GroupV2Phone.fmt(gid: String): Int = decodeBase64(vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)[4].toInt()

/** A screen drain that keeps the events. */
private fun GroupV2Phone.drainAll(gid: String): Pair<List<String>, List<GroupV2Event>> {
    val texts = ArrayList<String>()
    val events = ArrayList<GroupV2Event>()
    repeat(20) {
        val p = mgr.drainPending(gid)
        for (m in p.result.messages) {
            texts.add(m.text)
            received.getOrPut(gid) { HashMap() }[m.dedupeId] = m.text
        }
        events.addAll(p.result.events)
        p.commit()
        if (p.result.messages.isEmpty() && p.result.events.isEmpty()) return texts to events
    }
    return texts to events
}

private fun talk(gid: String, from: GroupV2Phone, text: String, to: List<GroupV2Phone>) {
    assertEquals(GroupV2SendStatus.DELIVERED, from.mgr.sendDetailed(gid, text).status, "send $text by ${from.name}")
    for (p in to) { p.drain(gid); assertTrue(text in p.texts(gid), "${p.name} got $text") }
}

/** The roster the relay holds for [gid] now. */
private fun GroupV2World.roster(gid: String): ByteArray = relay.state(gid)!!.roster!!

/**
 * What a recording of the relay plus a broken X25519 gives: the author's PRIVATE key (its public
 * key stands in the roster header) and every member's public key — but nothing that only went
 * through the pairwise channel. True when the wrap of [memberPub] at [slot] opens with that.
 */
private fun opensFromCurveAlone(gid: String, blob: ByteArray, authorPriv: ByteArray, slot: Int, memberPub: ByteArray): Boolean {
    val g = GroupV2Wire.groupIdBytes(gid)!!
    val rb = GroupV2Wire.decodeRosterBlob(blob)!!
    val keys = GroupV2Crypto.derivePairKeys(g, authorPriv, rb.authorPub, memberPub)!!
    val wrap = rb.wraps.single { it.slot == slot }.wrap
    val aad = GroupV2Wire.concat(GroupV2Wire.LABEL_WRAP, g, rb.headerBytes, GroupV2Wire.u8(slot), sha256(rb.bodyCiphertext))
    return try { aesGcmDecrypt(wrap, keys.wrapKey, aad); true } catch (_: Exception) { false }
}

/** Removes the wrap secret from every queued control of [kind]: what an app before revision 8 sends. */
private fun GroupV2World.stripSecrets(kind: String) {
    for (i in bus.indices) {
        val m = bus[i]
        if (m.kind != kind) continue
        bus[i] = GroupV2World.BusMsg(m.to, m.fromContact, m.gid, m.kind, m.body.replace(Regex(",\"ps\":\"[^\"]*\""), ""))
    }
}

private class Three(val w: GroupV2World, val a: GroupV2Phone, val b: GroupV2Phone, val c: GroupV2Phone, val gid: String) {
    fun statusOf(p: GroupV2Phone): GroupV2MemberKeyStatus = a.mgr.keyRenewalStatus(gid)!!.members.single { it.slot == p.slot(gid) }

    /** True when no wrap of the relay's current roster opens from the curve alone. */
    fun closed(): Boolean {
        val blob = w.roster(gid)
        val ar = a.rec(gid)
        return ar.members.none { m -> opensFromCurveAlone(gid, blob, ar.ownPriv, m.slot, m.pub) }
    }
}

private fun three(seed: Int = 1): Three {
    val w = GroupV2World(seed)
    val (a, b, c) = w.phones("A", "B", "C")
    w.pair(b, c)
    val gid = w.formGroup(a, listOf(b, c))
    w.settleTags(gid)
    return Three(w, a, b, c, gid)
}

class GroupV2WrapSecretTest {

    // ----------------------------------------------------------------- crypto

    @Test
    fun aWrapWithASecret_opensOnlyWithIt_andAPlainWrapOpensForAPhoneThatHoldsOne() {
        if (!gv2Up()) return
        val a = x25519GenerateKeypair(); val b = x25519GenerateKeypair()
        val members = listOf(GroupV2Member(0, a.publicKey), GroupV2Member(1, b.publicKey))
        val sa = ByteArray(32) { 1 }; val sb = ByteArray(32) { 2 }
        val mixed = GroupV2Crypto.sealRoster(GV2_GID, 1, a.privateKey, a.publicKey, 0, 0, "G", members, null, emptyList(), 1L,
            secretOf = { p -> if (p.contentEquals(a.publicKey)) sa else sb })!!
        fun open(blob: ByteArray, secret: ByteArray?) = GroupV2Crypto.acceptRoster(GV2_GID, blob, b.privateKey, b.publicKey, 1, a.publicKey, 0, secret)
        val ok = open(mixed.blob, sb)
        assertTrue(ok is GroupV2RosterResult.Accepted && ok.roster.secretWrap, "opens with the secret")
        val none = open(mixed.blob, null)
        assertTrue(none is GroupV2RosterResult.Rejected && none.reason == GroupV2RosterReject.WRAP_OPEN_FAILED, "not without it")
        val wrong = open(mixed.blob, ByteArray(32) { 9 })
        assertTrue(wrong is GroupV2RosterResult.Rejected && wrong.reason == GroupV2RosterReject.WRAP_OPEN_FAILED, "not with another")
        // The author held no secret for B: B, which holds one, still opens it — and learns that.
        val plain = GroupV2Crypto.sealRoster(GV2_GID, 1, a.privateKey, a.publicKey, 0, 0, "G", members, null, emptyList(), 1L,
            secretOf = { p -> if (p.contentEquals(a.publicKey)) sa else null })!!
        val fell = open(plain.blob, sb)
        assertTrue(fell is GroupV2RosterResult.Accepted && !fell.roster.secretWrap)
        assertTrue(open(mixed.blob, ByteArray(31)) is GroupV2RosterResult.Rejected, "a malformed secret is refused")
        // The key itself: 32 bytes, and it depends on every input.
        val k = GroupV2Crypto.secretWrapKey(GV2_GID, ByteArray(32) { 3 }, sa)!!
        assertEquals(32, k.size)
        assertFalse(k.contentEquals(GroupV2Crypto.secretWrapKey(GV2_GID, ByteArray(32) { 3 }, sb)!!))
        assertFalse(k.contentEquals(GroupV2Crypto.secretWrapKey(GV2_GID, ByteArray(32) { 4 }, sa)!!))
        assertFalse(k.contentEquals(GroupV2Crypto.secretWrapKey(ByteArray(24) { 7 }, ByteArray(32) { 3 }, sa)!!))
        assertNull(GroupV2Crypto.secretWrapKey(GV2_GID, ByteArray(32), ByteArray(16)))
    }

    @Test
    fun aRecordedRoster_staysClosedWhenTheCurveIsBroken_onlyIfEveryWrapHasASecret() {
        if (!gv2Up()) return
        val a = x25519GenerateKeypair(); val b = x25519GenerateKeypair()
        val members = listOf(GroupV2Member(0, a.publicKey), GroupV2Member(1, b.publicKey))
        val gid = encodeBase64Url(GV2_GID)
        val old = GroupV2Crypto.sealRoster(GV2_GID, 1, a.privateKey, a.publicKey, 0, 0, "G", members, null, emptyList(), 1L)!!
        assertTrue(opensFromCurveAlone(gid, old.blob, a.privateKey, 0, a.publicKey), "before revision 8: the author's own wrap opens from its key alone")
        assertTrue(opensFromCurveAlone(gid, old.blob, a.privateKey, 1, b.publicKey))
        val s = ByteArray(32) { 5 }
        val new = GroupV2Crypto.sealRoster(GV2_GID, 1, a.privateKey, a.publicKey, 0, 0, "G", members, null, emptyList(), 1L, secretOf = { s })!!
        assertFalse(opensFromCurveAlone(gid, new.blob, a.privateKey, 0, a.publicKey))
        assertFalse(opensFromCurveAlone(gid, new.blob, a.privateKey, 1, b.publicKey))
        // One member without a secret leaves that one wrap open (and with it the roster).
        val part = GroupV2Crypto.sealRoster(GV2_GID, 1, a.privateKey, a.publicKey, 0, 0, "G", members, null, emptyList(), 1L,
            secretOf = { p -> if (p.contentEquals(a.publicKey)) s else null })!!
        assertFalse(opensFromCurveAlone(gid, part.blob, a.privateKey, 0, a.publicKey))
        assertTrue(opensFromCurveAlone(gid, part.blob, a.privateKey, 1, b.publicKey))
    }

    // ------------------------------------------------------------- new groups

    @Test
    fun aNewGroup_everyWrapHasASecret_andTheRecordIsFormatSeven() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val b = t.b; val c = t.c; val gid = t.gid
        assertNotNull(a.rec(gid).ownSecret, "the creator's own")
        assertNotNull(b.rec(gid).ownSecret); assertNotNull(c.rec(gid).ownSecret)
        val held = a.rec(gid).secrets
        assertEquals(2, held.size)
        assertContentEquals(b.rec(gid).ownSecret, held.single { it.pub.contentEquals(b.key(gid)) }.secret)
        assertContentEquals(c.rec(gid).ownSecret, held.single { it.pub.contentEquals(c.key(gid)) }.secret)
        assertFalse(b.rec(gid).ownSecret!!.contentEquals(c.rec(gid).ownSecret!!))
        assertTrue(b.rec(gid).secrets.isEmpty(), "a member holds nobody else's")
        assertTrue(t.closed(), "no wrap of the roster opens from the curve alone")
        assertEquals(7, a.fmt(gid)); assertEquals(7, b.fmt(gid))
        val raw = a.vault.meta[GroupV2MetaKeys.stateKey(gid)]!!
        assertEquals(raw, GroupV2Store.encodeState(GroupV2Store.decodeState(gid, raw)!!), "format 7 round-trips byte for byte")
        talk(gid, b, "hello", listOf(a, c))
        talk(gid, a, "hi", listOf(b, c))
        // Survives a restart of every phone, a removal and a re-roster.
        a.kill(); b.kill(); c.kill()
        assertEquals(GroupV2OpResult.OK, a.mgr.renewNow(gid))
        b.mgr.refresh(gid); c.mgr.refresh(gid)
        assertTrue(t.closed())
        talk(gid, c, "after", listOf(a, b))
    }

    @Test
    fun aMemberWhoseAdminRunsAnOlderApp_fallsBackToThePlainWrap_andForgetsItsSecret() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val r = a.mgr.create("Group", listOf(a.contactOf(b)))
        val gid = r.groupId!!
        w.deliver()
        b.mgr.acceptInvite(gid)
        assertNotNull(b.rec(gid).ownSecret, "made with the member key")
        w.stripSecrets(GroupV2Manager.KIND_JOIN)      // the admin never sees it (an app before revision 8 does not read it)
        w.deliver(); w.settle(gid)
        assertTrue(a.rec(gid).secrets.isEmpty())
        assertEquals(GroupV2StatusKind.OK, b.mgr.groupStatus(gid).kind)
        assertNull(b.rec(gid).ownSecret, "the roster opened under the plain key: forgotten")
        talk(gid, a, "one", listOf(b)); talk(gid, b, "two", listOf(a))
        // The next key renewal brings a secret, and the roster closes.
        w.settleTags(gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid)); w.deliver()
        a.mgr.refresh(gid); b.mgr.refresh(gid)
        assertNotNull(b.rec(gid).ownSecret)
        assertContentEquals(b.rec(gid).ownSecret, a.rec(gid).secrets.single().secret)
        val ar = a.rec(gid)
        assertTrue(ar.members.none { m -> opensFromCurveAlone(gid, w.roster(gid), ar.ownPriv, m.slot, m.pub) })
        talk(gid, a, "three", listOf(b))
    }

    @Test
    fun aKeyAnswerFromAnOlderApp_isTakenWithoutASecret() {
        if (!gv2Up()) return
        val t = three()
        val bOld = t.b.key(t.gid)
        t.a.mgr.renewMemberKeys(t.gid)
        // B and C answer; C's answer loses its secret on the way (an app before revision 8).
        val toB = t.w.bus.filter { it.to == "B" }; t.w.bus.removeAll(toB)
        for (m in toB) t.b.mgr.onControl(m.fromContact, m.gid, m.kind, m.body)
        val cMsgs = t.w.bus.filter { it.to == "C" }; t.w.bus.removeAll(cMsgs)
        for (m in cMsgs) t.c.mgr.onControl(m.fromContact, m.gid, m.kind, m.body)
        val fromC = t.w.contactId("A", "C")
        for (i in t.w.bus.indices) {
            val m = t.w.bus[i]
            if (m.kind == GroupV2Manager.KIND_NEW_KEY && m.fromContact == fromC) {
                t.w.bus[i] = GroupV2World.BusMsg(m.to, m.fromContact, m.gid, m.kind, m.body.replace(Regex(",\"ps\":\"[^\"]*\""), ""))
            }
        }
        t.w.deliver()
        t.a.mgr.refresh(t.gid); t.b.mgr.refresh(t.gid); t.c.mgr.refresh(t.gid)
        assertFalse(t.b.key(t.gid).contentEquals(bOld))
        assertNotNull(t.b.rec(t.gid).ownSecret)
        assertNull(t.c.rec(t.gid).ownSecret, "C's new key has no secret at the admin: C forgot its own")
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
        assertFalse(t.closed(), "C's wrap is a plain one")
        talk(t.gid, t.c, "still here", listOf(t.a, t.b))
        // A malformed secret is no answer at all.
        t.w.now += GroupV2Manager.RENEW_MS + 1
        t.a.mgr.renewMemberKeys(t.gid)
        val again = t.w.bus.filter { it.to == "C" }; t.w.bus.removeAll(again); t.w.bus.clear()
        for (m in again) t.c.mgr.onControl(m.fromContact, m.gid, m.kind, m.body)
        val ans = t.w.bus.single { it.kind == GroupV2Manager.KIND_NEW_KEY }
        t.w.bus.clear()
        t.a.mgr.onControl(ans.fromContact, ans.gid, ans.kind, ans.body.replace(Regex("\"ps\":\"[^\"]*\""), "\"ps\":\"AAAA\""))
        assertNull(t.a.rec(t.gid).keyReqs.single { it.contactId == fromC }.newPub)
    }

    // ---------------------------------------------------------------- hand-off

    @Test
    fun aHandOff_theNewAdminHoldsNoSecrets_untilItRenews() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val b = t.b; val c = t.c; val gid = t.gid
        assertEquals(GroupV2OpResult.OK, a.mgr.transferAdmin(gid, b.slot(gid)))
        b.mgr.refresh(gid); c.mgr.refresh(gid)
        assertTrue(a.rec(gid).secrets.isEmpty(), "the outgoing admin erased the members' secrets")
        assertNull(b.rec(gid).ownSecret, "the one B shared with A is not B's own-wrap secret")
        // B's first roster as admin: its own wrap gets a fresh secret; A and C get plain wraps and forget theirs.
        assertEquals(GroupV2OpResult.OK, b.mgr.renewNow(gid))
        a.mgr.refresh(gid); c.mgr.refresh(gid)
        assertNotNull(b.rec(gid).ownSecret)
        assertNull(a.rec(gid).ownSecret); assertNull(c.rec(gid).ownSecret)
        talk(gid, c, "under B", listOf(a, b))
        // B asks C (its contact); C's new key comes with a secret again.
        t.w.settleTags(gid)
        b.mgr.renewMemberKeys(gid); t.w.deliver()
        b.mgr.refresh(gid); c.mgr.refresh(gid); a.mgr.refresh(gid)
        assertNotNull(c.rec(gid).ownSecret)
        assertTrue(b.rec(gid).secrets.any { it.pub.contentEquals(c.key(gid)) })
        talk(gid, a, "still", listOf(b, c))
    }

    // ------------------------------------------------------ the admin's own key

    @Test
    fun theAdminsOwnKey_isRenewedByTheWeeklySweep_andNobodySeesAMemberChange() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val b = t.b; val c = t.c; val gid = t.gid
        b.drainAll(gid); c.drainAll(gid)
        val aOld = a.key(gid)
        val aOldPriv = a.rec(gid).ownPriv
        val aOldSecret = a.rec(gid).ownSecret
        val v = a.rec(gid).version
        val names = b.names(gid)
        a.mgr.refresh(gid)
        assertContentEquals(aOld, a.key(gid), "not before the key is a week old")
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        a.mgr.refresh(gid)
        val ar = a.rec(gid)
        assertFalse(ar.ownPub.contentEquals(aOld), "the admin took its new key into use")
        assertNull(ar.pending)
        assertTrue(ar.retired.any { it.pub.contentEquals(aOld) })
        assertNotNull(ar.ownSecret); assertFalse(ar.ownSecret!!.contentEquals(aOldSecret!!))
        assertTrue(ar.isAdmin && ar.adminPin.contentEquals(ar.ownPub))
        assertEquals(ar.version, t.w.relay.state(gid)!!.version)
        assertTrue(ar.handoffs.any { it.fromSlot == it.toSlot && it.fromPub.contentEquals(aOld) && it.toPub.contentEquals(ar.ownPub) })
        // C follows WITHOUT having read the announcement; B reads it first. Neither sees a member change.
        c.mgr.refresh(gid)
        val (_, cEvents) = c.drainAll(gid)
        val (_, bEvents) = b.drainAll(gid)
        b.mgr.refresh(gid)
        val (_, bMore) = b.drainAll(gid)
        assertTrue((cEvents + bEvents + bMore).isEmpty(), "no notice: ${(cEvents + bEvents + bMore).map { it.kind }}")
        assertEquals(names, b.names(gid)); assertEquals(names - "B" + "B", b.names(gid))
        assertTrue("A" in c.names(gid), "the admin keeps its name on C")
        assertContentEquals(ar.ownPub, b.rec(gid).adminPin); assertContentEquals(ar.ownPub, c.rec(gid).adminPin)
        assertTrue(t.closed())
        talk(gid, a, "from the new key", listOf(b, c))
        talk(gid, b, "to the new key", listOf(a, c))
        // A copy of the admin's phone from before opens nothing of the new version.
        val blob = t.w.roster(gid)
        val asCopy = GroupV2Crypto.acceptRoster(GroupV2Wire.groupIdBytes(gid)!!, blob, aOldPriv, aOld, ar.ownSlot, aOld, v, aOldSecret)
        assertTrue(asCopy is GroupV2RosterResult.Rejected)
        // The members still answer the admin (the link went over to its new key).
        t.w.bus.clear()
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid)); t.w.deliver()
        a.mgr.refresh(gid); b.mgr.refresh(gid); c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(b).state)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(c).state)
        talk(gid, c, "all new", listOf(a, b))
        // Restart: everything was written.
        a.kill(); b.kill(); c.kill()
        talk(gid, a, "after restart", listOf(b, c))
    }

    @Test
    fun theAdminsOwnKey_waitsWhileAnInviteIsOpen() {
        if (!gv2Up()) return
        val t = three()
        val d = t.w.phone("D")
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000     // old enough for the button
        assertEquals(GroupV2OpResult.OK, t.a.mgr.invite(t.gid, t.a.contactOf(d)))
        t.w.bus.removeAll { it.to == "D" }                           // D never sees the invite
        val aOld = t.a.key(t.gid)
        t.a.mgr.renewMemberKeys(t.gid); t.w.deliver()
        t.a.mgr.refresh(t.gid)
        assertContentEquals(aOld, t.a.key(t.gid), "an invitee pinned this key")
        assertNull(t.a.rec(t.gid).pending, "nothing is prepared either")
        assertTrue(t.a.mgr.keyRenewalStatus(t.gid)!!.adminKeyNotCovered)
        assertEquals(GroupV2OpResult.OK, t.a.mgr.withdrawInvite(t.gid, t.a.contactOf(d)))
        assertFalse(t.a.mgr.keyRenewalStatus(t.gid)!!.adminKeyNotCovered)
        t.a.mgr.renewMemberKeys(t.gid)
        assertFalse(t.a.key(t.gid).contentEquals(aOld))
        t.b.mgr.refresh(t.gid); t.c.mgr.refresh(t.gid)
        talk(t.gid, t.a, "x", listOf(t.b, t.c))
    }

    @Test
    fun theAdminsOwnKeyAndAMembersKey_inOneRoster_everyoneKeepsEveryName() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val b = t.b; val c = t.c; val gid = t.gid
        b.drainAll(gid); c.drainAll(gid)
        val names = c.names(gid)
        // B's next key is received but not yet in a roster when the admin's own key falls due.
        a.mgr.renewMemberKeys(gid)
        val toC = t.w.bus.filter { it.to == "C" }; t.w.bus.removeAll(toC)
        t.w.deliver()
        c.drainAll(gid)                                              // C reads B's announcement while it is still queued (it lives a day)
        val aOld = a.key(gid); val bOld = b.key(gid)
        val v = a.rec(gid).version
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000
        a.mgr.renewMemberKeys(gid)                                   // the button: both at once
        assertEquals(v + 1, a.rec(gid).version, "one roster carries both")
        assertFalse(a.key(gid).contentEquals(aOld))
        t.w.bus.clear()
        b.mgr.refresh(gid); c.mgr.refresh(gid)
        assertFalse(b.key(gid).contentEquals(bOld), "B took its new key into use in the admin's own-key roster")
        val (_, bEvents) = b.drainAll(gid)
        val (_, cEvents) = c.drainAll(gid)
        assertTrue((bEvents + cEvents).isEmpty(), "no notice: ${(bEvents + cEvents).map { it.kind }}")
        assertEquals(names, c.names(gid))
        assertTrue("A" in b.names(gid) && "C" in b.names(gid))
        assertTrue(t.closed())
        // B still answers the admin under its new key.
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000
        a.mgr.renewMemberKeys(gid); t.w.deliver()
        assertNotNull(a.rec(gid).keyReqs.single { it.contactId == t.w.contactId("A", "B") }.newPub)
        talk(gid, b, "both", listOf(a, c)); talk(gid, a, "ways", listOf(b, c))
    }

    @Test
    fun theAdminsOwnKeyRoster_whoseAnswerWasLost_isTakenIntoUseAfterARestart() {
        if (!gv2Up()) return
        val t = three()
        val aOld = t.a.key(t.gid)
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        t.a.mgr.refresh(t.gid)
        t.w.relay.faults = { null }
        assertContentEquals(aOld, t.a.key(t.gid), "not installed: the relay's answer never came")
        assertNotNull(t.a.rec(t.gid).pendingRoster)
        t.a.kill()
        t.a.mgr.resumePending(); t.a.mgr.refresh(t.gid)
        assertFalse(t.a.key(t.gid).contentEquals(aOld))
        assertNull(t.a.rec(t.gid).pendingRoster)
        assertTrue(t.a.rec(t.gid).isAdmin)
        t.b.mgr.refresh(t.gid); t.c.mgr.refresh(t.gid)
        talk(t.gid, t.b, "y", listOf(t.a, t.c))
    }

    /**
     * Review 2026-12-04 (HIGH): the relay took the own-key roster, the answer was lost, and before any
     * settle got an answer a DRAIN met the roster through a member's message. The swap then went in
     * without the written-ahead copy being dropped; that record was refused at the next start and the
     * admin had lost the group.
     */
    @Test
    fun theAdminsOwnKeyRoster_metByADrainBeforeThePutsAnswer_leavesARecordTheNextStartReads() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val aOld = a.key(gid)
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        a.mgr.refresh(gid)
        assertContentEquals(aOld, a.key(gid))
        assertEquals(GroupV2PendingRoster.PURPOSE_OWN_KEY, a.rec(gid).pendingRoster?.purpose)
        // B installs the roster the relay holds and posts under it; the admin's PUT still gets no answer.
        t.b.mgr.refresh(gid)
        assertEquals(GroupV2SendStatus.DELIVERED, t.b.mgr.sendDetailed(gid, "under the new version").status)
        val (texts, events) = a.drainAll(gid)
        assertEquals(listOf("under the new version"), texts)
        assertTrue(events.isEmpty(), "no notice on the admin's own phone: ${events.map { it.kind }}")
        assertFalse(a.key(gid).contentEquals(aOld), "the drain took the own-key roster into use")
        assertNull(a.rec(gid).pendingRoster, "the written-ahead copy went with the swap, in one commit")
        assertNull(a.rec(gid).pending)
        // The app ends here (Android: every trip to the background). The record reads at the next start.
        a.kill()
        t.w.relay.faults = { null }
        a.mgr.resumePending(); a.mgr.refresh(gid)
        assertTrue(a.rec(gid).isAdmin)
        assertNull(a.rec(gid).pendingRoster)
        t.c.mgr.refresh(gid)
        talk(gid, a, "still here", listOf(t.b, t.c)); talk(gid, t.c, "and heard", listOf(a, t.b))
    }

    @Test
    fun store_anOwnKeyRosterWithoutItsPendingKey_isDropped_notARefusedRecord() {
        if (!gv2Up()) return
        val t = three()
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        t.a.mgr.refresh(t.gid)
        val s = t.a.rec(t.gid)
        assertEquals(GroupV2PendingRoster.PURPOSE_OWN_KEY, s.pendingRoster?.purpose)
        // The record an earlier build of this revision could write: the roster without the key.
        s.pending = null
        val back = GroupV2Store.decodeState(t.gid, GroupV2Store.encodeState(s))
        assertNotNull(back, "the record still reads")
        assertNull(back.pendingRoster)
        assertEquals(s.version, back.version)
        assertContentEquals(s.ownPub, back.ownPub)
    }

    // -------------------------------------------------------------- outside review of 92a679c9

    @Test
    fun noInviteGoesOut_whileTheOwnKeyRosterIsOnItsWay_andTheInviteeJoinsAfterIt() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val d = t.w.phone("D")
        val aOld = a.key(gid)
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.w.relay.faults = { r -> if (r.op == "PUT roster") FakeFault.DROP_RESPONSE else null }
        a.mgr.refresh(gid)
        assertEquals(GroupV2PendingRoster.PURPOSE_OWN_KEY, a.rec(gid).pendingRoster?.purpose)
        // The relay holds the roster, the admin does not know: an invite now would name the old key.
        t.w.bus.clear()
        assertEquals(GroupV2OpResult.RETRY_LATER, a.mgr.invite(gid, a.contactOf(d)))
        assertTrue(a.rec(gid).invites.isEmpty())
        assertTrue(t.w.bus.none { it.to == "D" }, "nothing was sent to the invitee")
        // Once the roster is settled the invite names the new key, and the invitee can follow.
        t.w.relay.faults = { null }
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d)))
        assertFalse(a.key(gid).contentEquals(aOld))
        t.w.deliver()
        assertTrue(d.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING))
        t.w.deliver(); a.mgr.refresh(gid); t.w.deliver()
        d.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        talk(gid, a, "welcome", listOf(t.b, t.c, d)); talk(gid, d, "thanks", listOf(a, t.b, t.c))
    }

    @Test
    fun aButtonStartedOwnKeyRenewal_thatWasCutShort_isFinishedByTheNextOrdinaryRefresh() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val aOld = a.key(gid)
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS + 60_000     // a day old: the button's threshold, not the sweep's
        // The announcement cannot be posted: the next key is made and kept, nothing else happens.
        t.w.relay.faults = { r -> if (r.op == "POST post") FakeFault.FAIL_BEFORE else null }
        a.mgr.renewMemberKeys(gid)
        t.w.relay.faults = { null }
        val pending = a.rec(gid).pending
        assertNotNull(pending, "the next key was made")
        assertContentEquals(aOld, a.key(gid))
        a.kill(); a.mgr.resumePending()
        // An ordinary refresh, days before the weekly threshold: the started renewal goes through,
        // with the SAME next key.
        t.w.now += 60L * 60 * 1000
        a.mgr.refresh(gid)
        assertContentEquals(pending.pub, a.key(gid))
        assertNull(a.rec(gid).pending)
        t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        talk(gid, a, "renewed", listOf(t.b, t.c))
    }

    @Test
    fun aClockThatWasSetBack_doesNotHoldTheOwnKeyRenewalBack() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        val aOld = a.key(gid)
        // The group was made with the clock a year ahead; it is now right again.
        t.w.now -= 365L * 24 * 60 * 60 * 1000
        a.mgr.refresh(gid)
        assertContentEquals(aOld, a.key(gid))
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        a.mgr.refresh(gid)
        assertFalse(a.key(gid).contentEquals(aOld), "renewed a week after the clock was found wrong, not a year later")
    }

    @Test
    fun aRemovedMembersWrapSecret_goesInTheRemovalsOwnCommit() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid)); t.w.deliver()
        a.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        val bKey = t.b.key(gid)
        assertTrue(a.rec(gid).secrets.any { it.pub.contentEquals(bKey) }, "the renewed key came with a secret")
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, t.b.slot(gid)))
        assertTrue(a.rec(gid).secrets.none { it.pub.contentEquals(bKey) }, "erased with the removal, not at a later sweep")
        assertEquals(1, a.rec(gid).secrets.size)
    }

    // -------------------------------------------------------------- the button

    @Test
    fun theButton_saysPending_whileAReceivedKeyIsNotInARosterYet() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        // The members answer, but no roster can be written: their keys are here and wait.
        t.w.relay.faults = { if (it.op == "PUT roster") FakeFault.FAIL_BEFORE else null }
        a.mgr.renewMemberKeys(gid); t.w.deliver()
        t.w.bus.clear()
        // Pressed again: there is nothing to send, but the received keys are not in a roster.
        assertEquals(GroupV2OpResult.PENDING, a.mgr.renewMemberKeys(gid), "not 'already renewed' while a key waits for its roster")
        assertTrue(t.w.bus.none { it.kind == GroupV2Manager.KIND_RENEW_KEY }, "an answered request is not sent again")
        t.w.relay.faults = { null }
        a.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        assertEquals(GroupV2OpResult.ALREADY, a.mgr.renewMemberKeys(gid))
    }

    @Test
    fun theButton_leavesAMemberAloneThatWasRenewedLessThanADayAgo_andRenewsTheOwnKeyAfterADay() {
        if (!gv2Up()) return
        val t = three()
        val a = t.a; val gid = t.gid
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid)); t.w.deliver()
        a.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        val aOld = a.key(gid)
        t.w.bus.clear()
        // Pressed again an hour later: nobody is asked, nobody goes back to "waiting".
        t.w.now += 60L * 60 * 1000
        assertEquals(GroupV2OpResult.ALREADY, a.mgr.renewMemberKeys(gid), "the answer says nobody was asked")
        assertTrue(t.w.bus.none { it.kind == GroupV2Manager.KIND_RENEW_KEY })
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
        assertContentEquals(aOld, a.key(gid), "the admin's own key is not a day old either")
        // A day after: everyone is asked again, and the admin's own key is renewed at once.
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS
        assertEquals(GroupV2OpResult.OK, a.mgr.renewMemberKeys(gid))
        assertEquals(setOf("B", "C"), t.w.bus.filter { it.kind == GroupV2Manager.KIND_RENEW_KEY }.map { it.to }.toSet())
        assertFalse(a.key(gid).contentEquals(aOld))
        // The members answer with a proof made against the admin key they still had pinned: it counts.
        t.w.deliver()
        a.mgr.refresh(gid); t.b.mgr.refresh(gid); t.c.mgr.refresh(gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
        assertTrue(t.closed())
        talk(gid, t.b, "z", listOf(a, t.c))
    }
}
