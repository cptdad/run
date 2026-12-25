package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Contract revision 7 (docs/relay-groups-wire.md section 8): member-key renewal.
// The admin asks (g2rk), the member makes a pending key, announces it in the group
// (kind 6, under its current key) and answers (g2key); the admin puts it in a roster;
// the member takes it into use in the same commit as that roster.
// ---------------------------------------------------------------------------

private fun GroupV2Phone.rec(gid: String): GroupV2State =
    GroupV2Store.decodeState(gid, vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

private fun GroupV2Phone.key(gid: String): ByteArray = rec(gid).ownPub

private fun GroupV2Phone.slot(gid: String): Int = rec(gid).ownSlot

private fun GroupV2Phone.inbox(gid: String): String =
    mgr.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId

/** A screen drain that keeps the events too (the shared helper drops them). */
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

private fun List<GroupV2Event>.membership() = filter { it.kind == GroupV2EventKind.MEMBER_GONE || it.kind == GroupV2EventKind.MEMBER_JOINED }

/** A copy of [orig]'s whole vault, as a phone with the same name (so its pairwise sends come from the same contact). */
private fun cloneOf(orig: GroupV2Phone): GroupV2Phone {
    val c = GroupV2Phone(orig.world, orig.name)
    for ((k, v) in orig.vault.meta) c.vault.meta[k] = v
    for ((k, v) in orig.vault.contacts) c.vault.contacts[k] = v.copy(sharedSecret = v.sharedSecret.copyOf())
    return c
}

private fun GroupV2World.take(to: String, kind: String): List<GroupV2World.BusMsg> {
    val out = bus.filter { it.to == to && it.kind == kind }
    bus.removeAll(out)
    return out
}

private fun GroupV2Phone.feed(msgs: List<GroupV2World.BusMsg>) { for (m in msgs) mgr.onControl(m.fromContact, m.gid, m.kind, m.body) }

/** A well-formed chain field (`pc`): the refusals below happen before the chain value is looked at. */
private val ANY_PC = "A".repeat(GroupV3Chain.WIRE_CHARS)

private fun g2keyBody(slot: Int, pk: ByteArray, pop: ByteArray = ByteArray(32)) =
    "{\"v\":\"3\",\"slot\":\"$slot\",\"pk\":\"${encodeBase64Url(pk)}\",\"pop\":\"${encodeBase64Url(pop)}\",\"${GroupV3Chain.WIRE_FIELD}\":\"$ANY_PC\"}"

/** A `g2key` body whose proof is made with [priv] / [pub] (the key it names) for the admin of [gid]. */
private fun provenBody(admin: GroupV2Phone, gid: String, slot: Int, currentPub: ByteArray, priv: ByteArray, pub: ByteArray): String {
    val adminPub = admin.rec(gid).ownPub
    val pop = GroupV2Crypto.keyProof(GroupV2Wire.groupIdBytes(gid)!!, priv, pub, adminPub, slot, currentPub, pub)!!
    return g2keyBody(slot, pub, pop)
}

private class Trio(val w: GroupV2World, val a: GroupV2Phone, val b: GroupV2Phone, val c: GroupV2Phone, val gid: String) {
    fun statusOf(p: GroupV2Phone): GroupV2MemberKeyStatus = a.mgr.keyRenewalStatus(gid)!!.members.single { it.slot == p.slot(gid) }

    /** Admin asks, both members answer (pairwise bus delivered). */
    fun ask(): GroupV2OpResult {
        val r = a.mgr.renewMemberKeys(gid)
        w.deliver()
        return r
    }

    /** The admin's sweep commits the key roster; [who] refresh (and take the new key into use). */
    fun commitAndFollow(vararg who: GroupV2Phone) {
        a.mgr.refresh(gid)
        w.deliver()
        for (p in who) p.mgr.refresh(gid)
    }
}

/** A (admin), B, C; B and C are contacts of each other too, and every tag has crossed. */
private fun trio(seed: Int = 1): Trio {
    val w = GroupV2World(seed)
    val (a, b, c) = w.phones("A", "B", "C")
    w.pair(b, c)
    val gid = w.formGroup(a, listOf(b, c))
    w.settleTags(gid)
    return Trio(w, a, b, c, gid)
}

class GroupV2KeyRenewalTest {

    // ------------------------------------------------------------------ store

    @Test
    fun store_aRecordWithARenewalUnderWay_isFormat8_andRoundTripsByteForByte() {
        if (!gv2Up()) return
        val t = trio()
        val key = GroupV2MetaKeys.stateKey(t.gid)
        assertEquals(GroupV2Store.STATE_FMT_V8, decodeBase64(t.b.vault.meta[key]!!)[4].toInt())
        assertEquals(GroupV2OpResult.OK, t.ask())
        val raw = t.b.vault.meta[key]!!
        assertEquals(GroupV2Store.STATE_FMT_V8, decodeBase64(raw)[4].toInt())
        val s = GroupV2Store.decodeState(t.gid, raw)!!
        assertNotNull(s.pending)
        assertNotNull(s.v3!!.pendingChain, "the pending key has its own chain")
        assertTrue(s.pending!!.announcedAt > 0, "the relay took the announcement")
        assertEquals(raw, GroupV2Store.encodeState(s), "round-trips byte for byte")
        val adminRaw = t.a.vault.meta[key]!!
        val ad = GroupV2Store.decodeState(t.gid, adminRaw)!!
        assertEquals(2, ad.keyReqs.size)
        assertTrue(ad.keyReqs.all { it.newPub != null })
        assertEquals(adminRaw, GroupV2Store.encodeState(ad))
        // A truncated record does not decode (left untouched as corrupt, never misread): the last byte
        // cut, and one byte cut from a field in the middle (here inside the own key pair, and inside
        // the renewal block's pending key).
        val bytes = decodeBase64(raw)
        assertNull(GroupV2Store.decodeState(t.gid, encodeBase64(bytes.copyOfRange(0, bytes.size - 1))))
        val pendAt = (0..bytes.size - 32).first { i -> (0 until 32).all { bytes[i + it] == s.pending!!.pub[it] } }
        for (cut in listOf(bytes.size / 2, 4 + 1 + 40, pendAt + 10)) {
            val shorter = bytes.copyOfRange(0, cut) + bytes.copyOfRange(cut + 1, bytes.size)
            assertNull(GroupV2Store.decodeState(t.gid, encodeBase64(shorter)), "a byte cut at $cut")
        }
    }

    // ------------------------------------------------------------- happy path

    @Test
    fun happyPath_bothMembersRenewed_namesKept_noMembershipNotices_messagesFlow() {
        if (!gv2Up()) return
        val t = trio()
        val a = t.a; val b = t.b; val c = t.c; val gid = t.gid
        val bOld = b.key(gid); val cOld = c.key(gid)
        assertEquals(GroupV2KeyRenewalState.NONE, t.statusOf(b).state)
        assertEquals(GroupV2OpResult.OK, t.ask())
        assertEquals(GroupV2KeyRenewalState.WAITING, t.statusOf(b).state)
        assertNotNull(b.rec(gid).pending)
        t.commitAndFollow(b, c)
        assertFalse(b.key(gid).contentEquals(bOld), "B took its new key into use")
        assertFalse(c.key(gid).contentEquals(cOld))
        assertNull(b.rec(gid).pending)
        assertTrue(b.rec(gid).retired.any { it.pub.contentEquals(bOld) }, "the old key is kept for its queued blobs")
        assertTrue(b.rec(gid).tagsOwed, "the new key's tags are owed, spaced")
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(b).state)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(c).state)
        assertFalse(a.mgr.keyRenewalStatus(gid)!!.adminKeyNotCovered, "no invite is open: the admin's own key can be renewed")
        assertNull(b.mgr.keyRenewalStatus(gid), "a member sees nothing of it")
        // The admin's roster carries the new keys.
        assertTrue(a.rec(gid).members.any { it.pub.contentEquals(b.key(gid)) })
        assertTrue(a.rec(gid).members.none { it.pub.contentEquals(bOld) })
        val (_, cEvents) = c.drainAll(gid)
        assertTrue(cEvents.membership().isEmpty(), "a renewal is no leave and no join: ${cEvents.map { it.kind }}")
        assertEquals("B", c.mgr.memberNames(gid).single { it.memberId == groupV2MemberId(b.key(gid)) }.name, "C still names B")
        assertEquals("B", a.mgr.memberNames(gid).single { it.memberId == groupV2MemberId(b.key(gid)) }.name, "A still names B")
        val (_, bEvents) = b.drainAll(gid)
        assertTrue(bEvents.membership().isEmpty())
        assertEquals("C", b.mgr.memberNames(gid).single { it.memberId == groupV2MemberId(c.key(gid)) }.name)
        a.drainAll(gid)
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "from B after").status)
        assertEquals(GroupV2SendStatus.DELIVERED, c.mgr.sendDetailed(gid, "from C after").status)
        assertTrue("from B after" in c.drainAll(gid).first)
        assertTrue("from B after" in a.drainAll(gid).first)
        assertTrue("from C after" in b.drainAll(gid).first)
    }

    @Test
    fun keptVersionMessages_openWithTheRetiredKey_whichIsErasedAfterTheKeptWindow() {
        if (!gv2Up()) return
        val t = trio()
        val bOld = t.b.key(t.gid)
        t.ask()
        assertEquals(GroupV2SendStatus.DELIVERED, t.c.mgr.sendDetailed(t.gid, "before").status)
        t.commitAndFollow(t.b)
        assertFalse(t.b.key(t.gid).contentEquals(bOld))
        assertEquals(GroupV2SendStatus.DELIVERED, t.c.mgr.sendDetailed(t.gid, "after").status)
        val got = t.b.drainAll(t.gid).first
        assertTrue("before" in got, "a blob of the old version opens with the retired key: $got")
        assertTrue("after" in got)
        t.w.now += GroupV2ChainState.PREVIOUS_KEEP_MS + 60_000
        t.b.mgr.refresh(t.gid)
        assertTrue(t.b.rec(t.gid).retired.isEmpty(), "the retired key is erased once no held version lists it")
    }

    // ------------------------------------------------------ announcement order

    @Test
    fun announcementReadBeforeTheRoster_carriesTheMemberOver() {
        if (!gv2Up()) return
        val t = trio()
        t.ask()
        val (_, early) = t.c.drainAll(t.gid)   // C reads B's kind 6 before any key roster
        assertTrue(early.membership().isEmpty())
        assertTrue(t.c.rec(t.gid).keyLinks.any { !it.confirmed })
        t.commitAndFollow(t.b, t.c)
        assertTrue(t.c.rec(t.gid).keyLinks.any { it.confirmed && it.new.contentEquals(t.b.key(t.gid)) })
        assertTrue(t.c.drainAll(t.gid).second.membership().isEmpty())
        assertEquals("B", t.c.mgr.memberNames(t.gid).single { it.memberId == groupV2MemberId(t.b.key(t.gid)) }.name)
    }

    @Test
    fun announcementReadAfterTheRoster_dropsTheHeldNotices() {
        if (!gv2Up()) return
        val t = trio()
        t.ask()
        t.commitAndFollow(t.b, t.c)          // C installs the key roster first: the replacement is held
        val (_, ev) = t.c.drainAll(t.gid)    // ...then reads the announcement
        assertTrue(ev.membership().isEmpty(), "held notices dropped: ${ev.map { it.kind }}")
        assertEquals("B", t.c.mgr.memberNames(t.gid).single { it.memberId == groupV2MemberId(t.b.key(t.gid)) }.name)
    }

    @Test
    fun noAnnouncement_isAGoneAndAJoin_afterACompletedDrain() {
        if (!gv2Up()) return
        val t = trio()
        t.ask()
        // B's announcement never reaches C (the relay lost it, or C was away longer than a blob lives).
        assertEquals(1, t.w.relay.queued(t.c.inbox(t.gid)))
        t.w.relay.dropFromInbox(t.c.inbox(t.gid), 0)
        t.commitAndFollow(t.b, t.c)
        val ev = t.c.drainAll(t.gid).second.membership()
        assertEquals(listOf(GroupV2EventKind.MEMBER_GONE, GroupV2EventKind.MEMBER_JOINED), ev.map { it.kind })
        assertTrue(t.c.rec(t.gid).keyLinks.none { it.confirmed })
    }

    // ------------------------------------------------------------ copies

    @Test
    fun aCopyMadeBeforeTheRequest_cannotReadAfterTheKeyRoster() {
        if (!gv2Up()) return
        val t = trio()
        val copy = cloneOf(t.b)
        t.ask()
        t.commitAndFollow(t.b, t.c)
        assertEquals(GroupV2SendStatus.DELIVERED, t.a.mgr.sendDetailed(t.gid, "secret").status)
        val seen = copy.drainAll(t.gid).first
        assertFalse("secret" in seen)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, copy.mgr.groupStatus(t.gid).kind)
        t.w.relay.expireLeases()
        assertTrue("secret" in t.b.drainAll(t.gid).first, "the phone itself still reads it")
    }

    @Test
    fun aCopyThatAnswersFirst_takesTheSlot_andThePhoneNeedsANewInvite() {
        if (!gv2Up()) return
        val t = trio()
        val copy = cloneOf(t.b)
        t.a.mgr.renewMemberKeys(t.gid)
        val toB = t.w.take("B", GroupV2Manager.KIND_RENEW_KEY)
        copy.feed(toB)
        t.w.deliver()                       // the copy's answer and C's
        t.a.mgr.refresh(t.gid)              // the copy's key goes into the roster
        assertTrue(t.a.rec(t.gid).members.any { it.pub.contentEquals(copy.rec(t.gid).let { s -> s.pending?.pub ?: s.ownPub }) })
        t.b.feed(toB)                        // the phone answers late: its post meets the new roster
        t.w.deliver()
        t.b.mgr.refresh(t.gid)
        assertEquals(GroupV2StatusKind.NEEDS_NEW_INVITE, t.b.mgr.groupStatus(t.gid).kind)
    }

    @Test
    fun twoDifferentAnswers_markAConflict_andNothingIsCommittedForThatMember() {
        if (!gv2Up()) return
        val t = trio()
        val bOld = t.b.key(t.gid)
        val copy = cloneOf(t.b)
        t.a.mgr.renewMemberKeys(t.gid)
        val toB = t.w.take("B", GroupV2Manager.KIND_RENEW_KEY)
        copy.feed(toB)
        t.b.feed(toB)
        t.w.deliver()
        assertEquals(GroupV2KeyRenewalState.CONFLICT, t.statusOf(t.b).state)
        t.a.mgr.refresh(t.gid)
        assertTrue(t.a.rec(t.gid).members.any { it.pub.contentEquals(bOld) }, "B keeps its old key in the roster")
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state, "C is not held up")
        assertEquals(GroupV2KeyRenewalState.CONFLICT, t.statusOf(t.b).state, "the mark stays (remove and invite again)")
        // The button does not ask a member in conflict again; it is never removed automatically.
        t.w.now += GroupV2Manager.KEY_ROSTER_GAP_MS
        t.a.mgr.renewMemberKeys(t.gid)
        assertTrue(t.w.bus.none { it.to == "B" && it.kind == GroupV2Manager.KIND_RENEW_KEY })
        assertTrue(t.a.rec(t.gid).members.any { it.slot == t.b.slot(t.gid) })
    }

    // ------------------------------------------------- refused answers

    @Test
    fun wrongContact_invalidKey_andDuplicateKey_areIgnored_withoutStallingTheSweep() {
        if (!gv2Up()) return
        val t = trio()
        t.a.mgr.renewMemberKeys(t.gid)
        val toB = t.w.take("B", GroupV2Manager.KIND_RENEW_KEY)
        val bSlot = t.b.slot(t.gid)
        val fromB = t.w.contactId("A", "B")
        val fromC = t.w.contactId("A", "C")
        val bKey = t.b.key(t.gid)
        // C claims B's slot (with a valid proof for a key of its own: the request is not C's).
        val kp = x25519GenerateKeypair()
        t.a.mgr.onControl(fromC, t.gid, GroupV2Manager.KIND_NEW_KEY, provenBody(t.a, t.gid, bSlot, bKey, kp.privateKey, kp.publicKey))
        // B's contact sends a degenerate key, then C's current key (proven: the refusal is the duplicate rule).
        t.a.mgr.onControl(fromB, t.gid, GroupV2Manager.KIND_NEW_KEY, g2keyBody(bSlot, ByteArray(32)))
        val cRec = t.c.rec(t.gid)
        t.a.mgr.onControl(fromB, t.gid, GroupV2Manager.KIND_NEW_KEY, provenBody(t.a, t.gid, bSlot, bKey, cRec.ownPriv, cRec.ownPub))
        // A fresh key without a valid proof, and one with no proof at all.
        val kq = x25519GenerateKeypair()
        t.a.mgr.onControl(fromB, t.gid, GroupV2Manager.KIND_NEW_KEY, g2keyBody(bSlot, kq.publicKey, ByteArray(32) { 7 }))
        t.a.mgr.onControl(fromB, t.gid, GroupV2Manager.KIND_NEW_KEY, "{\"v\":\"3\",\"slot\":\"$bSlot\",\"pk\":\"${encodeBase64Url(kq.publicKey)}\",\"${GroupV3Chain.WIRE_FIELD}\":\"$ANY_PC\"}")
        // A version other than "3" is not read (2.0's g2key was "1", with a `ps`).
        t.a.mgr.onControl(fromB, t.gid, GroupV2Manager.KIND_NEW_KEY, "{\"v\":\"1\",\"slot\":\"$bSlot\",\"pk\":\"${encodeBase64Url(x25519GenerateKeypair().publicKey)}\"}")
        assertTrue(t.a.rec(t.gid).keyReqs.single { it.contactId == fromB }.newPub == null)
        assertEquals(GroupV2KeyRenewalState.WAITING, t.statusOf(t.b).state, "no conflict from refused answers")
        t.w.deliver()                         // C's real answer
        t.a.mgr.refresh(t.gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state, "the sweep was not held up")
        t.b.feed(toB); t.w.deliver()          // B's real answer still counts
        t.w.now += GroupV2Manager.KEY_ROSTER_GAP_MS
        t.commitAndFollow(t.b)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
    }

    @Test
    fun aKeyAnswerCarryingPs_isRefused_andNothingIsStored() {
        if (!gv2Up()) return
        val t = trio()
        t.a.mgr.renewMemberKeys(t.gid)
        t.b.feed(t.w.take("B", GroupV2Manager.KIND_RENEW_KEY))
        val answer = t.w.take("A", GroupV2Manager.KIND_NEW_KEY).single()
        val bPending = t.b.rec(t.gid).pending!!.pub
        val fromB = t.w.contactId("A", "B")
        val key = GroupV2MetaKeys.stateKey(t.gid)
        val before = t.a.vault.meta[key]
        val withPs = answer.body.dropLast(1) + ",\"ps\":\"${encodeBase64Url(ByteArray(32) { 5 })}\"}"
        val v1Ps = withPs.replace("\"v\":\"3\"", "\"v\":\"1\"")
        for (body in listOf(withPs, v1Ps)) {
            t.a.mgr.onControl(fromB, t.gid, GroupV2Manager.KIND_NEW_KEY, body)
            assertEquals(before, t.a.vault.meta[key], "nothing stored")
            assertTrue(t.a.rec(t.gid).keyReqs.single { it.contactId == fromB }.newPub == null, "no key recorded")
            assertFalse(t.a.rec(t.gid).v3!!.table!!.holds(bPending), "no chain taken")
        }
        t.a.mgr.onControl(fromB, t.gid, GroupV2Manager.KIND_NEW_KEY, answer.body)
        assertContentEquals(bPending, t.a.rec(t.gid).keyReqs.single { it.contactId == fromB }.newPub)
    }

    @Test
    fun aRequestFromSomeoneOtherThanTheAdmin_isIgnored() {
        if (!gv2Up()) return
        val t = trio()
        t.b.mgr.onControl(t.w.contactId("B", "C"), t.gid, GroupV2Manager.KIND_RENEW_KEY, "{\"v\":\"1\"}")
        assertNull(t.b.rec(t.gid).pending)
        assertTrue(t.w.bus.isEmpty())
    }

    // ----------------------------------------------- removal, hand-off, cadence

    @Test
    fun removalWins_overAReceivedKey() {
        if (!gv2Up()) return
        val t = trio()
        t.ask()
        val bNew = t.a.rec(t.gid).keyReqs.single { it.contactId == t.w.contactId("A", "B") }.newPub!!
        assertEquals(GroupV2OpResult.OK, t.a.mgr.removeMember(t.gid, t.b.slot(t.gid)))
        t.a.mgr.refresh(t.gid)
        val members = t.a.rec(t.gid).members
        assertTrue(members.none { it.pub.contentEquals(bNew) })
        assertTrue(members.none { it.slot == t.b.slot(t.gid) })
        assertTrue(t.a.rec(t.gid).keyReqs.none { it.contactId == t.w.contactId("A", "B") })
    }

    @Test
    fun aHandOff_clearsTheRequests_andCarriesNoReplacement() {
        if (!gv2Up()) return
        val t = trio()
        val bOld = t.b.key(t.gid)
        t.ask()
        assertEquals(GroupV2OpResult.OK, t.a.handOff(t.gid, t.c.slot(t.gid)))
        assertTrue(t.a.rec(t.gid).keyReqs.isEmpty())
        // C installs the hand-off roster: it names B's OLD key (A's received replacement is not carried),
        // and B keeps its pending key for a later request.
        val bPending = t.b.rec(t.gid).pending!!.pub
        t.c.mgr.refresh(t.gid)
        assertTrue(t.c.rec(t.gid).isAdmin)
        // Nothing of A's received key for B reached C: no answered request, no chain for that key, and
        // the roster still names B's old key.
        assertTrue(t.c.rec(t.gid).keyReqs.none { it.newPub != null }, "no received key carried to the new admin")
        assertFalse(t.c.rec(t.gid).v3!!.table!!.holds(bPending), "the new admin holds no chain for B's pending key")
        assertTrue(t.c.rec(t.gid).members.none { it.pub.contentEquals(bPending) })
        assertTrue(t.c.rec(t.gid).members.any { it.pub.contentEquals(bOld) }, "the hand-off roster has B's old key")
        assertContentEquals(bOld, t.b.key(t.gid))
        assertNotNull(t.b.rec(t.gid).pending, "B keeps its pending key for a later request")
        // (A format-8 admin then asks every member for a new key after its first install as admin;
        // B may answer with that same pending key.)
        t.w.settle(t.gid)
        assertTrue(t.c.rec(t.gid).isAdmin)
    }

    @Test
    fun thePendingKey_isNeverReplaced_andANewOneOnlyComesADayAfterUse() {
        if (!gv2Up()) return
        val t = trio()
        t.ask()
        val p1 = t.b.rec(t.gid).pending!!.pub
        val fromA = t.w.contactId("B", "A")
        // 20 days: past the request's life, inside a format-8 admin's 30-day absence limit.
        t.w.now += 20L * 24 * 60 * 60 * 1000
        t.b.mgr.refresh(t.gid)
        t.b.mgr.onControl(fromA, t.gid, GroupV2Manager.KIND_RENEW_KEY, "{\"v\":\"1\"}")
        assertContentEquals(p1, t.b.rec(t.gid).pending!!.pub, "the same pending key, weeks later")
        val answer = t.w.take("A", GroupV2Manager.KIND_NEW_KEY).last()
        assertTrue(answer.body.contains(encodeBase64Url(p1)))
        // Taken into use: the admin's request lapsed meanwhile, so it asks again (the button).
        t.a.mgr.renewMemberKeys(t.gid); t.w.deliver()
        t.commitAndFollow(t.b)
        assertContentEquals(p1, t.b.key(t.gid))
        t.b.mgr.onControl(fromA, t.gid, GroupV2Manager.KIND_RENEW_KEY, "{\"v\":\"1\"}")
        assertNull(t.b.rec(t.gid).pending, "no new key within a day of the last one")
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS
        t.b.mgr.onControl(fromA, t.gid, GroupV2Manager.KIND_RENEW_KEY, "{\"v\":\"1\"}")
        val p2 = t.b.rec(t.gid).pending
        assertNotNull(p2)
        assertFalse(p2.pub.contentEquals(p1))
    }

    @Test
    fun theAutomaticPath_commitsAtMostOneKeyRosterPerHour() {
        if (!gv2Up()) return
        val t = trio()
        t.a.mgr.renewMemberKeys(t.gid)
        val toC = t.w.take("C", GroupV2Manager.KIND_RENEW_KEY)
        t.w.deliver()                     // B answers
        t.a.mgr.refresh(t.gid)            // first key roster (B)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        val v = t.a.rec(t.gid).version
        t.c.feed(toC); t.w.deliver()      // C answers right after
        t.a.mgr.refresh(t.gid)
        assertEquals(v, t.a.rec(t.gid).version, "no second key roster within the hour")
        assertEquals(GroupV2KeyRenewalState.WAITING, t.statusOf(t.c).state)
        t.w.now += GroupV2Manager.KEY_ROSTER_GAP_MS
        t.a.mgr.refresh(t.gid)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
    }

    @Test
    fun theButton_commitsReceivedKeysAtOnce() {
        if (!gv2Up()) return
        val t = trio()
        t.a.mgr.renewMemberKeys(t.gid)
        val toC = t.w.take("C", GroupV2Manager.KIND_RENEW_KEY)
        t.w.deliver(); t.a.mgr.refresh(t.gid)
        t.c.feed(toC); t.w.deliver()
        t.a.mgr.renewMemberKeys(t.gid)    // within the hour: the button path is not limited
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
    }

    @Test
    fun theSevenDayRenewal_alsoAsksEveryLinkedMember() {
        if (!gv2Up()) return
        val t = trio()
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        t.a.mgr.refresh(t.gid)
        val asked = t.w.bus.filter { it.kind == GroupV2Manager.KIND_RENEW_KEY }.map { it.to }.toSet()
        assertEquals(setOf("B", "C"), asked)
    }

    // ------------------------------------------------------- cannot / lapse

    @Test
    fun aMemberWithoutAContactLink_cannotBeAsked() {
        if (!gv2Up()) return
        val t = trio()
        t.w.unpair(t.a, t.b)
        assertEquals(GroupV2KeyRenewalState.CANNOT, t.statusOf(t.b).state)
        assertEquals(GroupV2OpResult.OK, t.a.mgr.renewMemberKeys(t.gid))
        assertEquals(setOf("C"), t.w.bus.filter { it.kind == GroupV2Manager.KIND_RENEW_KEY }.map { it.to }.toSet())
        t.w.unpair(t.a, t.c)
        t.w.bus.clear()
        assertEquals(GroupV2OpResult.NOT_FOUND, t.a.mgr.renewMemberKeys(t.gid))
    }

    @Test
    fun anUnansweredRequest_isSentAgainOnTheBackOff_thenLapsesAfterSevenDays() {
        if (!gv2Up()) return
        val t = trio()
        t.w.dropControl = { it.kind == GroupV2Manager.KIND_RENEW_KEY && it.to == "B" }
        t.ask()
        val asked = t.statusOf(t.b)
        assertEquals(GroupV2KeyRenewalState.WAITING, asked.state)
        assertEquals(t.w.now, asked.sinceMs)
        val before = t.w.controlsDropped
        t.w.now += GroupV2Manager.RESEND_MIN_MS + 1
        t.a.mgr.refresh(t.gid); t.w.deliver()
        assertTrue(t.w.controlsDropped > before, "sent again on the back-off")
        val firstAsk = asked.sinceMs
        t.w.now += GroupV2Manager.KEY_REQ_LIFE_MS
        assertEquals(GroupV2KeyRenewalState.NONE, t.statusOf(t.b).state, "lapsed unanswered (as the screen draws it)")
        // The sweep drops the lapsed request and — the member's last ask is a week old — asks anew.
        t.a.mgr.refresh(t.gid)
        val again = t.statusOf(t.b)
        assertEquals(GroupV2KeyRenewalState.WAITING, again.state)
        assertTrue(again.sinceMs > firstAsk, "a new request, not the old one")
        assertEquals(t.w.now, again.sinceMs)
    }

    // ----------------------------------------------------- kill at every step

    @Test
    fun aKillAtEveryCheckpoint_stillEndsRenewed_andTheGroupStillTalks() {
        if (!gv2Up()) return
        val member = listOf("rekey.pending", "rekey.announced", "rekey.answered")
        val admin = listOf("rekey.asked", "rekey.received", "roster.sealed", "roster.put", "roster.installed")
        val promote = listOf("rekey.promoted", "fetch.installed")
        for (point in member + admin + promote) {
            val t = trio(seed = point.hashCode())
            val bOld = t.b.key(t.gid)
            val victim = when (point) { in member, in promote -> t.b; else -> t.a }
            var died = false
            when (point) {
                in member -> {
                    t.a.mgr.renewMemberKeys(t.gid)
                    died = victim.runKilledAt(point) { t.w.deliver() }
                    t.w.deliver()
                }
                "rekey.asked" -> { died = victim.runKilledAt(point) { t.a.mgr.renewMemberKeys(t.gid) }; t.w.deliver() }
                "rekey.received" -> { t.a.mgr.renewMemberKeys(t.gid); died = victim.runKilledAt(point) { t.w.deliver() }; t.w.deliver() }
                in admin -> { t.ask(); died = victim.runKilledAt(point) { t.a.mgr.refresh(t.gid) } }
                else -> { t.ask(); t.a.mgr.refresh(t.gid); died = victim.runKilledAt(point) { t.b.mgr.refresh(t.gid) } }
            }
            assertTrue(died, "killed at $point")
            repeat(6) {
                t.w.now += GroupV2Manager.KEY_ROSTER_GAP_MS + 60_000
                for (p in listOf(t.a, t.b, t.c)) p.mgr.resumePending()
                for (p in listOf(t.a, t.b, t.c)) { p.mgr.refresh(t.gid); t.w.deliver() }
                for (p in listOf(t.a, t.b, t.c)) p.drainAll(t.gid)
            }
            val bNow = t.b.key(t.gid)
            assertFalse(bNow.contentEquals(bOld), "renewed after a kill at $point")
            assertNull(t.b.rec(t.gid).pending, point)
            assertTrue(t.a.rec(t.gid).members.any { it.pub.contentEquals(bNow) }, point)
            assertEquals(GroupV2StatusKind.OK, t.b.mgr.groupStatus(t.gid).kind, point)
            assertEquals(GroupV2SendStatus.DELIVERED, t.c.mgr.sendDetailed(t.gid, "to B $point").status, point)
            assertTrue("to B $point" in t.b.drainAll(t.gid).first, point)
            assertEquals(GroupV2SendStatus.DELIVERED, t.b.mgr.sendDetailed(t.gid, "from B $point").status, point)
            assertTrue("from B $point" in t.c.drainAll(t.gid).first, point)
        }
    }

    // ------------------------------------------------ follow-up round (review of 36eff13b)

    /** Fix 1: another member cannot claim a victim's announced key for its own slot first. */
    @Test
    fun anotherMember_cannotClaimTheVictimsNextKey_withoutItsPrivateKey() {
        if (!gv2Up()) return
        val t = trio()
        t.a.mgr.renewMemberKeys(t.gid)
        val toB = t.w.take("B", GroupV2Manager.KIND_RENEW_KEY)
        val toC = t.w.take("C", GroupV2Manager.KIND_RENEW_KEY)
        t.b.feed(toB)                                        // B announces its next key (kind 6) and answers
        val bAnswer = t.w.take("A", GroupV2Manager.KIND_NEW_KEY)
        val victim = t.b.rec(t.gid).pending!!.pub
        t.c.drainAll(t.gid)
        assertTrue(t.c.rec(t.gid).keyLinks.any { it.new.contentEquals(victim) }, "C read B's announcement")
        // C, holding an open request, answers FIRST with B's key — a proof it can only make with its own key.
        val cRec = t.c.rec(t.gid)
        val forged = GroupV2Crypto.keyProof(GroupV2Wire.groupIdBytes(t.gid)!!, cRec.ownPriv, cRec.ownPub, t.a.key(t.gid), cRec.ownSlot, cRec.ownPub, victim)!!
        val fromC = t.w.contactId("A", "C")
        t.a.mgr.onControl(fromC, t.gid, GroupV2Manager.KIND_NEW_KEY, g2keyBody(cRec.ownSlot, victim, forged))
        t.a.mgr.onControl(fromC, t.gid, GroupV2Manager.KIND_NEW_KEY, g2keyBody(cRec.ownSlot, victim))
        val cReq = t.a.rec(t.gid).keyReqs.single { it.contactId == fromC }
        assertNull(cReq.newPub, "no answer recorded")
        assertFalse(cReq.conflict, "no conflict")
        assertEquals(GroupV2KeyRenewalState.WAITING, t.statusOf(t.c).state)
        // B's own answer is accepted and rostered.
        t.a.feed(bAnswer)
        t.commitAndFollow(t.b)
        assertContentEquals(victim, t.b.key(t.gid))
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        // C's genuine answer still works.
        t.c.feed(toC); t.w.deliver()
        t.w.now += GroupV2Manager.KEY_ROSTER_GAP_MS
        t.commitAndFollow(t.c)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.c).state)
    }

    /** B's kind 6 sealed under a version B was a member of, naming [next]; put in [to]'s inbox (as if posted then). */
    private fun injectAnnouncement(t: Trio, sealer: GroupV2State, next: ByteArray, to: GroupV2Phone) {
        val gidBytes = GroupV2Wire.groupIdBytes(t.gid)!!
        val chains = GroupV2ChainState.deserialize(sealer.chains)!!
        val cache = GroupV2PairKeyCache(gidBytes, sealer.ownPriv, sealer.ownPub)
        val blob = (GroupV2Crypto.sealMessage(gidBytes, chains, cache, GroupV2Wire.KIND_NEXT_KEY, 0L, next) as GroupV2SealResult.Sealed).blob
        t.w.relay.inboxes[to.inbox(t.gid)]!!.blobs.add(FakeGroupRelay.Blob(blob, encodeBase64Url(generateSecureRandom(16)).take(22)))
    }

    /** Fix 2, announcement read LAST: B announced E's key, B was removed in v, E seated at B's slot in v + 1. */
    @Test
    fun removeThenSeat_announcementReadLast_isALeaveAndAJoin_nothingCarried() {
        if (!gv2Up()) return
        val t = trio()
        val e = t.w.phone("E")
        val bRec = t.b.rec(t.gid)                            // B's state while still a member
        val bSlot = bRec.ownSlot
        assertEquals(GroupV2OpResult.OK, t.a.mgr.removeMember(t.gid, bSlot))
        t.c.mgr.refresh(t.gid)                              // C holds v (B gone)
        val (_, gone) = t.c.drainAll(t.gid)
        assertEquals(GroupV2OpResult.OK, t.a.mgr.invite(t.gid, t.a.contactOf(e))); t.w.deliver()
        assertEquals(GroupV2OpResult.OK, e.mgr.acceptInvite(t.gid)); t.w.deliver()
        t.w.settle(t.gid)
        assertEquals(bSlot, e.slot(t.gid), "E took B's freed slot")
        t.c.mgr.refresh(t.gid)                              // C holds v + 1 (E at that slot)
        injectAnnouncement(t, bRec, e.key(t.gid), t.c)
        val (_, ev) = t.c.drainAll(t.gid)
        val kinds = (gone + ev).membership().map { it.kind }
        assertTrue(GroupV2EventKind.MEMBER_GONE in kinds && GroupV2EventKind.MEMBER_JOINED in kinds, "$kinds")
        assertTrue(t.c.rec(t.gid).keyLinks.none { it.confirmed }, "no succession across two versions")
        assertFalse(t.c.mgr.memberNames(t.gid).single { it.memberId == groupV2MemberId(e.key(t.gid)) }.name == "B", "B's name is not handed to E")
    }

    /** Fix 2, announcement read FIRST (before the seating roster). */
    @Test
    fun removeThenSeat_announcementReadFirst_isALeaveAndAJoin_nothingCarried() {
        if (!gv2Up()) return
        val t = trio()
        val e = t.w.phone("E")
        val bRec = t.b.rec(t.gid)
        val bSlot = bRec.ownSlot
        assertEquals(GroupV2OpResult.OK, t.a.mgr.removeMember(t.gid, bSlot))
        t.c.mgr.refresh(t.gid)
        val events = ArrayList(t.c.drainAll(t.gid).second)
        assertEquals(GroupV2OpResult.OK, t.a.mgr.invite(t.gid, t.a.contactOf(e))); t.w.deliver()
        assertEquals(GroupV2OpResult.OK, e.mgr.acceptInvite(t.gid))
        val join = t.w.take("A", GroupV2Manager.KIND_JOIN)  // E's key exists; the seating roster waits
        injectAnnouncement(t, bRec, e.rec(t.gid).ownPub, t.c)
        events += t.c.drainAll(t.gid).second               // C reads the announcement first
        assertTrue(t.c.rec(t.gid).keyLinks.any { !it.confirmed })
        t.a.feed(join); t.w.deliver()
        t.w.settle(t.gid)
        assertEquals(bSlot, e.slot(t.gid))
        t.c.mgr.refresh(t.gid)
        events += t.c.drainAll(t.gid).second
        val kinds = events.membership().map { it.kind }
        assertTrue(GroupV2EventKind.MEMBER_GONE in kinds && GroupV2EventKind.MEMBER_JOINED in kinds, "$kinds")
        assertTrue(t.c.rec(t.gid).keyLinks.none { it.confirmed })
        assertFalse(t.c.mgr.memberNames(t.gid).single { it.memberId == groupV2MemberId(e.key(t.gid)) }.name == "B")
    }

    /** Fix 3: a relay failure right after the 7-day renewal commit does not cost a week of asking. */
    @Test
    fun aFailureRightAfterTheRenewalCommit_theNextSweepStillAsks() {
        if (!gv2Up()) return
        val t = trio()
        t.w.now += GroupV2Manager.RENEW_MS + 60_000
        val v = t.a.rec(t.gid).version
        var put = false
        t.w.relay.faults = { r ->
            if (r.op == "PUT roster") { put = true; null }
            else if (put && r.op == "GET state") FakeFault.FAIL_BEFORE else null
        }
        t.a.mgr.refresh(t.gid)
        assertTrue(t.a.rec(t.gid).version > v, "the renewal roster was committed")
        assertTrue(t.w.bus.none { it.kind == GroupV2Manager.KIND_RENEW_KEY }, "the sweep ended before asking")
        t.w.relay.faults = { null }
        t.a.mgr.refresh(t.gid)
        assertEquals(setOf("B", "C"), t.w.bus.filter { it.kind == GroupV2Manager.KIND_RENEW_KEY }.map { it.to }.toSet())
    }

    /** Fix 4: a received key does not lapse before it is rostered. */
    @Test
    fun aReceivedKey_isStillRostered_afterTheAdminWasAwayEightDays() {
        if (!gv2Up()) return
        val t = trio()
        t.a.mgr.renewMemberKeys(t.gid)
        val toC = t.w.take("C", GroupV2Manager.KIND_RENEW_KEY)
        t.w.deliver()                                       // B's answer is received, nothing rostered yet
        assertNotNull(t.a.rec(t.gid).keyReqs.single { it.contactId == t.w.contactId("A", "B") }.newPub)
        t.w.now += 8L * 24 * 60 * 60 * 1000
        t.a.mgr.unlock()                                    // the admin opens the app: the unlock prunes first
        assertNotNull(t.a.rec(t.gid).keyReqs.singleOrNull { it.contactId == t.w.contactId("A", "B") }?.newPub, "the received key is kept")
        assertEquals(GroupV2KeyRenewalState.WAITING, t.statusOf(t.b).state)
        t.commitAndFollow(t.b)
        assertEquals(GroupV2KeyRenewalState.RENEWED, t.statusOf(t.b).state)
        assertNull(t.b.rec(t.gid).pending)
        assertTrue(toC.isNotEmpty())
    }

    /** Fix 5: a promotion time ahead of the clock (the clock went back) rests 24 h from now, not until it catches up. */
    @Test
    fun aClockSetBack_restsAtMostADayFromNow() {
        if (!gv2Up()) return
        val t = trio()
        t.ask()
        t.commitAndFollow(t.b)
        assertNotNull(t.b.rec(t.gid).promotedAt.takeIf { it > 0 })
        val fromA = t.w.contactId("B", "A")
        t.w.now -= 5L * 24 * 60 * 60 * 1000
        t.b.mgr.onControl(fromA, t.gid, GroupV2Manager.KIND_RENEW_KEY, "{\"v\":\"1\"}")
        assertNull(t.b.rec(t.gid).pending, "resting")
        assertEquals(t.w.now, t.b.rec(t.gid).promotedAt, "brought back to now, durably")
        t.w.now += GroupV2Manager.KEY_PROMOTION_REST_MS
        t.b.mgr.onControl(fromA, t.gid, GroupV2Manager.KIND_RENEW_KEY, "{\"v\":\"1\"}")
        assertNotNull(t.b.rec(t.gid).pending, "a day after the clamp, not five days later")
    }

    // ------------------------------------------------------------ transport

    @Test
    fun theTwoControlKinds_rideTheRatchetOnly_andAStaticCopyIsDropped() {
        assertTrue(GroupV2Manager.KIND_RENEW_KEY in MessageManager.GROUP_V2_CONTROL_KINDS)
        assertTrue(GroupV2Manager.KIND_NEW_KEY in MessageManager.GROUP_V2_CONTROL_KINDS)
        assertTrue(MessageManager.isRatchetSealedControlKind(GroupV2Manager.KIND_RENEW_KEY, groupScoped = true))
        assertTrue(MessageManager.isRatchetSealedControlKind(GroupV2Manager.KIND_NEW_KEY, groupScoped = true))
    }

    /** Full stack (MessageManager + GroupManager): the pair travels sealed by the ratchet; names and messages survive. */
    @Test
    fun throughTheFacade_overTheRatchet_aMemberIsRenewed() {
        if (!gv2Up()) return
        val w = HookWorld()
        val a = w.phone("A"); val b = w.phone("B"); val c = w.phone("C")
        w.pair(a, b); w.pair(a, c); w.pair(b, c)
        w.exchange(a, b); w.exchange(a, c); w.exchange(b, c)
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b), a.cid(c)))!!
        b.gm.pollAllControls(); c.gm.pollAllControls()
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a))); assertTrue(c.gm.acceptRelayGroupInvite(gid, c.cid(a)))
        w.settle(gid)
        b.poll(gid); c.poll(gid); a.poll(gid)
        val bOld = b.memberId(gid, "B")
        assertNull(b.gm.relayGroupKeyRenewal(gid), "a member sees nothing of it")
        assertEquals(GroupV2OpResult.OK, a.gm.renewRelayGroupMemberKeys(gid))
        assertEquals(GroupV2KeyRenewalState.WAITING, a.gm.relayGroupKeyRenewal(gid)!!.members.first().state)
        w.settle(gid)
        b.poll(gid); c.poll(gid); a.poll(gid)
        w.settle(gid)
        val bNew = b.memberId(gid, "B")
        assertTrue(bNew != bOld, "B's member key was renewed")
        val st = a.gm.relayGroupKeyRenewal(gid)!!
        assertFalse(st.adminKeyNotCovered)
        assertTrue(st.members.all { it.state == GroupV2KeyRenewalState.RENEWED }, "${st.members.map { it.state }}")
        assertEquals(setOf("A", "B", "C"), c.names(gid))
        assertEquals(2, b.gm.sendGroupMessage(gid, "new key").delivered)
        val atC = c.poll(gid).filter { !it.isSystem }
        assertEquals(listOf("new key"), atC.map { it.text })
        assertEquals("B", atC.single().senderAlias)
        assertEquals(listOf("new key"), a.texts(gid))
    }
}
