package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Contract revision 5 (docs/relay-groups-wire.md section 6): no chosen names; a
// member is named by this phone's contact (6.2), contact tags find members who
// already are contacts (6.3), and the admin introduces the rest (6.4).
// ---------------------------------------------------------------------------

private fun GroupV2Phone.state(gid: String): GroupV2State =
    GroupV2Store.decodeState(gid, vault.meta[GroupV2MetaKeys.stateKey(gid)]!!)!!

private fun GroupV2Phone.pub(gid: String): ByteArray = state(gid).ownPub

private fun GroupV2Phone.memberNamed(gid: String, other: GroupV2Phone): GroupV2MemberInfo =
    mgr.memberNames(gid).single { it.memberId == groupV2MemberId(other.pub(gid)) }

/** The tag values of a kind-4 payload, as hex. */
private fun tagValues(payload: ByteArray): Set<String> =
    GroupV2Wire.decodeContactTags(payload)!!.tags.map { bytesToHex(it) }.toSet()

private fun GroupV2Phone.inboxQueued(gid: String): Int =
    world.relay.queued(mgr.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId)

/** The admin's introduction starts, recorded; offer aliases from a map. */
private class FakeIntroductions(var answer: GroupV2IntroStart = GroupV2IntroStart.STARTED) : GroupV2Introductions {
    val starts = ArrayList<List<Any>>()
    val aliases = HashMap<String, String>()
    override fun start(groupId: String, contactA: String, pubA: ByteArray, contactB: String, pubB: ByteArray): GroupV2IntroStart {
        starts.add(listOf(groupId, contactA, bytesToHex(pubA), contactB, bytesToHex(pubB)))
        return answer
    }
    override fun offerAlias(groupId: String, pub: ByteArray): String? = aliases["$groupId|${bytesToHex(pub)}"]
}

/** A group of A (admin) with [members]; every phone drains and refreshes until the tags have crossed. */
private fun GroupV2World.groupWithTags(admin: GroupV2Phone, members: List<GroupV2Phone>): String {
    val gid = formGroup(admin, members)
    settleTags(gid)
    return gid
}

class GroupV2NamesTest {

    @Test
    fun rosterBody_formatOne_isRejected() {
        val body = GroupV2RosterBody(0, "G", ByteArray(32) { 9 }, listOf(GroupV2Member(0, ByteArray(32) { 1 })), null, emptyList(), 1L)
        val enc = GroupV2Wire.encodeRosterBody(body)!!
        assertEquals(GroupV2Wire.BODY_FMT, enc[0].toInt())
        assertNotNull(GroupV2Wire.decodeRosterBody(enc))
        val old = enc.copyOf(); old[0] = 1
        assertNull(GroupV2Wire.decodeRosterBody(old), "a format-1 (nickname) body is rejected")
    }

    @Test
    fun contactTagCodec_isStrict() {
        val nonce = ByteArray(8) { 5 }
        val tags = List(16) { ByteArray(8) { b -> (it + b).toByte() } }
        val enc = GroupV2Wire.encodeContactTags(nonce, tags)!!
        assertEquals(8 + 2 + 16 * 8, enc.size)
        val dec = GroupV2Wire.decodeContactTags(enc)!!
        assertEquals(16, dec.tags.size)
        assertTrue(dec.nonce.contentEquals(nonce))
        assertNull(GroupV2Wire.encodeContactTags(ByteArray(7), tags), "the nonce is 8 bytes")
        assertNull(GroupV2Wire.encodeContactTags(nonce, tags.take(15)), "not a multiple of 16")
        assertNull(GroupV2Wire.encodeContactTags(nonce, emptyList()), "at least 16")
        assertNull(GroupV2Wire.encodeContactTags(nonce, List(GroupV2Wire.MAX_CONTACT_TAGS + 16) { ByteArray(8) }))
        assertNotNull(GroupV2Wire.encodeContactTags(nonce, List(GroupV2Wire.MAX_CONTACT_TAGS) { ByteArray(8) }))
        assertNull(GroupV2Wire.decodeContactTags(enc + byteArrayOf(0)), "trailing byte")
        assertNull(GroupV2Wire.decodeContactTags(enc.copyOf(enc.size - 1)), "truncated")
        val badCount = enc.copyOf(); badCount[9] = 17
        assertNull(GroupV2Wire.decodeContactTags(badCount))
        assertNull(GroupV2Wire.decodeContactTags(enc.copyOfRange(8, enc.size)), "the format without a nonce is not read")
    }

    @Test
    fun maxContactTags_fitOneMessageToSixtyThreeRecipients() {
        // The largest tag list still seals into a 16 384-byte message for a full group (the reason
        // contract 6.3's "2 000" was corrected to 1 008).
        val plain = 9 + 8 + 2 + GroupV2Wire.MAX_CONTACT_TAGS * 8
        var padded = 256
        while (padded < 4 + plain) padded *= 2
        assertTrue(GroupV2Wire.MESSAGE_HEADER_BYTES + 1 + 63 * 17 + GroupV2Wire.GCM_OVERHEAD + padded <= GroupV2Wire.MAX_MESSAGE_BYTES)
        val plain2 = 9 + 8 + 2 + (GroupV2Wire.MAX_CONTACT_TAGS + 16) * 8
        var padded2 = 256
        while (padded2 < 4 + plain2) padded2 *= 2
        assertTrue(GroupV2Wire.MESSAGE_HEADER_BYTES + 1 + 63 * 17 + GroupV2Wire.GCM_OVERHEAD + padded2 > GroupV2Wire.MAX_MESSAGE_BYTES)
    }

    @Test
    fun names_resolveContactThenOfferAliasThenMemberN_andFollowARename() {
        if (!gv2Up()) return
        val prev = platformStringOverride
        platformStringOverride = { key, args -> if (key == GroupV2Manager.MEMBER_UNNAMED_KEY) "Member ${args[0]}" else key }
        try {
            val w = GroupV2World()
            val (a, b, c) = w.phones("A", "B", "C")
            val intro = FakeIntroductions()
            b.mgr.introductions = intro
            val gid = w.formGroup(a, listOf(b, c))
            // B: A is a contact (the inviter), C is not, and no offer names C yet.
            assertEquals("A", b.memberNamed(gid, a).name)
            assertEquals(b.contactOf(a), b.memberNamed(gid, a).contactId)
            val cInfo = b.memberNamed(gid, c)
            assertEquals("Member ${cInfo.slot + 1}", cInfo.name)
            assertNull(cInfo.contactId); assertNull(cInfo.offerAlias)
            // An introduction offer for C names C by its alias.
            intro.aliases["$gid|${bytesToHex(c.pub(gid))}"] = "Quiet Owl"
            assertEquals("Quiet Owl", b.memberNamed(gid, c).name)
            assertEquals("Quiet Owl", b.memberNamed(gid, c).offerAlias)
            // A rename of the contact shows at once (the name is drawn, never stored).
            val row = b.vault.getContact(b.contactOf(a))!!
            b.vault.insertContact(row.copy(alias = "Anna"))
            assertEquals("Anna", b.memberNamed(gid, a).name)
            // The own entry.
            assertTrue(b.mgr.memberNames(gid).single { it.isSelf }.name == GroupV2Manager.MEMBER_SELF_KEY)
            // A deleted contact counts as no link.
            w.unpair(b, a)
            val gone = b.memberNamed(gid, a)
            assertNull(gone.contactId)
            assertEquals("Member ${gone.slot + 1}", gone.name)
            // A received message carries the drawn name.
            assertEquals(GroupV2SendStatus.DELIVERED, c.mgr.sendDetailed(gid, "hi").status)
            val p = b.mgr.drainPending(gid)
            assertEquals("Quiet Owl", p.result.messages.single { it.text == "hi" }.senderAlias)
            p.commit()
        } finally {
            platformStringOverride = prev
        }
    }

    @Test
    fun theNicknameMetaKey_isNotWritten() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        w.formGroup(a, listOf(b))
        assertTrue(a.vault.meta.keys.none { it == GroupManager.LEGACY_RELAY_GROUP_NICK_META })
        assertTrue(b.vault.meta.keys.none { it == GroupManager.LEGACY_RELAY_GROUP_NICK_META })
    }
}

class GroupV2ContactTagsTest {

    @Test
    fun tags_linkTwoNonAdminMembersWhoAreContacts_andNotStrangers() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        w.pair(b, c)   // B and C know each other; D knows only A
        val gid = w.groupWithTags(a, listOf(b, c, d))
        assertEquals(b.contactOf(c), b.memberNamed(gid, c).contactId)
        assertEquals("C", b.memberNamed(gid, c).name)
        assertEquals(c.contactOf(b), c.memberNamed(gid, b).contactId)
        assertNull(b.memberNamed(gid, d).contactId, "D is no contact of B")
        assertNull(d.memberNamed(gid, b).contactId, "B is no contact of D")
        // Every member was heard from by everyone (a flag per member, no tags kept).
        assertEquals(3, b.state(gid).heard.size)
    }

    /**
     * Review 2026-11-30, finding 7: with fixed real tags and fresh random padding, two tag posts of
     * one member key could be intersected to the exact number of contacts. A per-post nonce makes
     * every tag of a post new: two posts share no tag value, and matching still works.
     */
    @Test
    fun twoTagPostsOfOneMember_shareNoTagValue_andStillLinkTheRightContact() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        w.pair(b, c)
        val gid = w.groupWithTags(a, listOf(b, c))
        val one = tagValues(b.mgr.tagsPayloadForTest(gid)!!)
        val two = tagValues(b.mgr.tagsPayloadForTest(gid)!!)
        assertTrue(one.isNotEmpty() && two.isNotEmpty())
        assertTrue(one.intersect(two).isEmpty(), "no tag value is shared between two posts")
        assertEquals(c.contactOf(b), c.memberNamed(gid, b).contactId, "the tags still link B for C")
        assertEquals(b.contactOf(c), b.memberNamed(gid, c).contactId)
    }

    @Test
    fun aTagListPostedUnderAnotherMembersKey_linksNothing() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, e) = w.phones("A", "B", "C", "E")
        w.pair(b, e)
        val gid = w.groupWithTags(a, listOf(b, c, e))
        assertEquals(b.contactOf(e), b.memberNamed(gid, e).contactId)
        // C copies E's genuine tag list (bound to E's member key) and posts it as its own.
        val ss = b.vault.getContact(b.contactOf(e))!!.sharedSecret
        val gidBytes = GroupV2Wire.groupIdBytes(gid)!!
        val nonce = generateSecureRandom(GroupV2Wire.CONTACT_TAG_NONCE_BYTES)
        val real = GroupV2Crypto.contactTag(ss, gidBytes, e.pub(gid), nonce)!!
        val list = listOf(real) + List(15) { generateSecureRandom(8) }
        assertTrue(c.mgr.postSilentForTest(gid, GroupV2Wire.KIND_CONTACT_TAGS, GroupV2Wire.encodeContactTags(nonce, list)!!))
        b.drain(gid)
        assertNull(b.memberNamed(gid, c).contactId, "a copied tag list does not link the copier")
        assertEquals(b.contactOf(e), b.memberNamed(gid, e).contactId, "and does not move E's link")
    }

    @Test
    fun tagsAndAsks_neverMakeABubble_orAnUnreadCount() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // The joins sent tags and asks: they are queued for A.
        assertTrue(a.inboxQueued(gid) > 0)
        // The unread sweep takes them off without a screen drain: nothing is left to count.
        val none = a.mgr.absorbSilent(gid)
        assertEquals(0, none?.queued)
        assertEquals(0, none?.showable)
        assertEquals(0, a.inboxQueued(gid))
        // A real message is never taken by it.
        assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "real").status)
        assertTrue(c.mgr.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        val one = a.mgr.absorbSilent(gid)
        assertEquals(1, one?.queued, "the text stays queued (the ask after it is taken)")
        assertEquals(1, one?.showable, "and it is what may be shown")
        val p = a.mgr.drainPending(gid)
        assertEquals(listOf("real"), p.result.messages.map { it.text })
        p.commit()
        // A drain of tags alone shows nothing.
        assertTrue(b.mgr.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        val q = c.mgr.drainPending(gid)
        assertTrue(q.result.messages.none { it.text != "real" })
        q.commit()
    }

    @Test
    fun askAnswer_atMostOncePerTenMinutes_andAskRepeat_atMostOncePerDay() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val first = b.state(gid)
        assertTrue(first.lastTagsAt > 0 && first.lastAskAt > 0, "both sent at first membership")
        assertEquals(0L, first.tagsDueAt); assertFalse(first.askDue)
        // C asks right away: B answers no sooner than 10 minutes after its last tags, through the
        // sweep's one-group-per-gap pass (finding 6), never from a screen's refresh.
        assertTrue(c.mgr.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        b.drain(gid)
        assertEquals(first.lastTagsAt + GroupV2Manager.TAGS_ANSWER_MIN_MS, b.state(gid).tagsDueAt)
        b.mgr.sweepAll()
        assertEquals(first.lastTagsAt, b.state(gid).lastTagsAt, "not yet")
        w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS
        b.mgr.refresh(gid)
        assertEquals(first.lastTagsAt, b.state(gid).lastTagsAt, "a refresh answers nothing")
        b.mgr.sweepAll()
        assertEquals(0L, b.state(gid).tagsDueAt)
        assertEquals(w.now, b.state(gid).lastTagsAt, "answered once the 10 minutes passed")
        // C has drained nothing, so it has heard from nobody: it asks again, but once a day.
        val askedAt = c.state(gid).lastAskAt
        assertTrue(c.state(gid).heard.isEmpty())
        w.now += 60_000
        c.mgr.refresh(gid)
        assertEquals(askedAt, c.state(gid).lastAskAt, "no second ask within a day")
        w.now = askedAt + GroupV2Manager.ASK_REPEAT_MS
        c.mgr.refresh(gid)
        assertEquals(w.now, c.state(gid).lastAskAt, "asked again after a day")
        // A and B read C's asks and answer (no sooner than 10 minutes after their last tags; a member
        // that joined before C sent its first tags before C was there to get them).
        a.drain(gid); b.drain(gid)
        w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS + 1
        a.mgr.sweepAll(); b.mgr.sweepAll()
        // Once everyone was heard from, no more asks.
        c.drain(gid)
        val heardAll = c.state(gid)
        assertEquals(2, heardAll.heard.size)
        w.now = heardAll.lastAskAt + 2 * GroupV2Manager.ASK_REPEAT_MS
        c.mgr.refresh(gid)
        assertEquals(heardAll.lastAskAt, c.state(gid).lastAskAt)
    }

    @Test
    fun aGainedContact_resendsTheTags_inEveryActiveGroup() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c, d) = w.phones("A", "B", "C", "D")
        val g1 = w.groupWithTags(a, listOf(b, c))
        val g2 = w.formGroup(d, listOf(b))
        assertNull(c.memberNamed(g1, b).contactId, "B and C are strangers")
        w.now += 60_000
        val before1 = b.state(g1).lastTagsAt
        val before2 = b.state(g2).lastTagsAt
        // B and C pair (QR): both phones write the mark; the sweeps re-send the tags in every group,
        // one group at a time, a random 10 to 60 minutes apart.
        w.pair(b, c)
        GroupV2ContactGain.mark(b.vault)
        assertNotNull(b.vault.meta[GroupV2MetaKeys.CONTACTS_GAINED])
        b.mgr.sweepAll()
        assertNull(b.vault.meta[GroupV2MetaKeys.CONTACTS_GAINED], "the mark is cleared once every group took it")
        assertEquals(1, listOf(b.state(g1).lastTagsAt > before1, b.state(g2).lastTagsAt > before2).count { it })
        w.now += GroupV2Manager.TAG_GAP_MAX_MS
        b.mgr.sweepAll()
        assertTrue(b.state(g1).lastTagsAt > before1)
        assertTrue(b.state(g2).lastTagsAt > before2)
        c.drain(g1)
        assertEquals(c.contactOf(b), c.memberNamed(g1, b).contactId, "C recognises B from B's new tags")
    }
}

class GroupV2IntroductionPolicyTest {

    @Test
    fun newcomer_autoAcceptsFirstRosterMembers_onlyAfterHearingThem_andEarlierMembersAreAsked() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, x, n) = w.phones("A", "X", "N")
        val gid = w.groupWithTags(a, listOf(x))
        a.mgr.invite(gid, a.contactOf(n)); w.deliver()
        assertEquals(GroupV2OpResult.OK, n.mgr.acceptInvite(gid)); w.deliver(); w.settle(gid)
        val adminOfN = n.contactOf(a)
        // N is in, but has not heard X yet: held.
        assertEquals(GroupOfferDecision.HOLD, n.mgr.decideGroupOffer(gid, x.pub(gid), adminOfN))
        // X hears N's tags and ask; X answers through its sweep's spaced pass (finding 6: up to one
        // gap later); N hears X.
        x.drain(gid)
        w.now += GroupV2Manager.TAG_GAP_MAX_MS + 1
        x.mgr.sweepAll()
        n.drain(gid)
        assertEquals(GroupOfferDecision.AUTO_ACCEPT, n.mgr.decideGroupOffer(gid, x.pub(gid), adminOfN), "X was in N's first roster")
        // X (there before N) is asked about N.
        assertEquals(GroupOfferDecision.SHOW, x.mgr.decideGroupOffer(gid, n.pub(gid), x.contactOf(a)))
        assertEquals("Group", x.mgr.groupNameFor(gid))
    }

    @Test
    fun anOfferForAMemberWhoIsAlreadyAContact_isDropped() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, x, n) = w.phones("A", "X", "N")
        w.pair(x, n)
        val gid = w.groupWithTags(a, listOf(x, n))
        assertEquals(GroupOfferDecision.DROP, n.mgr.decideGroupOffer(gid, x.pub(gid), n.contactOf(a)))
        assertEquals(GroupOfferDecision.DROP, x.mgr.decideGroupOffer(gid, n.pub(gid), x.contactOf(a)))
    }

    @Test
    fun aGroupOffer_isTakenOnlyFromTheAdminsContact() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, x, n, s) = w.phones("A", "X", "N", "S")
        w.pair(n, s)
        val gid = w.groupWithTags(a, listOf(x, n))
        w.pair(n, x)
        assertTrue(n.mgr.admitGroupOffer(gid, x.pub(gid), n.contactOf(a)))
        assertFalse(n.mgr.admitGroupOffer(gid, x.pub(gid), n.contactOf(x)), "a member that is not the admin")
        assertFalse(n.mgr.admitGroupOffer(gid, x.pub(gid), n.contactOf(s)), "a contact outside the group")
        assertFalse(n.mgr.admitGroupOffer(gid, n.pub(gid), n.contactOf(a)), "never for the own key")
        assertFalse(n.mgr.admitGroupOffer("Z".repeat(32), x.pub(gid), n.contactOf(a)), "a group this phone is not in")
    }

    /**
     * Review 2026-11-30, finding 1: a contact who is NOT the group's admin parks a forged invite
     * for the group (allowed: review K-L1, the user sees a second card) and sends group offers
     * while this phone holds no record of the group; they were admitted on the strength of that
     * parked invite, and once the user accepted the REAL admin's card they were auto-accepted.
     * Now a parked invite admits nothing, and an offer already held (admitted by an earlier build
     * or under an earlier admin) is dropped by the pass: never auto-accepted, no contact gained.
     */
    @Test
    fun groupOffers_fromAContactHoldingAForgedInvite_areDropped_neverAutoAccepted() {
        if (!gv2Up() || !x25519Up()) return
        val w = GroupV2World()
        val (a, x, m, n) = w.phones("A", "X", "M", "N")
        val gid = w.groupWithTags(a, listOf(x, m))
        w.pair(m, n)
        // M (a member, so it knows the group id and X's member key) forges an invite to N …
        val jt = encodeBase64Url(generateSecureRandom(32))
        val apk = encodeBase64Url(a.state(gid).ownPub)
        w.bus.add(GroupV2World.BusMsg("N", n.contactOf(m), gid, GroupV2Manager.KIND_INVITE,
            "{\"v\":\"1\",\"name\":\"Fake\",\"slot\":\"9\",\"jt\":\"$jt\",\"as\":\"0\",\"apk\":\"$apk\",\"n\":\"3\"}"))
        w.deliver()
        // … and sends N a group offer naming X.
        var mmAsked = 0
        val rm = preSunsetReferralManager(n.vault) { mmAsked++; null }
        rm.groupIntroductions = n.mgr
        rm.handleControl(n.contactOf(m), MessageManager.CONTROL_KIND_REFERRAL_OFFER, groupOfferJson("refused1", "Calm Fox", gid, x.pub(gid)))
        assertNull(rm.groupOfferAlias(gid, x.pub(gid)), "a parked invite alone admits no offer")
        assertNull(n.vault.meta[ReferralMetaKeys.OFFER_PREFIX + "refused1"])
        // An offer that is held all the same (taken by an earlier build): the pass must drop it.
        rm.groupIntroductions = object : GroupIntroductionPolicy by n.mgr {
            override fun admitGroupOffer(groupId: String, memberPub: ByteArray, introducerContactId: String) = true
        }
        rm.handleControl(n.contactOf(m), MessageManager.CONTROL_KIND_REFERRAL_OFFER, groupOfferJson("forged1", "Calm Fox", gid, x.pub(gid)))
        assertNotNull(rm.groupOfferAlias(gid, x.pub(gid)), "held")
        rm.groupIntroductions = n.mgr
        // N accepts the REAL admin's card and hears X.
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(n))); w.deliver()
        assertEquals(GroupV2OpResult.OK, n.mgr.acceptInvite(gid, n.contactOf(a))); w.deliver()
        w.settleTags(gid)
        assertEquals(GroupOfferDecision.AUTO_ACCEPT, n.mgr.decideGroupOffer(gid, x.pub(gid), n.contactOf(a)), "the admin's own offer would be taken")
        assertEquals(GroupOfferDecision.DROP, n.mgr.decideGroupOffer(gid, x.pub(gid), n.contactOf(m)), "M is not the admin's link")
        val contacts = n.vault.getAllContacts().size
        mmAsked = 0
        rm.runGroupOfferPass()
        assertEquals(0, mmAsked, "never auto-accepted (an accept needs the transport first)")
        assertNull(rm.groupOfferAlias(gid, x.pub(gid)), "dropped")
        assertNull(n.vault.meta[ReferralMetaKeys.OFFER_PREFIX + "forged1"])
        assertEquals(contacts, n.vault.getAllContacts().size, "no contact gained")
    }

    @Test
    fun leavingTheGroup_dropsItsHeldOffers() {
        if (!gv2Up() || !x25519Up()) return
        val w = GroupV2World()
        val (a, x, n) = w.phones("A", "X", "N")
        val gid = w.formGroup(a, listOf(x, n))
        val rm = preSunsetReferralManager(n.vault) { null }
        rm.groupIntroductions = n.mgr
        rm.handleControl(n.contactOf(a), MessageManager.CONTROL_KIND_REFERRAL_OFFER, groupOfferJson("lv1", "Calm Fox", gid, x.pub(gid)))
        assertNotNull(rm.groupOfferAlias(gid, x.pub(gid)), "held")
        assertTrue(rm.pendingOffers().isEmpty(), "held offers are not shown")
        assertEquals(GroupV2OpResult.OK, n.mgr.leave(gid))
        rm.runGroupOfferPass()
        assertNull(rm.groupOfferAlias(gid, x.pub(gid)), "dropped with the group")
        assertNull(n.vault.meta[ReferralMetaKeys.OFFER_PREFIX + "lv1"])
    }

    @Test
    fun admin_startsIntroductions_whenARosterItCommittedMakesAMemberActive() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, x, y, n) = w.phones("A", "X", "Y", "N")
        val intro = FakeIntroductions()
        a.mgr.introductions = intro
        val gid = w.formGroup(a, listOf(x, y))
        a.mgr.sweepAll()
        // X and Y joined in one roster: one introduction of the two (the second direction is the same pair).
        assertTrue(intro.starts.any { it[1] == a.contactOf(x) && it[3] == a.contactOf(y) || it[1] == a.contactOf(y) && it[3] == a.contactOf(x) })
        intro.starts.clear()
        a.mgr.invite(gid, a.contactOf(n)); w.deliver()
        n.mgr.acceptInvite(gid); w.deliver(); w.settle(gid)
        a.mgr.sweepAll()
        val pairs = intro.starts.map { setOf(it[1], it[3]) }.toSet()
        assertEquals(setOf(setOf(a.contactOf(n), a.contactOf(x)), setOf(a.contactOf(n), a.contactOf(y))), pairs)
        assertTrue(a.state(gid).introsDue.isEmpty())
        // Nothing more on a later sweep.
        intro.starts.clear(); a.mgr.sweepAll()
        assertTrue(intro.starts.isEmpty())
    }

    @Test
    fun admin_overTheGroupIntroductionCap_startsNoneForThePairsThatDoNotFit() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, x, y, n) = w.phones("A", "X", "Y", "N")
        val intro = FakeIntroductions()
        a.mgr.introductions = intro
        val gid = w.formGroup(a, listOf(x, y))
        a.mgr.sweepAll()
        intro.starts.clear()
        intro.answer = GroupV2IntroStart.FULL
        a.mgr.invite(gid, a.contactOf(n)); w.deliver()
        n.mgr.acceptInvite(gid); w.deliver(); w.settle(gid)
        a.mgr.sweepAll()
        assertEquals(1, intro.starts.size, "the first FULL ends this member's introductions")
        assertTrue(a.state(gid).introsDue.isEmpty(), "and they are not retried")
    }

    /**
     * Review 2026-11-30, finding 2: an offer's member key is the admin's claim; nothing proves the
     * party the introduction paired with holds it. A finished introduction links nothing: a
     * hostile admin who paired N with an outsider while naming member Y renames nobody.
     */
    @Test
    fun aFinishedIntroduction_whoseMemberKeyIsAnotherMembers_renamesNobody() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, x, y, n) = w.phones("A", "X", "Y", "N")
        val gid = w.groupWithTags(a, listOf(x, y, n))
        // The introduction's contact (as ReferralManager commits it): an outsider, not Y.
        val cid = ReferralManager.referredContactIdFor("intro-ny")
        n.vault.insertContact(ContactRecord(cid, generateSecureRandom(32), 0, "Brave Elk", 0L))
        n.mgr.introductionFinished(gid, y.pub(gid), cid)
        n.mgr.sweepAll()
        assertNull(n.memberNamed(gid, y).contactId, "Y is not linked to the introduction's contact")
        assertTrue(n.memberNamed(gid, y).name != "Brave Elk")
    }

    /** Finding 2: the real pair of a finished introduction is linked by the tags both sides send again. */
    @Test
    fun aFinishedIntroduction_theRealPairIsLinked_byTheTagsSentAfterTheGain() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, x, n) = w.phones("A", "X", "N")
        val gid = w.groupWithTags(a, listOf(x, n))
        assertNull(n.memberNamed(gid, x).contactId)
        // The introduction finished on both phones: each has the other as a contact (one shared secret).
        w.pair(n, x)
        for ((p, q) in listOf(n to x, x to n)) {
            GroupV2ContactGain.mark(p.vault)
            p.mgr.introductionFinished(gid, q.pub(gid), p.contactOf(q))
        }
        w.now += GroupV2Manager.TAGS_ANSWER_MIN_MS
        n.mgr.sweepAll(); x.mgr.sweepAll()
        n.drain(gid); x.drain(gid)
        assertEquals(n.contactOf(x), n.memberNamed(gid, x).contactId)
        assertEquals(x.contactOf(n), x.memberNamed(gid, n).contactId)
    }
}

private fun groupOfferJson(introId: String, alias: String, gid: String, pub: ByteArray) =
    """{"ii":${jsonEscapeString(introId)},"pa":${jsonEscapeString(alias)},"g":${jsonEscapeString(gid)},"mp":${jsonEscapeString(encodeBase64Url(pub))}}"""

/** A scripted group side for ReferralManager tests. */
private class FakePolicy(var admit: Boolean = true, var decision: GroupOfferDecision = GroupOfferDecision.SHOW) : GroupIntroductionPolicy {
    val finished = ArrayList<Triple<String, String, String>>()
    override fun admitGroupOffer(groupId: String, memberPub: ByteArray, introducerContactId: String) = admit
    override fun decideGroupOffer(groupId: String, memberPub: ByteArray, introducerContactId: String) = decision
    override fun groupNameFor(groupId: String): String? = "Hikers"
    override fun introductionFinished(groupId: String, memberPub: ByteArray, contactId: String) {
        finished.add(Triple(groupId, bytesToHex(memberPub), contactId))
    }
}

class ReferralGroupOfferTest {

    private val gid = "G".repeat(32)
    private fun pub(i: Int) = ByteArray(32) { (i * 7 + it).toByte() }
    private val offerKind = MessageManager.CONTROL_KIND_REFERRAL_OFFER

    @Test
    fun groupOffers_overEightFromOneIntroducer_areNotDropped_andCarryTheGroup() {
        val vault = InMemoryVault()
        seedReferralContact(vault, "admin", "Admin")
        val rm = preSunsetReferralManager(vault) { null }
        rm.groupIntroductions = FakePolicy()
        repeat(12) { rm.handleControl("admin", offerKind, groupOfferJson("go$it", "Swift Hare", gid, pub(it))) }
        val shown = rm.pendingOffers()
        assertEquals(12, shown.size, "not limited by the 8 pending / 8 per hour of ordinary offers")
        assertTrue(shown.all { it.groupId == gid && it.groupName == "Hikers" })
        // Ordinary offers from the same introducer are still allowed up to their own cap.
        repeat(ReferralManager.MAX_OFFERS_PER_INTRODUCER) { rm.handleControl("admin", offerKind, referralOfferJson("o$it", "Diving Lynx")) }
        assertEquals(12 + ReferralManager.MAX_OFFERS_PER_INTRODUCER, rm.pendingOffers().size)
        // At most one per (group, member key).
        rm.handleControl("admin", offerKind, groupOfferJson("dup", "Swift Hare", gid, pub(3)))
        assertTrue(rm.pendingOffers().none { it.introId == "dup" })
        // Survives a restart with its group fields.
        val again = preSunsetReferralManager(vault) { null }
        again.groupIntroductions = FakePolicy()
        assertEquals(12, again.pendingOffers().count { it.groupId == gid })
    }

    @Test
    fun groupOffers_areBoundedByTheGroupSize() {
        val vault = InMemoryVault()
        seedReferralContact(vault, "admin", "Admin")
        val rm = preSunsetReferralManager(vault) { null }
        rm.groupIntroductions = FakePolicy()
        repeat(ReferralManager.MAX_GROUP_OFFERS_PER_GROUP + 5) { rm.handleControl("admin", offerKind, groupOfferJson("b$it", "Swift Hare", gid, pub(it))) }
        assertEquals(ReferralManager.MAX_GROUP_OFFERS_PER_GROUP, rm.pendingOffers().size)
    }

    @Test
    fun aRefusedOrMalformedGroupOffer_leavesNoTrace() {
        val vault = InMemoryVault()
        seedReferralContact(vault, "member", "Member")
        val rm = preSunsetReferralManager(vault) { null }
        rm.groupIntroductions = FakePolicy(admit = false)
        rm.handleControl("member", offerKind, groupOfferJson("r1", "Swift Hare", gid, pub(1)))
        rm.groupIntroductions = FakePolicy()
        rm.handleControl("member", offerKind, """{"ii":"r2","pa":"Swift Hare","g":"$gid"}""")
        rm.handleControl("member", offerKind, """{"ii":"r3","pa":"Swift Hare","g":"short","mp":"${encodeBase64Url(pub(1))}"}""")
        assertTrue(rm.pendingOffers().isEmpty())
        assertTrue(metaKeysStartingWith(vault, ReferralMetaKeys.OFFER_PREFIX).isEmpty())
        // No relay groups at all: refused too.
        val bare = preSunsetReferralManager(vault) { null }
        bare.handleControl("member", offerKind, groupOfferJson("r4", "Swift Hare", gid, pub(1)))
        assertTrue(bare.pendingOffers().isEmpty())
    }

    @Test
    fun heldOffers_areNotShown_droppedOnes_go_andADeclineKeepsTheAlias() {
        val vault = InMemoryVault()
        seedReferralContact(vault, "admin", "Admin")
        val rm = preSunsetReferralManager(vault) { null }
        val policy = FakePolicy(decision = GroupOfferDecision.HOLD)
        rm.groupIntroductions = policy
        rm.handleControl("admin", offerKind, groupOfferJson("h1", "Swift Hare", gid, pub(1)))
        rm.handleControl("admin", offerKind, groupOfferJson("h2", "Sleeping Bear", gid, pub(2)))
        assertTrue(rm.pendingOffers().isEmpty(), "held")
        assertEquals("Swift Hare", rm.groupOfferAlias(gid, pub(1)))
        policy.decision = GroupOfferDecision.SHOW
        rm.declineOffer("h1")
        assertEquals(listOf("h2"), rm.pendingOffers().map { it.introId }, "a declined group offer is not shown again")
        assertEquals("Swift Hare", rm.groupOfferAlias(gid, pub(1)), "the member keeps the offer's alias (6.2)")
        // Survives a restart as declined.
        val again = preSunsetReferralManager(vault) { null }
        again.groupIntroductions = policy
        assertEquals(listOf("h2"), again.pendingOffers().map { it.introId })
        assertEquals("Swift Hare", again.groupOfferAlias(gid, pub(1)))
        // DROP: the member became a contact (or the group was left) — gone, nothing sent.
        policy.decision = GroupOfferDecision.DROP
        again.runGroupOfferPass()
        assertNull(again.groupOfferAlias(gid, pub(1)))
        assertNull(again.groupOfferAlias(gid, pub(2)))
        assertTrue(metaKeysStartingWith(vault, ReferralMetaKeys.OFFER_PREFIX).isEmpty())
    }

    @Test
    fun aFinishedGroupIntroduction_reportsTheGroup_andMarksAGainedContact() {
        if (!x25519Up()) return
        val vault = InMemoryVault()
        seedReferralContact(vault, "admin", "Admin")
        val rm = preSunsetReferralManager(vault) { null }
        val policy = FakePolicy()
        rm.groupIntroductions = policy
        rm.handleControl("admin", offerKind, groupOfferJson("fin1", "Swift Hare", gid, pub(5)))
        val offer = rm.pendingOffers().single()
        rm.registerAccepted("fin1", offer, x25519GenerateKeypair(), gtMint())
        assertEquals("Swift Hare", rm.groupOfferAlias(gid, pub(5)), "an accepted, unfinished introduction still names the member")
        rm.handleControl("admin", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, gtAcceptJson("fin1", x25519GenerateKeypair().publicKey))
        val cid = ReferralManager.referredContactIdFor("fin1")
        assertNotNull(vault.getContact(cid), "the contact was committed")
        assertEquals(listOf(Triple(gid, bytesToHex(pub(5)), cid)), policy.finished)
        assertNotNull(vault.getMeta(GroupV2MetaKeys.CONTACTS_GAINED), "both sides re-send their tags")
        assertNull(rm.groupOfferAlias(gid, pub(5)))
    }

    @Test
    fun anOrdinaryFinishedIntroduction_marksAGainedContactToo_butLinksNothing() {
        if (!x25519Up()) return
        val vault = InMemoryVault()
        seedReferralContact(vault, "alice", "Alice")
        val rm = preSunsetReferralManager(vault) { null }
        val policy = FakePolicy()
        rm.groupIntroductions = policy
        rm.handleControl("alice", offerKind, referralOfferJson("ord1", "Carol"))
        rm.registerAccepted("ord1", rm.pendingOffers().single(), x25519GenerateKeypair(), gtMint())
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, gtAcceptJson("ord1", x25519GenerateKeypair().publicKey))
        assertTrue(policy.finished.isEmpty())
        assertNotNull(vault.getMeta(GroupV2MetaKeys.CONTACTS_GAINED))
    }

    @Test
    fun storedRecords_withoutGroupFields_stillRead() {
        // A record written before 2.0 (no "g" / "mp") is an ordinary offer / session, unchanged.
        val o = decodeStoredOffer("""{"ic":"alice","ia":"Alice","pa":"Carol","ts":"5","t0":"5"}""")!!
        assertNull(o.groupId); assertNull(o.memberPub); assertFalse(o.declined)
        val s = decodeStoredSession("""{"a":"bb","b":"cc","rl":"","ts":"5"}""")!!
        assertNull(s.groupId)
        val enc = encodeStoredOffer(StoredOffer("alice", "Alice", "Carol", 5L, 5L, gid, pub(1), declined = true))
        val back = decodeStoredOffer(enc)!!
        assertEquals(gid, back.groupId); assertTrue(back.memberPub!!.contentEquals(pub(1))); assertTrue(back.declined)
        // An ordinary record keeps its exact shape (no group fields written).
        assertFalse(encodeStoredOffer(StoredOffer("alice", "Alice", "Carol", 5L)).contains("\"g\""))
        // A session with a half-present group is refused (never taken as ordinary).
        assertNull(decodeStoredSession("""{"a":"bb","b":"cc","rl":"","ts":"5","g":"$gid"}"""))
    }
}

private val GT_PEER_IB = "gp" + "A".repeat(30)
private val GT_PEER_CIB = "gp" + "B".repeat(30)
private val GT_MY_IB = "gm" + "C".repeat(30)
private val GT_MY_CIB = "gm" + "D".repeat(30)

private fun gtMint() = MintedInboxPair(
    MintedInbox(GT_MY_IB, "R".repeat(43), "W".repeat(43), Long.MAX_VALUE),
    MintedInbox(GT_MY_CIB, "S".repeat(43), "X".repeat(43), Long.MAX_VALUE),
)

private fun gtAcceptJson(introId: String, peerPub: ByteArray) =
    """{"ii":${jsonEscapeString(introId)},"pk":${jsonEscapeString(encodeBase64(peerPub))},""" +
        """"ib":${jsonEscapeString(GT_PEER_IB)},"wc":${jsonEscapeString("W".repeat(43))},""" +
        """"cib":${jsonEscapeString(GT_PEER_CIB)},"cwc":${jsonEscapeString("X".repeat(43))}}"""

/** Introducer paired with both introducees on the control channel (a recording transport). */
private class GtIntroducer {
    val vault = InMemoryVault()
    val http = RecordingRelayHttp()
    val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp).also { it.sendRetrySleep = {} }
    init {
        vault.insertContact(ContactRecord("bb", generateSecureRandom(32), 0, "Bob", 0L))
        vault.insertContact(ContactRecord("cc", generateSecureRandom(32), 0, "Carol", 0L))
        vault.insertInboxId(InboxIdRecord("bbct" + "1".repeat(28), "bb", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, "W".repeat(43)))
        vault.insertInboxId(InboxIdRecord("ccct" + "2".repeat(28), "cc", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, "X".repeat(43)))
    }
}

class ReferralGroupIntroducerTest {

    private val gid = "H".repeat(32)
    private fun pub(i: Int) = ByteArray(32) { when (it) { 0 -> (i shr 8).toByte(); 1 -> i.toByte(); else -> (it + 3).toByte() } }

    /**
     * Phone run 2026-11-30: every join put a "new message" banner with nothing behind it on the
     * other members' phones. It was the admin's introduction offer, which is dropped on arrival
     * when the two already are contacts. What the admin's phone sends for a group introduction
     * wakes nobody; an ordinary introduction still does.
     */
    @Test
    fun aGroupIntroductionsOffers_wakeNobody_anOrdinaryIntroductionsStillDo() {
        if (!aeadUp()) return
        val f = GtIntroducer()
        f.http.script(httpAccepted(), httpAccepted(), httpAccepted(), httpAccepted())
        val rm = preSunsetReferralManager(f.vault) { f.mgr }
        assertEquals(GroupV2IntroStart.STARTED, rm.startGroupReferral(gid, "bb", pub(1), "cc", pub(2)))
        assertEquals(2, f.http.calls.size)
        assertTrue(f.http.calls.all { it.headers["X-No-Push"] == "1" }, "a group introduction's offers carry X-No-Push")
        assertNotNull(rm.startReferral("bb", "cc"))
        assertEquals(4, f.http.calls.size)
        assertTrue(f.http.calls.drop(2).none { it.headers.containsKey("X-No-Push") }, "an ordinary introduction's offers wake as before")
    }

    @Test
    fun aGroupIntroduction_isStartedOnce_perPair_andIsNotAnOrdinarySession() {
        if (!aeadUp()) return
        val f = GtIntroducer()
        f.http.script(httpAccepted(), httpAccepted())
        val rm = preSunsetReferralManager(f.vault) { f.mgr }
        assertEquals(GroupV2IntroStart.STARTED, rm.startGroupReferral(gid, "bb", pub(1), "cc", pub(2)))
        assertEquals(2, f.http.calls.size)
        // The offer body (sealed on the wire) carries the group id and the OTHER party's member key.
        val body = rm.offerBody("ii1", "Swift Hare", gid, pub(2))
        assertEquals(gid, firstStringFieldAnywhere(body, "g"))
        assertEquals(encodeBase64Url(pub(2)), firstStringFieldAnywhere(body, "mp"))
        assertNull(firstStringFieldAnywhere(rm.offerBody("ii2", "Swift Hare"), "g"), "an ordinary offer is unchanged")
        // The same pair again (either order) starts nothing new.
        assertEquals(GroupV2IntroStart.STARTED, rm.startGroupReferral(gid, "cc", pub(2), "bb", pub(1)))
        assertEquals(2, f.http.calls.size)
        val sessions = metaKeysStartingWith(f.vault, ReferralMetaKeys.SESSION_PREFIX)
        assertEquals(1, sessions.size)
        val s = decodeStoredSession(f.vault.getMeta(sessions.single())!!)!!
        assertEquals(gid, s.groupId)
        assertTrue(s.pubA!!.contentEquals(pub(1))); assertTrue(s.pubB!!.contentEquals(pub(2)))
        // No transport: try later.
        assertEquals(GroupV2IntroStart.RETRY, preSunsetReferralManager(f.vault) { null }.startGroupReferral(gid, "bb", pub(3), "cc", pub(4)))
        // Same contact twice: never.
        assertEquals(GroupV2IntroStart.NEVER, rm.startGroupReferral(gid, "bb", pub(1), "bb", pub(2)))
    }

    @Test
    fun groupIntroductions_haveTheirOwnCapOf512() {
        if (!aeadUp()) return
        val f = GtIntroducer()
        val rm = preSunsetReferralManager(f.vault) { f.mgr }
        // Unscripted sends fail: the sessions are still durable (redriven later).
        for (i in 0 until ReferralManager.MAX_GROUP_INTRO_SESSIONS) {
            assertEquals(GroupV2IntroStart.STARTED, rm.startGroupReferral(gid, "bb", pub(2 * i), "cc", pub(2 * i + 1)))
        }
        assertEquals(GroupV2IntroStart.FULL, rm.startGroupReferral(gid, "bb", pub(5000), "cc", pub(5001)))
        // Ordinary introductions are not crowded out.
        assertNotNull(rm.startReferral("bb", "cc"))
        assertEquals(
            ReferralManager.MAX_GROUP_INTRO_SESSIONS + 1,
            metaKeysStartingWith(f.vault, ReferralMetaKeys.SESSION_PREFIX).size,
        )
    }

    @Test
    fun theAdminIsShownNoRelayEvent_forAGroupIntroduction() {
        if (!aeadUp()) return
        val f = GtIntroducer()
        f.http.script(httpAccepted(), httpAccepted(), httpAccepted(), httpAccepted())
        val rm = preSunsetReferralManager(f.vault) { f.mgr }
        val events = ArrayList<ReferralRelayEvent>()
        rm.onIntroRelayed = { events.add(it) }
        assertEquals(GroupV2IntroStart.STARTED, rm.startGroupReferral(gid, "bb", pub(1), "cc", pub(2)))
        val introId = metaKeysStartingWith(f.vault, ReferralMetaKeys.SESSION_PREFIX).single().removePrefix(ReferralMetaKeys.SESSION_PREFIX)
        rm.handleControl("bb", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, """{"ii":"$introId","pk":"x"}""")
        rm.handleControl("cc", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, """{"ii":"$introId","pk":"y"}""")
        assertTrue(events.isEmpty(), "no \"introduction accepted\" dialog for a group introduction")
        assertTrue(metaKeysStartingWith(f.vault, ReferralMetaKeys.SESSION_PREFIX).isEmpty(), "both accepts relayed: done")
    }
}
