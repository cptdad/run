package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The relay-group (v2) hook-up through the GroupManager façade, with REAL
// MessageManagers (v3 pairings, ratchet-sealed control) for the pairwise legs and
// the fake group relay for the relay-group legs. One RelayHttp routes both, the
// way one relay serves both in production.
// ---------------------------------------------------------------------------

/** One relay: group routes and relay-group inboxes go to the group fake, the rest to the pairwise one. */
internal class RouterRelay(val leasing: LeasingRelay, val group: FakeGroupRelay) : RelayHttp {
    private fun inboxOf(url: String) = url.substringAfter("/inbox/", "").substringBefore("/").substringBefore("?")
    private fun isGroupUrl(url: String): Boolean {
        val path = url.removePrefix(FakeGroupRelay.BASE).substringBefore("?")
        if (path.startsWith("/group")) return true
        val id = inboxOf(url)
        return id.isNotEmpty() && group.inboxes.containsKey(id)
    }
    private fun ackIsGroup(body: ByteArray): Boolean {
        val s = body.decodeToString()
        return group.inboxes.keys.any { s.contains(it) }
    }
    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
        val path = url.removePrefix(FakeGroupRelay.BASE).substringBefore("?")
        // No batch route (per-inbox peeks) unless the group fake was told to serve it (RELAY_SPEC 3.6).
        if (path == "/peek") return if (group.batchPeek) group.post(url, body, contentType, headers, timeoutSeconds)
            else HttpResult(404, "{\"error\":\"request rejected\"}", false)
        if (path == "/ack") return if (ackIsGroup(body)) group.post(url, body, contentType, headers, timeoutSeconds) else leasing.post(url, body, contentType, headers, timeoutSeconds)
        return if (isGroupUrl(url)) group.post(url, body, contentType, headers, timeoutSeconds) else leasing.post(url, body, contentType, headers, timeoutSeconds)
    }
    override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        if (isGroupUrl(url)) group.put(url, body, contentType, headers, timeoutSeconds) else leasing.put(url, body, contentType, headers, timeoutSeconds)
    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        if (isGroupUrl(url)) group.get(url, headers, timeoutSeconds) else leasing.get(url, headers, timeoutSeconds)
    override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        if (isGroupUrl(url)) group.delete(url, headers, timeoutSeconds) else leasing.delete(url, headers, timeoutSeconds)
}

internal class HookWorld {
    val leasing = LeasingRelay()
    /** How far this world's time (the group relay's and every phone's group manager's) runs ahead of the real clock. */
    var aheadMs = 0L
    val groupRelay = FakeGroupRelay().also { it.clock = { currentTimeMillis() + aheadMs } }
    val router = RouterRelay(leasing, groupRelay)
    val phones = LinkedHashMap<String, HookPhone>()

    fun phone(name: String, vault: V3TestVault = V3TestVault()): HookPhone = HookPhone(this, name, vault).also { phones[name] = it }

    fun pair(p: HookPhone, q: HookPhone) {
        val halfP = generateSecureRandom(32); val halfQ = generateSecureRandom(32)
        val eP = x25519GenerateKeypair(); val eQ = x25519GenerateKeypair()
        val ss = deriveSharedSecret(halfP, halfQ)
        val pIn = newInboxId(); val pCtl = newInboxId(); val qIn = newInboxId(); val qCtl = newInboxId()
        fun save(v: VaultDatabase, cid: String, priv: ByteArray, peerPub: ByteArray, mine: ByteArray, peer: ByteArray,
                 myIn: String, myCtl: String, peerIn: String, peerCtl: String, alias: String) {
            val r = PairingVault.savePairedContactV3(
                vault = v, contactId = cid, pairingSecretFromHalves = ss.copyOf(),
                myEphemeralPriv = priv, peerEphemeralPub = peerPub, mySecretHalf = mine, peerSecretHalf = peer,
                peerInboxId = peerIn, peerWriteCap = WRITE, peerCtlInboxId = peerCtl, peerCtlWriteCap = WRITE,
                myInboxId = myIn, myReadCap = READ, myCtlInboxId = myCtl, myCtlReadCap = READ, alias = alias,
            )
            check(r is PairingVault.V3SaveResult.Saved) { "v3 save failed" }
        }
        save(p.vault, p.cid(q), eP.privateKey, eQ.publicKey, halfP, halfQ, pIn, pCtl, qIn, qCtl, q.name)
        save(q.vault, q.cid(p), eQ.privateKey, eP.publicKey, halfQ, halfP, qIn, qCtl, pIn, pCtl, p.name)
    }

    /** Ordinary 1:1 traffic both ways, so each side has seen the other's capability adverts. */
    fun exchange(p: HookPhone, q: HookPhone) {
        assertTrue(p.mm.sendMessage(p.cid(q), "hi from ${p.name}"))
        q.gm.pollDirectPending(q.cid(p)).commit()
        assertTrue(q.mm.sendMessage(q.cid(p), "hi from ${q.name}"))
        p.gm.pollDirectPending(p.cid(q)).commit()
    }

    /** Control sweeps + relay-group refreshes until things stop moving. */
    fun settle(gid: String, rounds: Int = 4) {
        repeat(rounds) {
            for (p in phones.values) {
                p.gm.pollAllControls()
                if (p.gm.isRelayGroup(gid)) p.gm.refreshRelayGroup(gid)
            }
        }
    }

    companion object {
        val READ = "C".repeat(43)
        val WRITE = "D".repeat(43)
        fun newInboxId(): String = encodeBase64Url(generateSecureRandom(24))
    }
}

internal class HookPhone(val world: HookWorld, val name: String, val vault: V3TestVault) {
    var mm: MessageManager = MessageManager(vault, FakeGroupRelay.BASE, world.router).syncAcks()
    val gm: GroupManager = GroupManager(vault) { mm }
    val api = RelayGroupApi(world.router) { FakeGroupRelay.BASE }
    val v2: GroupV2Manager

    init {
        gm.interSendJitter = {}
        val real = MessageManagerGroupV2Host(vault) { mm }
        val host = object : GroupV2Host by real {
            override fun mintDeliveryInbox(): GroupV2MintedInbox? = world.groupRelay.mintInbox()
            override fun now(): Long = real.now() + world.aheadMs
        }
        v2 = GroupV2Manager(vault, api, host)
        gm.attachRelayGroups(v2, api, world.router) { FakeGroupRelay.BASE }
    }

    fun cid(other: HookPhone) = "c-$name-${other.name}"

    /** Screen-style poll: show, then commit. */
    fun poll(gid: String): List<GroupMessage> {
        val out = ArrayList<GroupMessage>()
        repeat(4) {
            val d = gm.pollGroupPending(gid)
            out += d.messages
            d.commit()
        }
        return out
    }

    fun texts(gid: String) = poll(gid).filter { !it.isSystem }.map { it.text }

    /** The member id of [who] (this phone's own entry when [who] is this phone's name; else by the drawn name). */
    fun memberId(gid: String, who: String): String =
        gm.relayGroupMembers(gid).first { if (it.isSelf) who == name else it.name == who }.memberId

    /** The member names as this phone shows them, the own entry as this phone's name. */
    fun names(gid: String): Set<String> = gm.relayGroupMembers(gid).map { if (it.isSelf) name else it.name }.toSet()
}

private fun up(): Boolean = aeadUp() && x25519Up()

class GroupV2HookupTest {

    private fun threePaired(): Triple<HookWorld, List<HookPhone>, Unit> {
        val w = HookWorld()
        val a = w.phone("A"); val b = w.phone("B"); val c = w.phone("C")
        w.pair(a, b); w.pair(a, c); w.pair(b, c)
        w.exchange(a, b); w.exchange(a, c); w.exchange(b, c)
        return Triple(w, listOf(a, b, c), Unit)
    }

    /** A, B, C in one relay group created through the façade; every invite accepted. */
    private fun formed(): Pair<HookWorld, String> {
        val (w, ps, _) = threePaired()
        val (a, b, c) = ps
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b), a.cid(c)))
        assertNotNull(gid, "relay group created")
        assertTrue(a.gm.isRelayGroup(gid))
        b.gm.pollAllControls(); c.gm.pollAllControls()
        val inv = b.gm.pendingInvites().single()
        assertTrue(inv.isRelayGroup)
        assertEquals(gid, inv.groupId)
        assertEquals(b.cid(a), inv.inviterContactId)
        assertTrue(b.gm.acceptInvite(gid))
        assertTrue(c.gm.acceptInvite(gid))
        w.settle(gid)
        assertEquals(setOf("A", "B", "C"), a.names(gid))
        return w to gid
    }

    @Test
    fun neverTalkedContact_threeArgumentCreate_isARelayGroup_andTheInviteArrives() {
        if (!up()) return
        val w = HookWorld()
        val a = w.phone("A"); val b = w.phone("B")
        w.pair(a, b)
        // No 1:1 message either way, and no capability check any more (2026-11-28).
        assertTrue(a.gm.relayGroupPossible(listOf(a.cid(b))))
        val gid = a.gm.createRelayGroup("Fresh", listOf(a.cid(b)))
        assertNotNull(gid)
        assertTrue(a.gm.isRelayGroup(gid), "always a relay group (no name is chosen, contract 6.1)")
        b.gm.pollAllControls()
        val inv = b.gm.pendingInvites().single()
        assertTrue(inv.isRelayGroup)
        assertEquals(gid, inv.groupId)
        // The old-style path stays: the two-argument create.
        val old2 = a.gm.createGroup("Plain2", listOf(a.cid(b)))
        assertNotNull(old2); assertFalse(a.gm.isRelayGroup(old2))
        // Only structural limits remain on the selection.
        assertFalse(a.gm.relayGroupPossible(emptyList()))
        assertFalse(a.gm.relayGroupPossible(listOf(a.cid(b), a.cid(b))))
    }

    @Test
    fun canAddToRelayGroup_trueForANeverTalkedContact_andTheInviteArrives() {
        if (!up()) return
        val (w, gid) = formed()
        val a = w.phones.getValue("A")
        val d = w.phone("D")
        w.pair(a, d)   // paired, nothing exchanged
        assertTrue(a.gm.canAddToRelayGroup(gid, a.cid(d)))
        assertTrue(a.gm.addMember(gid, a.cid(d)))
        d.gm.pollAllControls()
        assertEquals(listOf(gid), d.gm.pendingInvites().map { it.groupId })
        // The other conditions still hold: a member cannot be added twice, a non-admin cannot add.
        val b = w.phones.getValue("B")
        assertFalse(a.gm.canAddToRelayGroup(gid, a.cid(b)))
        assertFalse(b.gm.canAddToRelayGroup(gid, b.cid(a)))
    }

    @Test
    fun sH2_reSentInvites_neverPromptADeclinedInviteAgain_norSpendTheInviteRateLimit() {
        if (!up()) return
        val (w, ps, _) = threePaired()
        val (a, b, _) = ps
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b)))!!
        b.gm.pollAllControls()
        assertEquals(listOf(gid), b.gm.pendingInvites().map { it.groupId })
        b.gm.declineInvite(gid)
        assertTrue(b.gm.pendingInvites().isEmpty())
        // A has not read the decline yet and adds B again, more often than the per-contact
        // invite window allows: every copy is a repeat of the declined invite.
        repeat(GroupManager.MAX_INVITES_PER_WINDOW + 1) {
            assertTrue(a.gm.addMember(gid, a.cid(b)))
            b.gm.pollAllControls()
            assertTrue(b.gm.pendingInvites().isEmpty(), "a declined invite is not shown again")
        }
        // The declines (first and repeated) reach A: the invite is withdrawn.
        a.gm.pollAllControls()
        assertTrue(a.v2.openInvites(gid).isEmpty())
        // The rate limit was not spent on the repeats: a new group's invite still arrives.
        val gid2 = a.gm.createRelayGroup("Second", listOf(a.cid(b)))!!
        b.gm.pollAllControls()
        assertEquals(listOf(gid2), b.gm.pendingInvites().map { it.groupId })
        assertTrue(w.phones.isNotEmpty())
    }

    @Test
    fun invitedContacts_areListedForTheAdmin_untilTheyAreMembers() {
        if (!up()) return
        val (w, ps, _) = threePaired()
        val (a, b, c) = ps
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b), a.cid(c)))!!
        // Both invited, nobody has answered: both are listed, in the order they were invited.
        assertEquals(listOf(a.cid(b), a.cid(c)), a.gm.relayGroupInvited(gid))
        assertEquals(1, a.gm.relayGroupMembers(gid).size)
        b.gm.pollAllControls()
        assertTrue(b.gm.acceptInvite(gid))
        w.settle(gid)
        // B is a member now and no longer listed as invited; C still is.
        assertEquals(listOf(a.cid(c)), a.gm.relayGroupInvited(gid))
        assertEquals(2, a.gm.relayGroupMembers(gid).size)
        assertTrue(b.gm.relayGroupInvited(gid).isEmpty(), "only the admin knows who is invited")
        // A withdrawn invite is no longer shown.
        assertTrue(a.gm.withdrawRelayGroupInvite(gid, a.cid(c)))
        assertTrue(a.gm.relayGroupInvited(gid).isEmpty())
        assertTrue(a.gm.relayGroupInvited("no-such-group").isEmpty())
    }

    @Test
    fun sM6_facade_listsAndWithdrawsAnUnansweredInvite_andTheHandOffGoesThrough() {
        if (!up()) return
        val (w, ps, _) = threePaired()
        val (a, b, c) = ps
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b), a.cid(c)))!!
        b.gm.pollAllControls()
        assertTrue(b.gm.acceptInvite(gid))
        w.settle(gid)
        // C never answers (an older app drops the invite).
        assertEquals(listOf(a.cid(c)), a.gm.relayGroupOpenInvites(gid))
        assertTrue(a.gm.withdrawRelayGroupInvite(gid, a.cid(c)))
        assertTrue(a.gm.relayGroupOpenInvites(gid).isEmpty())
        assertFalse(a.gm.withdrawRelayGroupInvite(gid, a.cid(c)), "nothing left to withdraw")
        assertTrue(b.gm.relayGroupOpenInvites(gid).isEmpty(), "not the admin")
        assertTrue(a.gm.transferAdmin(gid, a.memberId(gid, "B")))
    }

    @Test
    fun kL1_facade_acceptsTheCardTheUserTapped_andRefusesToGuessBetweenTwo() {
        if (!up()) return
        val (w, ps, _) = threePaired()
        val (a, b, c) = ps
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b)))!!
        b.gm.pollAllControls()
        // C (a real contact of B) learned the group id and sends its own invite for it.
        val apk = encodeBase64Url(x25519GenerateKeypair().publicKey)
        val jt = encodeBase64Url(generateSecureRandom(32))
        assertTrue(c.mm.sendGroupControl(c.cid(b), gid, GroupV2Manager.KIND_INVITE,
            "{\"v\":\"1\",\"name\":\"Fake\",\"slot\":\"9\",\"jt\":\"$jt\",\"as\":\"0\",\"apk\":\"$apk\",\"n\":\"2\"}", ""))
        b.gm.pollAllControls()
        val cards = b.gm.pendingInvites().filter { it.groupId == gid }
        assertEquals(setOf(b.cid(a), b.cid(c)), cards.map { it.inviterContactId }.toSet())
        assertFalse(b.gm.acceptInvite(gid), "two cards for one group: the old call does not guess")
        assertEquals(2, b.gm.pendingInvites().count { it.groupId == gid })
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a)))
        w.settle(gid)
        assertEquals(setOf("A", "B"), a.names(gid))
    }

    /**
     * Review b6d61a4: two contacts each parked a relay invite for one group (K-L1). Each card has
     * its own identity, and declining one declines only that inviter's; the one-argument decline
     * does not guess between two.
     */
    @Test
    fun twoCardsForOneGroup_haveTwoIdentities_andDecliningOneLeavesTheOther() {
        if (!up()) return
        val (w, ps, _) = threePaired()
        val (a, b, c) = ps
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b)))!!
        b.gm.pollAllControls()
        val apk = encodeBase64Url(x25519GenerateKeypair().publicKey)
        val jt = encodeBase64Url(generateSecureRandom(32))
        assertTrue(c.mm.sendGroupControl(c.cid(b), gid, GroupV2Manager.KIND_INVITE,
            "{\"v\":\"1\",\"name\":\"Fake\",\"slot\":\"9\",\"jt\":\"$jt\",\"as\":\"0\",\"apk\":\"$apk\",\"n\":\"2\"}", ""))
        b.gm.pollAllControls()
        val cards = b.gm.pendingInvites().filter { it.groupId == gid }
        assertEquals(2, cards.size)
        assertEquals(2, cards.map { it.inviteKey }.toSet().size, "two distinct identities")
        // The old one-argument decline does not guess between two cards.
        b.gm.declineInvite(gid)
        assertEquals(2, b.gm.pendingInvites().count { it.groupId == gid }, "nothing declined")
        // Declining C's card declines only C's.
        b.gm.declineInvite(gid, b.cid(c))
        assertEquals(listOf(b.cid(a)), b.gm.pendingInvites().filter { it.groupId == gid }.map { it.inviterContactId })
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a)))
        w.settle(gid)
        assertEquals(setOf("A", "B"), a.names(gid))
    }

    @Test
    fun sM1_removalOutsideTheConversation_acknowledgesNothingTheScreenHasNotShown() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        a.poll(gid)   // the join notices
        assertEquals(2, b.gm.sendGroupMessage(gid, "while-you-were-out").delivered)
        // A removes C from the group-info screen (no conversation screen open) …
        val ibA = a.v2.deliveryInboxes().single { it.groupId == gid }.inboxId
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "C")))
        assertEquals(1, w.groupRelay.queued(ibA), "the removal acknowledged nothing")
        // … and the session ends before any conversation screen polls (Android: the app leaves the
        // foreground, the session is torn down; the RAM buffers burn).
        a.gm.scrubInMemory()
        val a2 = HookPhone(w, "A", a.vault).also { it.mm = a.mm; w.phones["A"] = it }
        a2.gm.relayGroupsAtUnlock()
        assertEquals(listOf("while-you-were-out"), a2.texts(gid), "the text was not acknowledged unseen")
        assertEquals(setOf("A", "B"), a2.names(gid))
    }

    @Test
    fun pushWakePeek_countsNoTagsOrAsks_andNeverTakesAShownMessage() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        a.poll(gid)   // the join notices, shown and acknowledged
        val ibA = a.v2.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId
        // Only never-shown blobs wait (contract 6.3: asks / tags go with X-No-Push, never unread).
        assertTrue(b.v2.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertTrue(c.v2.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertTrue(w.groupRelay.queued(ibA) >= 2)
        assertEquals(0, a.gm.peekRelayGroupInboxesPending(), "a wake that finds only tags / asks finds nothing to read")
        assertEquals(0, w.groupRelay.queued(ibA), "they were taken off the inbox")
        // A real message, then an ask: the message is counted and stays for the screen.
        assertEquals(2, b.gm.sendGroupMessage(gid, "real").delivered)
        assertTrue(c.v2.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertEquals(1, a.gm.peekRelayGroupInboxesPending())
        assertEquals(1, w.groupRelay.queued(ibA), "the text is neither acknowledged nor hidden by a lease")
        assertEquals(listOf("real"), a.texts(gid))
        // The screen's drain committed: what the last look left is no longer what waits. An ask
        // that lands now leaves the count where it was (1), and is still taken off, not counted.
        assertTrue(b.v2.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertEquals(1, w.groupRelay.queued(ibA))
        assertEquals(0, a.gm.peekRelayGroupInboxesPending(), "a drain commit forgets the last look")
        assertEquals(0, w.groupRelay.queued(ibA))
        // With no wake budget left the plain peek counts (the banner errs toward showing).
        assertTrue(b.v2.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        assertEquals(1, a.gm.peekRelayGroupInboxesPending(budgetMs = 0))
        assertEquals(1, w.groupRelay.queued(ibA), "nothing was taken without a budget")
    }

    /**
     * Dynamic device run 2026-11-30 (six phones, 21 story days): a member removed while blobs it
     * could not open were queued kept an unread dot on the group row for good. Opening the group
     * showed nothing and cleared nothing, on every start of the app.
     */
    @Test
    fun removedMember_blobsItCanNeverOpen_raiseNoDot_andNoWakeBanner() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        a.poll(gid); b.poll(gid); c.poll(gid)   // the join notices
        val ibC = c.v2.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId
        // While C is away: B is removed (a roster C never fetched), A writes under that roster,
        // then C is removed too.
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "B")))
        assertEquals(1, a.gm.sendGroupMessage(gid, "under the newer roster").delivered)
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "C")))
        assertTrue(w.groupRelay.queued(ibC) >= 1)
        // C comes back and opens the group: it is out, and the roster the blob needs is refused.
        c.gm.contactUnreadSweep()
        assertEquals(GroupV2StatusKind.REMOVED, c.gm.refreshRelayGroup(gid).kind)   // the screen's state check
        assertTrue(c.texts(gid).isEmpty(), "nothing C can open")
        val left = w.groupRelay.queued(ibC)
        assertTrue(left >= 1, "the blob is left where it is (released, never acknowledged: S-H1)")
        // What can never be shown is not unread, here and after the next start of the app.
        c.gm.contactUnreadSweep()
        assertEquals(0, c.gm.groupUnreadCounts()[gid] ?: 0, "no dot for what can never be shown")
        assertEquals(0, c.gm.peekRelayGroupInboxesPending(), "and no wake banner for it")
        c.gm.scrubInMemory()
        val c2 = HookPhone(w, "C", c.vault).also { it.mm = c.mm; w.phones["C"] = it }
        c2.gm.relayGroupsAtUnlock()
        // A wake right after the start: nothing remembered, so the wake's own absorb (the
        // non-waiting one) runs on the out-of-group identity.
        assertEquals(0, c2.gm.peekRelayGroupInboxesPending(), "no wake banner with nothing remembered either")
        c2.gm.contactUnreadSweep()
        assertEquals(0, c2.gm.groupUnreadCounts()[gid] ?: 0, "nor after the next unlock")
        assertEquals(left, w.groupRelay.queued(ibC), "and nothing was acknowledged for it")
    }

    /**
     * Review S-H1: "removed" may be a relay that did not know its groups for a while. A blob the
     * out-of-group identity could not open raises no dot; once the relay lists the member again
     * the dot comes back and the message is shown.
     */
    @Test
    fun aRemovedStatusThatTurnsOutWrong_bringsTheDotBack() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        a.poll(gid); b.poll(gid); c.poll(gid)
        // C is away: B is removed (a roster C has not fetched) and A writes under it.
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "B")))
        assertEquals(1, a.gm.sendGroupMessage(gid, "after B went").delivered)
        // The relay answers the generic 404 on its group routes for a while: C reads it as removed.
        w.groupRelay.groupRoutesDown = true
        assertEquals(GroupV2StatusKind.REMOVED, c.gm.refreshRelayGroup(gid).kind)
        c.gm.contactUnreadSweep()
        assertEquals(0, c.gm.groupUnreadCounts()[gid] ?: 0, "out of the group: the blob needs a roster C cannot fetch")
        // The relay knows its groups again: C is back in, and so is the dot.
        w.groupRelay.groupRoutesDown = false
        assertEquals(GroupV2StatusKind.OK, c.gm.refreshRelayGroup(gid).kind)
        c.gm.contactUnreadSweep()
        assertEquals(1, c.gm.groupUnreadCounts()[gid] ?: 0, "the dot is back")
        assertEquals(listOf("after B went"), c.texts(gid))
    }

    /**
     * What the last look at a delivery inbox left is remembered per INBOX: a removed identity's
     * memory must never stand for the new identity of the same group (re-accepted, still joining).
     */
    @Test
    fun aReAcceptedMember_stillJoining_getsItsDot_whateverTheOldIdentityLeft() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        a.poll(gid); b.poll(gid); c.poll(gid)
        // C is removed while one blob it can never open waits (as in the test above, for good).
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "B")))
        assertEquals(1, a.gm.sendGroupMessage(gid, "under the newer roster").delivered)
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "C")))
        assertEquals(GroupV2StatusKind.REMOVED, c.gm.refreshRelayGroup(gid).kind)
        c.gm.contactUnreadSweep()
        assertEquals(0, c.gm.groupUnreadCounts()[gid] ?: 0)
        assertTrue(c.texts(gid).isEmpty())
        // A invites C again; C accepts (the old inbox goes), and A takes C into a roster. C has not
        // fetched that roster yet: it is still joining when A's next text lands in its new inbox.
        assertTrue(a.gm.addMember(gid, a.cid(c)))
        c.gm.pollAllControls()
        assertTrue(c.gm.acceptRelayGroupInvite(gid, c.cid(a)))
        a.gm.pollAllControls()
        a.gm.refreshRelayGroup(gid)
        assertEquals(1, a.gm.sendGroupMessage(gid, "welcome back").delivered)
        assertEquals(GroupV2StatusKind.JOINING, c.v2.groupStatus(gid).kind)
        c.gm.contactUnreadSweep()
        assertEquals(1, c.gm.groupUnreadCounts()[gid] ?: 0, "the new inbox's text has its dot")
    }

    /**
     * Dynamic device run 2026-11-30: three members left a group by themselves and each time the
     * other phones read "… was removed from the group". A phone that was away learns the roster
     * without the member before it reads the member's own leaving notice.
     */
    @Test
    fun memberWhoLeft_isAnnouncedAsLeft_notAsRemoved_onAPhoneThatWasAway() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        a.poll(gid); b.poll(gid)   // the join notices
        var gone = false
        c.gm.leaveGroup(gid) { gone = true }
        assertTrue(gone)
        val left = platformString(GroupManager.NOTICE_LEFT_KEY, "C")
        val removed = platformString(GroupManager.NOTICE_REMOVED_KEY, "C")
        // A opens the group: the state check (the roster without C) comes first, then the read.
        a.gm.refreshRelayGroup(gid)
        val atA = a.poll(gid).filter { it.isSystem }.map { it.text }
        assertEquals(listOf(left), atA.filter { it == left || it == removed }, "C left, nobody removed C")
        // B reads first and checks the state afterwards: the same sentence, once.
        val atB = b.poll(gid).toMutableList()
        b.gm.refreshRelayGroup(gid)
        atB += b.poll(gid)
        assertEquals(listOf(left), atB.filter { it.isSystem }.map { it.text }.filter { it == left || it == removed })
        assertEquals(setOf("A", "B"), a.names(gid))
    }

    @Test
    fun relayGroup_endToEnd_throughTheFacade() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        val r = a.gm.sendGroupMessage(gid, "hello")
        assertEquals(2, r.delivered)
        val atB = b.poll(gid).filter { !it.isSystem }
        assertEquals(listOf("hello"), atB.map { it.text })
        assertEquals("A", atB.single().senderAlias)
        assertEquals(b.cid(a), atB.single().senderContactId, "B knows A's pairing (the inviter)")
        assertEquals(b.memberId(gid, "A"), atB.single().senderKey, "the stable member id relayGroupMembers reports")
        assertEquals(listOf("hello"), c.texts(gid))
        // C → everyone: B and C are contacts (paired), and their contact tags (contract 6.3) told
        // each other so — B shows C under B's own name for that contact.
        assertEquals(2, c.gm.sendGroupMessage(gid, "from cy").delivered)
        val fromC = b.poll(gid).single { !it.isSystem }
        assertEquals("C", fromC.senderAlias)
        assertEquals(b.cid(c), fromC.senderContactId)
        assertEquals(b.memberId(gid, "C"), fromC.senderKey)
        assertEquals(listOf("from cy"), a.texts(gid))
        // The v1 code never sees the relay group (its member rows would look unresolved to it).
        assertTrue(b.vault.getGroupMembers(gid).any { it.contactId == null })
        assertFalse(b.gm.hasUnresolvedMembers())
        assertFalse(a.gm.hasUnresolvedMembers())
    }

    @Test
    fun relayGroup_removeHandOffAndLeave() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "C")))
        w.settle(gid)
        assertEquals(setOf("A", "B"), a.names(gid))
        assertEquals(1, a.gm.sendGroupMessage(gid, "after removal").delivered)
        val atB = b.poll(gid)
        assertEquals(listOf("after removal"), atB.filter { !it.isSystem }.map { it.text })
        // B sees the removal as a system notice, like an old-style group's.
        assertTrue(atB.any { it.isSystem && it.text == platformString(GroupManager.NOTICE_REMOVED_KEY, "C") })
        assertTrue(c.texts(gid).isEmpty(), "a removed member receives nothing")
        // Hand-off to B, then A leaves.
        assertTrue(a.gm.transferAdmin(gid, a.memberId(gid, "B")))
        w.settle(gid)
        assertTrue(b.gm.relayGroupMembers(gid).single { it.isSelf }.isAdmin)
        var deleted = false
        a.gm.leaveGroup(gid) { deleted = true }
        assertTrue(deleted)
        assertFalse(a.gm.isRelayGroup(gid))
        assertNull(a.vault.getGroup(gid))
        assertTrue(a.vault.metaKeys().none { isGroupV2ResidueForGroup(it, gid) })
        w.settle(gid)
        assertEquals(setOf("B"), b.names(gid))
    }

    @Test
    fun relayGroup_leaveSurfacesAtOnce_adminIsSteeredToHandOff() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        // The admin of a relay group with other members cannot leave from the list.
        assertTrue(a.gm.relayGroupAdminMustHandOff(gid))
        assertFalse(b.gm.relayGroupAdminMustHandOff(gid))
        var called = 0
        a.gm.leaveGroup(gid) { called++ }
        assertEquals(1, called, "the caller's list still refreshes")
        assertTrue(a.gm.isRelayGroup(gid), "nothing was left")
        assertFalse(a.gm.isRelayGroupLeaving(gid))
        // A member leaves while the group relay cannot be reached: gone for the screens at
        // once, finished by a later sweep.
        assertFalse(b.gm.isRelayGroupLeaving(gid))
        w.groupRelay.faults = { FakeFault.FAIL_BEFORE }
        var hiddenAtCallback = false
        called = 0
        b.gm.leaveGroup(gid) { called++; hiddenAtCallback = b.gm.isRelayGroupLeaving(gid) }
        assertEquals(1, called)
        assertTrue(hiddenAtCallback, "hidden from the lists by the time the callback runs")
        // finding D02: deleted at once; only the relay half's obligation waits for a sweep.
        assertFalse(b.gm.isRelayGroup(gid))
        assertNull(b.vault.getGroup(gid), "the record and rows go at once")
        w.groupRelay.faults = { null }
    }

    @Test
    fun leftThenInvitedAgain_inTheSameSession_theGroupIsListedAgain() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        // The list has asked once already, so the "leaving" set is read for this session.
        assertFalse(b.gm.isRelayGroupLeaving(gid))
        var deleted = false
        b.gm.leaveGroup(gid) { deleted = true }
        assertTrue(deleted)
        assertNull(b.vault.getGroup(gid))
        w.settle(gid)
        assertEquals(setOf("A", "C"), a.names(gid))
        // The admin adds the leaver again; the leaver accepts in the same session.
        assertTrue(a.gm.addMember(gid, a.cid(b)))
        b.gm.pollAllControls()
        assertEquals(listOf(gid), b.gm.pendingInvites().map { it.groupId })
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a)))
        w.settle(gid)
        assertNotNull(b.vault.getGroup(gid))
        assertTrue(b.gm.isRelayGroup(gid))
        assertFalse(b.gm.isRelayGroupLeaving(gid), "a group joined again is not hidden from the lists")
        assertEquals(setOf("A", "B", "C"), a.names(gid))
    }

    @Test
    fun leftWhileTheRelayWasDown_thenInvitedAgain_theGroupIsListedAgain() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        assertFalse(b.gm.isRelayGroupLeaving(gid))
        // The relay half of the leave cannot be done now: a later sweep finishes it.
        w.groupRelay.faults = { FakeFault.FAIL_BEFORE }
        b.gm.leaveGroup(gid) { }
        assertNull(b.vault.getGroup(gid), "deleted at once (finding D02)")
        assertTrue(GroupV2MetaKeys.leaveKey(gid) in b.vault.metaKeys(), "the relay half is owed")
        w.groupRelay.faults = { null }
        // The next relay-group sweep (at most every 45 s) finishes the relay half.
        b.gm.runRelayGroupSweep()
        assertFalse(GroupV2MetaKeys.leaveKey(gid) in b.vault.metaKeys(), "the sweep finished the leave")
        w.settle(gid)
        assertTrue(a.gm.addMember(gid, a.cid(b)))
        b.gm.pollAllControls()
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a)))
        w.settle(gid)
        assertNotNull(b.vault.getGroup(gid))
        assertFalse(b.gm.isRelayGroupLeaving(gid), "a group joined again is not hidden from the lists")
    }

    @Test
    fun joinsAndHandOff_areSystemNotices_oncePerEvent() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        val joinText = platformString(GroupManager.NOTICE_JOINED_KEY, "x")
        val atA = a.poll(gid).filter { it.isSystem && it.text == joinText }
        assertEquals(setOf("B", "C"), atA.map { it.senderAlias }.toSet())
        assertEquals(2, atA.size, "one notice per join")
        assertEquals(a.memberId(gid, "B"), atA.single { it.senderAlias == "B" }.senderKey)
        assertTrue(a.poll(gid).none { it.isSystem && it.text == joinText }, "not repeated")
        assertTrue(a.gm.transferAdmin(gid, a.memberId(gid, "B")))
        w.settle(gid)
        val adminText = platformString(GroupManager.NOTICE_NEW_ADMIN_KEY, "x")
        // The new admin's own phone uses the second-person sentence ("You are now the admin.").
        val ownAdminText = platformString(GroupManager.NOTICE_NEW_ADMIN_SELF_KEY)
        val atB = b.poll(gid).filter { it.isSystem && it.text == ownAdminText }
        assertEquals(listOf(platformString(GroupManager.MEMBER_SELF_KEY)), atB.map { it.senderAlias }, "the new admin sees itself as \"You\"")
        assertEquals(listOf("B"), a.poll(gid).filter { it.isSystem && it.text == adminText }.map { it.senderAlias })
        assertTrue(b.poll(gid).none { it.isSystem && (it.text == adminText || it.text == ownAdminText) }, "not repeated")
    }

    /** A legacy (static-envelope) pairing whose vault can fail reads of ONE key a given number of times. */
    private class LegacyRx {
        val vault = V3TestVault()
        val relay = LeasingRelay()
        val mm = MessageManager(vault, "http://relay.test", relay).syncAcks()
        val cid = "legacy-2"
        val secret = generateSecureRandom(32)
        val ctlIn = HookWorld.newInboxId()
        val gm: GroupManager
        init {
            vault.insertContact(ContactRecord(cid, secret, 0, "A", 0L))
            vault.insertInboxId(InboxIdRecord(HookWorld.newInboxId(), cid, 1L, Long.MAX_VALUE, "inbound", HookWorld.READ))
            vault.insertInboxId(InboxIdRecord(ctlIn, cid, 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, HookWorld.READ))
            vault.insertInboxId(InboxIdRecord(HookWorld.newInboxId(), cid, 1L, Long.MAX_VALUE, "outbound", HookWorld.WRITE))
            gm = GroupManager(vault) { mm }
            val groupRelay = FakeGroupRelay()
            val api = RelayGroupApi(groupRelay) { FakeGroupRelay.BASE }
            gm.attachRelayGroups(GroupV2Manager(vault, api, MessageManagerGroupV2Host(vault) { mm }), api, groupRelay) { FakeGroupRelay.BASE }
        }
        fun failReads(key: String, times: Int) {
            var left = times
            vault.hookedKey = key
            vault.hook = { if (left > 0) { left--; throw IllegalStateException("read failed") } else vault.inner.getMeta(key) }
        }
        fun deliverV1Invite(counter: Long, gid: String) {
            val adm = "0123456789abcdef"; val you = "fedcba9876543210"
            val body = "{\"n\":\"Old\",\"ep\":1,\"adm\":\"$adm\",\"you\":\"$you\",\"mem\":[\"$adm\",\"$you\"]}"
            val env = "{\"e\":\"${legacyEpochFor(secret)}\",\"c\":$counter,\"t\":0,\"ch\":\"c\",\"di\":\"$ctlIn\"," +
                "\"g\":\"$gid\",\"h\":\"\",\"k\":\"invite\",\"b\":${jsonEscapeString(body)},\"m\":\"\"}"
            relay.deliver(ctlIn, sealLegacyEnvelopeBytes(secret, env))
        }
    }

    @Test
    fun failedPresenceRead_once_neitherDropsNorMisroutesAV1Control() {
        if (!up()) return
        val rx = LegacyRx()
        val gid = encodeBase64Url(generateSecureRandom(24))
        rx.failReads(GroupV2MetaKeys.stateKey(gid), times = 1)
        rx.deliverV1Invite(1, gid)
        rx.gm.pollAllControls()
        assertEquals(listOf(gid), rx.gm.pendingInvites().map { it.groupId }, "the second read answered: applied at once")
        assertEquals(0, rx.gm.presenceHeldCountForTest())
    }

    @Test
    fun failedPresenceRead_persistent_holdsTheV1Control_andReplaysIt() {
        if (!up()) return
        val rx = LegacyRx()
        val gid = encodeBase64Url(generateSecureRandom(24))
        rx.failReads(GroupV2MetaKeys.stateKey(gid), times = 2)
        rx.deliverV1Invite(1, gid)
        rx.gm.pollAllControls()
        assertTrue(rx.gm.pendingInvites().isEmpty(), "not applied blind")
        assertEquals(1, rx.gm.presenceHeldCountForTest(), "held, not dropped")
        // The read answers again: the next sweep replays it through the same route.
        rx.gm.pollAllControls()
        assertEquals(listOf(gid), rx.gm.pendingInvites().map { it.groupId })
        assertEquals(0, rx.gm.presenceHeldCountForTest())
        // Lock: the held RAM goes with the session.
        rx.failReads(GroupV2MetaKeys.stateKey(gid), times = 2)
        rx.deliverV1Invite(2, encodeBase64Url(generateSecureRandom(24)).also { rx.failReads(GroupV2MetaKeys.stateKey(it), times = 2) })
        rx.gm.pollAllControls()
        assertEquals(1, rx.gm.presenceHeldCountForTest())
        rx.gm.scrubInMemory()
        assertEquals(0, rx.gm.presenceHeldCountForTest())
    }

    // K-04 (review of 2.0.14): the age limit of a held item holds on every path, and the
    // buffer is sealed when the session ends.
    @Test
    fun k04_aHeldItemPastItsTime_isDropped_evenOnceItsGroupKindIsReadable_andTheBufferIsSealedAtSessionEnd() {
        if (!up()) return
        val rx = LegacyRx()
        var t = currentTimeMillis()
        rx.gm.clockMs = { t }
        val gid = encodeBase64Url(generateSecureRandom(24))
        rx.failReads(GroupV2MetaKeys.stateKey(gid), times = 2)
        rx.deliverV1Invite(1, gid)
        rx.gm.pollAllControls()
        assertEquals(1, rx.gm.presenceHeldCountForTest(), "held, not dropped")
        // The read answers again, but only after the item's time is up: dropped, not applied late.
        t += GroupManager.PENDING_UNRESOLVED_GROUP_TEXT_TTL_MS + 1
        rx.gm.replayHeldForPresence()
        assertEquals(0, rx.gm.presenceHeldCountForTest())
        assertTrue(rx.gm.pendingInvites().isEmpty(), "an expired held item is not applied")

        // Session end: sealed. A hold that arrives afterwards on this instance keeps nothing.
        val late = encodeBase64Url(generateSecureRandom(24))
        rx.failReads(GroupV2MetaKeys.stateKey(late), times = 2)
        rx.gm.scrubInMemory()
        rx.deliverV1Invite(2, late)
        try { rx.gm.pollAllControls() } catch (_: Exception) { }
        assertEquals(0, rx.gm.presenceHeldCountForTest(), "nothing is held after the session ended")
    }

    @Test
    fun v1AndV2Groups_sideBySide_stayIndependent() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        val old = a.gm.createGroup("Old", listOf(a.cid(b)))
        assertNotNull(old)
        b.gm.pollAllControls()
        val oldInvite = b.gm.pendingInvites().single { it.groupId == old }
        assertFalse(oldInvite.isRelayGroup)
        assertTrue(b.gm.acceptInvite(old))
        w.settle(gid)
        assertFalse(b.gm.isRelayGroup(old))
        // One relay-group text: B's dot is on the relay group only.
        assertEquals(2, a.gm.sendGroupMessage(gid, "dot"). delivered)
        b.gm.contactUnreadSweep()
        val counts = b.gm.groupUnreadCounts()
        assertEquals(1, counts[gid])
        assertEquals(0, counts[old] ?: 0)
        // Opening clears it; the text is there.
        b.gm.markGroupRead(gid)
        assertEquals(0, b.gm.groupUnreadCounts()[gid] ?: 0)
        assertEquals(listOf("dot"), b.texts(gid))
        // An old-style text still flows on its own path.
        assertEquals(1, a.gm.sendGroupMessage(old, "old text").delivered)
        assertTrue(b.poll(old).any { it.text == "old text" })
        assertTrue(b.texts(gid).isEmpty())
    }

    @Test
    fun relayControl_onTheStaticEnvelope_isDropped_andNeverSentThere() {
        if (!up()) return
        val vault = V3TestVault()
        val relay = LeasingRelay()
        val mm = MessageManager(vault, "http://relay.test", relay).syncAcks()
        val cid = "legacy-1"
        val secret = generateSecureRandom(32)
        val ctlIn = HookWorld.newInboxId()
        vault.insertContact(ContactRecord(cid, secret, 0, "A", 0L))
        vault.insertInboxId(InboxIdRecord(HookWorld.newInboxId(), cid, 1L, Long.MAX_VALUE, "inbound", HookWorld.READ))
        vault.insertInboxId(InboxIdRecord(ctlIn, cid, 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, HookWorld.READ))
        vault.insertInboxId(InboxIdRecord(HookWorld.newInboxId(), cid, 1L, Long.MAX_VALUE, "outbound", HookWorld.WRITE))
        vault.insertInboxId(InboxIdRecord(HookWorld.newInboxId(), cid, 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, HookWorld.WRITE))
        val gm = GroupManager(vault) { mm }
        val groupRelay = FakeGroupRelay()
        val api = RelayGroupApi(groupRelay) { FakeGroupRelay.BASE }
        val v2 = GroupV2Manager(vault, api, MessageManagerGroupV2Host(vault) { mm })
        gm.attachRelayGroups(v2, api, groupRelay) { FakeGroupRelay.BASE }
        val gid = encodeBase64Url(generateSecureRandom(24))
        val apk = encodeBase64Url(x25519GenerateKeypair().publicKey)
        val body = "{\"v\":\"1\",\"name\":\"G\",\"slot\":\"1\",\"jt\":\"${"J".repeat(43)}\",\"as\":\"0\",\"apk\":\"$apk\",\"n\":\"1\"}"
        // Sending: a legacy pairing without the sealed channel never gets relay-group control.
        assertFalse(mm.sendGroupControl(cid, gid, GroupV2Manager.KIND_INVITE, body, ""))
        assertEquals(0, vault.getContact(cid)!!.outboundCtlCounter, "no counter spent")
        // Receiving: a static-envelope g2inv (a forgery from the shared secret) is dropped.
        val env = "{\"e\":\"${legacyEpochFor(secret)}\",\"c\":1,\"t\":0,\"ch\":\"c\",\"di\":\"$ctlIn\"," +
            "\"g\":\"$gid\",\"h\":\"\",\"k\":\"g2inv\",\"b\":${jsonEscapeString(body)},\"m\":\"\"}"
        relay.deliver(ctlIn, sealLegacyEnvelopeBytes(secret, env))
        // Positive control on the same inbox: an old-style invite at the next counter lands
        // (so the envelope shape is right and only the relay-group kind was dropped).
        val v1Gid = encodeBase64Url(generateSecureRandom(24))
        val adm = "0123456789abcdef"; val you = "fedcba9876543210"
        val v1Body = "{\"n\":\"Old\",\"ep\":1,\"adm\":\"$adm\",\"you\":\"$you\",\"mem\":[\"$adm\",\"$you\"]}"
        val env2 = "{\"e\":\"${legacyEpochFor(secret)}\",\"c\":2,\"t\":0,\"ch\":\"c\",\"di\":\"$ctlIn\"," +
            "\"g\":\"$v1Gid\",\"h\":\"\",\"k\":\"invite\",\"b\":${jsonEscapeString(v1Body)},\"m\":\"\"}"
        relay.deliver(ctlIn, sealLegacyEnvelopeBytes(secret, env2))
        gm.pollAllControls()
        assertTrue(relay.getUrls.any { it.contains(ctlIn) && !it.substringBefore("?").endsWith("/peek") }, "the control inbox was drained")
        assertTrue(v2.pendingInvites().isEmpty())
        assertEquals(listOf(v1Gid), gm.pendingInvites().map { it.groupId })
        assertFalse(gm.pendingInvites().single().isRelayGroup)
        assertEquals(2L, vault.getContact(cid)!!.inboundCtlCounter, "only the old-style invite advanced the counter")
    }

    @Test
    fun oldStyleControl_forARelayGroupId_isDropped() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        val rowsBefore = b.vault.getGroupMembers(gid).toSet()
        // A (a real contact of B) sends an old-style roster naming the relay group id.
        val mid = a.memberId(gid, "A")
        assertTrue(a.mm.sendGroupControl(a.cid(b), gid, GroupManager.KIND_ROSTER, "{\"ep\":9,\"adm\":\"$mid\",\"mem\":[]}", "x"))
        b.gm.pollAllControls()
        assertEquals(rowsBefore, b.vault.getGroupMembers(gid).toSet(), "v1 never touched the relay group's rows")
        assertTrue(b.gm.isRelayGroup(gid))
    }

    @Test
    fun deleteGroupAndDeleteContact_purgeRelayResidue() {
        if (!up()) return
        val (w, ps, _) = threePaired()
        val (a, b, _) = ps
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b)))!!
        b.gm.pollAllControls()
        assertTrue(b.vault.metaKeys().any { it.startsWith(GroupV2MetaKeys.INVITE_PREFIX + gid) })
        // Deleting the inviter drops its parked invite (classifier + forgetContact).
        b.vault.deleteContact(b.cid(a))
        b.gm.forgetContactInRelayGroups(b.cid(a))
        assertTrue(b.vault.metaKeys().none { it.startsWith(GroupV2MetaKeys.INVITE_PREFIX) })
        assertTrue(b.gm.pendingInvites().isEmpty())
        // deleteGroup removes the record and the rows in one go.
        assertTrue(a.vault.metaKeys().contains(GroupV2MetaKeys.stateKey(gid)))
        a.vault.deleteGroup(gid)
        assertTrue(a.vault.metaKeys().none { isGroupV2ResidueForGroup(it, gid) })
        assertNull(a.vault.getGroup(gid))
        assertTrue(w.phones.isNotEmpty())
    }

    @Test
    fun deviceMove_continuesARelayGroup_andRotatesTheDeliveryInbox() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        val snap = VaultSnapshotIo.export(b.vault)
        val newVault = V3TestVault()
        VaultSnapshotIo.import(newVault, snap, MoveConstants.COUNTER_JUMP, "bundle-1")
        val moved = HookPhone(w, "B", newVault)
        w.phones["B"] = moved
        assertTrue(moved.gm.isRelayGroup(gid))
        val inboxBefore = moved.v2.deliveryInboxes().single { it.groupId == gid }
        // Two passes: the inventory must be seen the same twice before it seeds (review 7baa237).
        moved.gm.runRelayGroupSweep(); moved.gm.runRelayGroupSweep()
        val inboxAfter = moved.v2.deliveryInboxes().single { it.groupId == gid }
        assertEquals(inboxBefore.inboxId, inboxAfter.inboxId)
        assertTrue(inboxBefore.readCap != inboxAfter.readCap, "read capability rotated after the move")
        assertNull(newVault.getMeta(GroupV2MoveRotation.LIST_KEY), "rotation list drained")
        assertEquals(2, a.gm.sendGroupMessage(gid, "to the new phone").delivered)
        assertEquals(listOf("to the new phone"), moved.texts(gid))
        assertEquals(2, moved.gm.sendGroupMessage(gid, "from the new phone").delivered)
        assertEquals(listOf("from the new phone"), a.texts(gid))
    }

    @Test
    fun kM1_deviceMove_ofTheAdmin_killsTheOldCopysAdminCapability() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, c) = w.phones.values.toList()
        val old = GroupV2Store.decodeState(gid, a.vault.getMeta(GroupV2MetaKeys.stateKey(gid))!!)!!
        val oldAdminCap = old.adminCap!!
        old.wipe()
        val snap = VaultSnapshotIo.export(a.vault)
        val newVault = V3TestVault()
        VaultSnapshotIo.import(newVault, snap, MoveConstants.COUNTER_JUMP, "bundle-km1")
        val moved = HookPhone(w, "A", newVault).also { it.mm = a.mm; w.phones["A"] = it }
        moved.gm.runRelayGroupSweep(); moved.gm.runRelayGroupSweep()
        // Whoever extracts the old, frozen vault cannot administer the group any more.
        assertEquals(RelayGroupResult.Rejected, a.api.getState(gid, GroupAuth.Admin(oldAdminCap)))
        assertTrue(a.api.reserveSlot(gid, oldAdminCap, encodeBase64Url(generateSecureRandom(32))) !is RelayGroupResult.Ok)
        // The new phone still does.
        assertTrue(moved.gm.removeMember(gid, moved.memberId(gid, "C")))
        w.settle(gid)
        assertEquals(setOf("A", "B"), b.names(gid))
        assertEquals(1, moved.gm.sendGroupMessage(gid, "after the move").delivered)
        assertEquals(listOf("after the move"), b.texts(gid))
        assertTrue(c.texts(gid).isEmpty())
        // A second pass (another sweep) does not rotate again for the same import.
        val capAfter = GroupV2Store.decodeState(gid, newVault.getMeta(GroupV2MetaKeys.stateKey(gid))!!)!!.adminCap
        moved.gm.runRelayGroupSweep()
        assertEquals(capAfter, GroupV2Store.decodeState(gid, newVault.getMeta(GroupV2MetaKeys.stateKey(gid))!!)!!.adminCap)
    }

    @Test
    fun lockUnlock_continuesEveryChain() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        assertEquals(2, a.gm.sendGroupMessage(gid, "one").delivered)
        assertEquals(listOf("one"), b.texts(gid))
        // Lock: both sessions scrubbed, then a fresh session over the same vaults.
        a.gm.scrubInMemory(); b.gm.scrubInMemory()
        val a2 = HookPhone(w, "A", a.vault).also { it.mm = a.mm; w.phones["A"] = it }
        val b2 = HookPhone(w, "B", b.vault).also { it.mm = b.mm; w.phones["B"] = it }
        a2.gm.relayGroupsAtUnlock(); b2.gm.relayGroupsAtUnlock()
        assertTrue(a2.gm.isRelayGroup(gid))
        assertEquals(2, a2.gm.sendGroupMessage(gid, "two").delivered)
        assertEquals(listOf("two"), b2.texts(gid))
        assertEquals(2, b2.gm.sendGroupMessage(gid, "three").delivered)
        assertEquals(listOf("three"), a2.texts(gid))
    }

    @Test
    fun sendCutOffByAKill_isShownAsNotDelivered() {
        if (!up()) return
        val (w, gid) = formed()
        val (a, b, _) = w.phones.values.toList()
        // B dies between sealing and posting (only an in-flight mark is kept, no bytes)…
        b.v2.checkpoint = { p -> if (p == "send.sealed") throw GroupV2KillSignal(p) }
        assertTrue(runCatching { b.gm.sendGroupMessage(gid, "lost") }.isFailure)
        val b2 = HookPhone(w, "B", b.vault).also { it.mm = b.mm; w.phones["B"] = it }
        // …and the member list changes before it comes back. Nothing is ever posted again.
        assertTrue(a.gm.removeMember(gid, a.memberId(gid, "C")))
        b2.gm.runRelayGroupSweep()
        val shown = b2.poll(gid)
        assertTrue(shown.any { it.isSystem && it.text == platformString(GroupManager.NOTICE_SEND_NOT_DELIVERED_KEY) })
        assertTrue(a.texts(gid).none { it == "lost" })
    }

    @Test
    fun pushSurface_includesTheDeliveryInboxes_andIsEmptyWhileFrozen() {
        if (!up()) return
        val (w, gid) = formed()
        val b = w.phones.getValue("B")
        val ib = b.v2.deliveryInboxes().single { it.groupId == gid }
        assertTrue(allPushableInboxes(b.vault).any { it.inboxId == ib.inboxId && it.readCap == ib.readCap })
        assertTrue(allInboundInboxes(b.vault).any { it.inboxId == ib.inboxId })
        b.vault.putMeta(MoveMetaKeys.FROZEN, "1")
        assertTrue(allPushableInboxes(b.vault).isEmpty())
    }

    @Test
    fun v1View_hidesRelayGroups_andRefusesTheirRows() {
        val inner = InMemoryVault()
        val gid = encodeBase64Url(ByteArray(24) { 7 })
        val v1 = encodeBase64Url(ByteArray(24) { 9 })
        inner.insertGroup(GroupRecord(gid, "relay", 1, "a", "b", 1))
        inner.insertGroup(GroupRecord(v1, "old", 1, "a", "a", 1))
        inner.putMeta(GroupV2MetaKeys.stateKey(gid), "x")
        val presence = GroupV2Presence(inner)
        val view = GroupV1VaultView(inner, presence::hidesFromV1)
        assertEquals(listOf(v1), view.getAllGroups().map { it.groupId })
        assertNull(view.getGroup(gid))
        assertTrue(view.getGroupMembers(gid).isEmpty())
        assertTrue(runCatching { view.insertGroup(GroupRecord(gid, "x", 1, "a", "a", 1)) }.isFailure)
        assertTrue(runCatching { view.deleteGroup(gid) }.isFailure)
        assertNotNull(inner.getGroup(gid), "the relay group is untouched")
        // An unreadable presence hides (never routes a relay group into v1).
        val broken = object : VaultDatabase by inner {
            override fun getMeta(key: String): String? = if (key.startsWith(GroupV2MetaKeys.STATE_PREFIX)) throw IllegalStateException() else inner.getMeta(key)
        }
        assertNull(GroupV2Presence(broken).state(v1))
        assertTrue(GroupV2Presence(broken).hidesFromV1(v1))
    }
}
