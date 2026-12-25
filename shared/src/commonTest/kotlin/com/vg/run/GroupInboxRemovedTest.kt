package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// 3.0 has no per-contact group inbox (the 2.0 THIRD pairwise inbox). Pinned here:
// nothing mints, codes, saves, announces, registers or names one; a 2.0 code, accept
// or announce that still carries `gib`/`gwc`/`gwcap` is accepted with those fields
// ignored and nothing stored from them; what a 2.0 vault left behind is never used,
// and a contact delete still removes it. The first unlock's removal of the rows and
// the relay delete of our own one are in Rat2UpgradeTest ("the 2.0 group inbox"),
// a move import's in VaultSnapshotIoTest.
//
// Replaces GroupInboxRoutingTest and ReferralFinalizeGroupPairTest (the 2.0 carriers
// and routing).
// ---------------------------------------------------------------------------

private val GR_MAIN = ("grmain".padEnd(32, 'A')).take(32)
private val GR_CTL = ("grctl".padEnd(32, 'B')).take(32)
private val GR_GRP = ("grgrp".padEnd(32, 'C')).take(32)
private val GR_A_IN_MAIN = ("gramain".padEnd(32, 'D')).take(32)
private val GR_A_IN_CTL = ("gractl".padEnd(32, 'E')).take(32)
private val GR_A_IN_GRP = ("gragrp".padEnd(32, 'F')).take(32)
private val GR_CAP = "G".repeat(43)
private val GR_CAP2 = "H".repeat(43)

/**
 * Sender A and receiver B on a RAT2 pairing: A holds the two OUTBOUND rows, B the two
 * INBOUND rows for the same relay inboxes. With [bHasOldGroupRow] B also still holds the
 * inbound group row a 2.0 build wrote (a vault whose clean-up has not removed it).
 */
private class GrHarness(bHasOldGroupRow: Boolean = false) {
    val aVault = InMemoryVault()
    val aHttp = RecordingRelayHttp()
    val aMgr = MessageManager(aVault, "http://relay.test", aHttp as RelayHttp)
    val bVault = InMemoryVault()
    val bHttp = RecordingRelayHttp()
    val bMgr = MessageManager(bVault, "http://relay.test", bHttp as RelayHttp)

    init {
        val shared = generateSecureRandom(32)
        aVault.insertContact(ContactRecord("b", shared, 0, "B", 0L))
        aVault.insertInboxId(InboxIdRecord(GR_MAIN, "b", 1L, Long.MAX_VALUE, "outbound", GR_CAP))
        aVault.insertInboxId(InboxIdRecord(GR_CTL, "b", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, GR_CAP))
        aVault.insertInboxId(InboxIdRecord(GR_A_IN_MAIN, "b", 1L, Long.MAX_VALUE, "inbound", GR_CAP2))
        aVault.insertInboxId(InboxIdRecord(GR_A_IN_CTL, "b", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, GR_CAP2))

        bVault.insertContact(ContactRecord("a", shared, 0, "A", 0L))
        bVault.insertInboxId(InboxIdRecord(GR_MAIN, "a", 1L, Long.MAX_VALUE, "inbound", GR_CAP))
        bVault.insertInboxId(InboxIdRecord(GR_CTL, "a", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, GR_CAP))
        if (bHasOldGroupRow) {
            bVault.insertInboxId(InboxIdRecord(GR_GRP, "a", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, GR_CAP))
        }
        Rat2Births.adoptReady(aVault, bVault, "b", "a")
    }

    /** A hand-built ANNOUNCE [json] sealed on A's ratchet (the state is stored back). */
    fun aSealsAnnounce(json: String): String {
        val key = VaultRatchetStore.stateKey("b", MessageManager.RATCHET_TEXT_CHANNEL)
        val r = DoubleRatchet.deserialize(decodeBase64(aVault.getMeta(key)!!))
        val headerBytes = Rat2Padding.headerBytesFor(r.rat2Status()!!)
        val payload = Rat2Padding.payloadFor(Rat2MessageClass.ANNOUNCE, json, headerBytes)!!
        val wire = (r.encryptRat2(Rat2MessageClass.ANNOUNCE, payload) as Rat2EncryptResult.Sealed).message.encodeWire()
        aVault.putMeta(key, encodeBase64(r.serialize()))
        return encodeBase64(wire)
    }

    /** B drains one scripted control-inbox answer carrying [blobs]. */
    fun serveB(vararg blobs: String) {
        bHttp.script(HttpResult(200, """{"blobs":[${blobs.joinToString(",") { "\"$it\"" }}]}""", true))
    }

    /** A hand-built announce [body] (the JSON object A would state), delivered to and applied by B. */
    fun deliverAnnounceBody(body: String) {
        serveB(aSealsAnnounce("""{"t":0,"k":"${MessageManager.CONTROL_KIND_INBOX}","b":${jsonEscapeString(body)},"m":""}"""))
        bMgr.pollControlMessages("a")
    }
}

class GroupInboxRemovedTest {

    // --- directions, purge, push ---------------------------------------------------------

    @Test
    fun ownedReadDirections_excludeTheGroupInbox_theContactDeleteStillNamesIt() {
        assertEquals(listOf("inbound", MessageManager.DIR_INBOUND_CTL), MessageManager.OWNED_READ_DIRECTIONS)
        assertTrue(MessageManager.DIR_INBOUND_GRP in MessageManager.CONTACT_DELETE_READ_DIRECTIONS)
        // The pending read-cap marker of the old group inbox stays on the shared purge list
        // (a 2.0 vault may hold one), and is retired (the first unlock deletes it).
        val pend = MessageManager.capPendingKey("abc", MessageManager.DIR_INBOUND_GRP)
        assertTrue(pend in ratchetMetaKeysForContact("abc"))
        assertTrue(pend in retiredRatchetMetaKeysForContact("abc"))
        assertTrue(MessageManager.Chan.entries.none { it.outDir.endsWith("grp") || it.inDir.endsWith("grp") },
            "no channel sends or drains on a group inbox")
    }

    /** A vault whose first-unlock clean-up never ran: the contact delete still removes everything. */
    @Test
    fun deleteContact_onAVaultWhoseCleanUpNeverRan_removesTheGroupRows_theirMarker_andTheThrottle() {
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord("gone", generateSecureRandom(32), 1, "T", 0L))
        vault.insertInboxId(InboxIdRecord(GR_GRP, "gone", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, GR_CAP))
        vault.insertInboxId(InboxIdRecord(GR_A_IN_GRP, "gone", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_GRP, GR_CAP2))
        val pend = MessageManager.capPendingKey("gone", MessageManager.DIR_INBOUND_GRP)
        vault.putMeta(pend, GR_CAP2)
        vault.putMeta(V3OldData.groupInboxBackfillKey("gone"), "1|1")

        vault.deleteContact("gone")

        assertTrue(vault.inboxes.none { it.contactId == "gone" })
        assertNull(vault.getMeta(pend), "a live capability candidate must never outlive the contact")
        assertNull(vault.getMeta(V3OldData.groupInboxBackfillKey("gone")))
    }

    /** The relay side of that delete: our own old group inbox is deleted on the relay too. */
    @Test
    fun deleteContactAndPurgeRelay_deletesOurOwnOldGroupInboxOnTheRelay_orQueuesIt() {
        fun seeded(): InMemoryVault = InMemoryVault().also { v ->
            v.insertContact(ContactRecord("gone", generateSecureRandom(32), 1, "T", 0L))
            v.insertInboxId(InboxIdRecord(GR_MAIN, "gone", 1L, Long.MAX_VALUE, "inbound", GR_CAP))
            v.insertInboxId(InboxIdRecord(GR_GRP, "gone", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, GR_CAP2))
            v.insertInboxId(InboxIdRecord(GR_A_IN_GRP, "gone", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_GRP, GR_CAP))
        }
        // With a transport: a DELETE of our own inbox, never of the peer's.
        val live = seeded()
        val relay = UrlLogRelay(LeasingRelay())
        assertTrue(deleteContactAndPurgeRelay(live, MessageManager(live, "http://relay.test", relay), "gone"))
        assertTrue(relay.calls.any { it.method == "DELETE" && "/inbox/$GR_GRP" in it.url })
        assertTrue(relay.callsNaming(GR_A_IN_GRP).isEmpty(), "the peer's inbox is the peer's to delete")
        assertTrue(live.inboxes.none { it.contactId == "gone" })
        // Without one (after the first unlock started): written ahead with its capability.
        val offline = seeded()
        offline.putMeta(V3FirstUnlock.MARKER_KEY, V3FirstUnlock.MARKER_STARTED)
        assertTrue(deleteContactAndPurgeRelay(offline, null, "gone"))
        assertEquals(GR_CAP2, offline.getMeta(RelayPurgeQueue.key(GR_GRP))?.substringAfter('|'))
        assertNull(offline.getMeta(RelayPurgeQueue.key(GR_A_IN_GRP)))
    }

    @Test
    fun theOldGroupInbox_isNotOnThePushWakeSurface() {
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord("carol", generateSecureRandom(32), 0, "Carol", 0L))
        vault.insertInboxId(InboxIdRecord(GR_MAIN, "carol", 1L, Long.MAX_VALUE, "inbound", GR_CAP))
        vault.insertInboxId(InboxIdRecord(GR_CTL, "carol", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, GR_CAP))
        vault.insertInboxId(InboxIdRecord(GR_GRP, "carol", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, GR_CAP2))

        assertEquals(setOf(GR_MAIN, GR_CTL), allPushableInboxes(vault).map { it.inboxId }.toSet())
        assertEquals(setOf(GR_MAIN, GR_CTL), allInboundInboxes(vault).map { it.inboxId }.toSet())
        assertEquals(listOf(GR_MAIN), allInboundTextInboxes(vault).map { it.inboxId })
    }

    // --- receive -----------------------------------------------------------------------

    /**
     * Replaces `groupTaggedBlobSplicedOntoTheTextInbox_isDropped`. 3.0 accepts no static
     * envelope for text or control content at all (StaticEnvelopeRulesTest), so the old
     * channel tag `"g"` needs no guard of its own: a static blob carrying it is dropped
     * on both inboxes and moves no baseline.
     */
    @Test
    fun aStaticBlobTaggedForTheOldGroupChannel_isDropped_onBothInboxes() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val h = GrHarness()
        val ss = h.bVault.getContact("a")!!.sharedSecret
        fun blob(di: String) = encodeBase64(
            sealLegacyEnvelopeBytes(ss, """{"e":"${legacyEpochFor(ss)}","c":1,"t":0,"ch":"g","di":"$di","g":"${"Q".repeat(32)}","h":"x","m":"spliced"}"""),
        )
        h.serveB(blob(GR_MAIN))
        assertEquals(0, h.bMgr.pollMessages("a").size)
        h.serveB(blob(GR_CTL))
        assertTrue(h.bMgr.pollControlMessages("a").isEmpty())
        assertEquals(0L, h.bVault.getContact("a")!!.inboundCounter)
        assertEquals(0L, h.bVault.getContact("a")!!.inboundCtlCounter)
    }

    // --- the in-band announce ------------------------------------------------------------

    @Test
    fun anAnnounceCarryingTheOldGroupPair_appliesTheTwoPairs_storesNoGroupRow_andLeavesOurOwnUntouched() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        // `gib` names B's own (2.0) inbound group inbox: the 2.0 ownership gate would have
        // refused the whole batch; 3.0 does not read the field at all.
        val h = GrHarness(bHasOldGroupRow = true)
        h.deliverAnnounceBody(
            """{"ib":"$GR_A_IN_MAIN","wc":"$GR_CAP2","cib":"$GR_A_IN_CTL","cwc":"$GR_CAP2","gib":"$GR_GRP","gwc":"$GR_CAP2","rv":"2"}""",
        )
        assertEquals(GR_A_IN_MAIN, h.bVault.getInboxIdForContact("a", "outbound")?.inboxId)
        assertEquals(GR_A_IN_CTL, h.bVault.getInboxIdForContact("a", MessageManager.DIR_OUTBOUND_CTL)?.inboxId)
        assertNull(h.bVault.getInboxIdForContact("a", MessageManager.DIR_OUTBOUND_GRP), "nothing stored from gib/gwc")
        val own = h.bVault.getInboxId(GR_GRP)
        assertEquals(MessageManager.DIR_INBOUND_GRP, own?.direction, "our own old row is untouched")
        assertEquals(GR_CAP, own?.cap)
    }

    @Test
    fun aGroupOnlyAnnounce_isDropped_withNothingWritten() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val h = GrHarness()
        val before = h.bVault.inboxes.toList()
        h.deliverAnnounceBody("""{"gib":"$GR_A_IN_GRP","gwc":"$GR_CAP2"}""")
        assertEquals(before, h.bVault.inboxes.toList(), "no complete pair: nothing written")
    }

    @Test
    fun aMalformedGroupPair_isIgnored_theAnnounceStillApplies() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        // 2.0 dropped the WHOLE announce on a malformed `gib`; 3.0 does not read it.
        val h = GrHarness()
        h.deliverAnnounceBody("""{"ib":"$GR_A_IN_MAIN","wc":"$GR_CAP2","gib":"too-short","gwc":"$GR_CAP2"}""")
        assertEquals(GR_A_IN_MAIN, h.bVault.getInboxIdForContact("a", "outbound")?.inboxId)
        assertNull(h.bVault.getInboxIdForContact("a", MessageManager.DIR_OUTBOUND_GRP))
    }

    @Test
    fun anAnnounceWithNoCompletePair_isRefusedBeforeItTouchesTheRelay() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val h = GrHarness()
        assertFalse(h.aMgr.sendInboxAnnounce("b", null, null))
        assertFalse(h.aMgr.sendInboxAnnounce("b", GR_A_IN_MAIN, null))
        assertFalse(h.aMgr.sendInboxAnnounce("b", null, null, GR_A_IN_CTL, null))
        assertTrue(h.aHttp.calls.isEmpty())
    }
}

// ---------------------------------------------------------------------------
// The QR / paste code and the pairing save.
// ---------------------------------------------------------------------------

class GroupInboxRemovedPairingTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()
    private val cid = V3Messaging.CID
    private val R = V3Messaging.READ_CAP
    private val W = V3Messaging.WRITE_CAP
    private val secret = encodeBase64(ByteArray(32) { it.toByte() })
    private val grpPair = ""","gib":"$GR_GRP","gwcap":"$GR_CAP2""""

    private class Dev(val vault: V3TestVault, val session: PairingSession, val mm: MessageManager, val inId: String, val ctlId: String)

    private fun dev(relay: RelayHttp, inId: String, ctlId: String): Dev {
        val v = V3TestVault()
        return Dev(v, PairingSession.start(), MessageManager(v, "http://relay.test", relay).syncAcks(), inId, ctlId)
    }

    /** [code] with the 2.0 group pair appended, as a 2.0 build emitted it. */
    private fun withGroupPair(code: String) = code.dropLast(1) + grpPair + "}"

    /**
     * The two-scan flow: [scanner] scans [shower]'s secret-only code (pending), [shower]
     * scans [scanner]'s full code and announces; [scanner]'s control poll applies it.
     */
    private fun twoScan(scanner: Dev, shower: Dev, oldFields: Boolean = false) {
        val secretOnly = shower.session.secretOnlyCode()!!.let { if (oldFields) withGroupPair(it) else it }
        val s1 = assertNotNull(scanner.session.parsePeerCode(secretOnly, scanner.inId, false))
        assertEquals(PairingSaveOutcome.SAVED_V3, scanner.session.save(scanner.vault, cid, s1, scanner.inId, R, scanner.ctlId, R, alias = "peer"))
        val full = scanner.session.fullCode(scanner.inId, W, scanner.ctlId, W)!!
        assertFalse(full.contains("\"gib\"") || full.contains("\"gwcap\""), "3.0 builds no group pair")
        val s2 = assertNotNull(shower.session.parsePeerCode(if (oldFields) withGroupPair(full) else full, shower.inId, true))
        assertEquals(PairingSaveOutcome.SAVED_V3, shower.session.save(shower.vault, cid, s2, shower.inId, R, shower.ctlId, R, alias = "peer"))
        assertTrue(shower.mm.sendInboxAnnounce(cid, shower.inId, W, shower.ctlId, W))
        scanner.mm.pollControlMessages(cid)
    }

    private fun settleAndTalk(x: Dev, y: Dev) {
        repeat(6) { for (d in listOf(x, y)) { d.mm.pollControlMessages(cid); d.mm.pollMessages(cid) } }
        assertTrue(x.mm.sendMessage(cid, "to y"))
        assertEquals(listOf("to y"), y.mm.pollMessages(cid).map { it.text })
        assertTrue(y.mm.sendMessage(cid, "to x"))
        assertEquals(listOf("to x"), x.mm.pollMessages(cid).map { it.text })
    }

    /** Exactly the two inbox pairs, no group row, no group-inbox throttle, no retired key. */
    private fun assertTwoPairsOnly(v: V3TestVault) {
        assertEquals(
            setOf("inbound", "outbound", MessageManager.DIR_INBOUND_CTL, MessageManager.DIR_OUTBOUND_CTL),
            v.inner.inboxes.filter { it.contactId == cid }.map { it.direction }.toSet(),
        )
        assertEquals(4, v.inner.inboxes.count { it.contactId == cid })
        assertNull(v.inner.meta[V3OldData.groupInboxBackfillKey(cid)])
        val retired = retiredRatchetMetaKeysForContact(cid).toSet()
        assertTrue(v.inner.meta.keys.none { it in retired }, "retired keys: ${v.inner.meta.keys.filter { it in retired }}")
    }

    @Test
    fun aFreshQrPairing_inBothScanOrders_leavesTwoInboxPairs_andNoRelayCallNamesAnyOtherInbox() {
        if (!up()) return
        for (aScansFirst in listOf(true, false)) {
            val relay = UrlLogRelay(RecordingLeasingRelay())
            val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)
            val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)
            if (aScansFirst) twoScan(a, b) else twoScan(b, a)
            settleAndTalk(a, b)
            // The rest of a session: control sweeps, the contact dot, the prime, the purge queue.
            for (d in listOf(a, b)) {
                val gm = GroupManager(d.vault) { d.mm }
                gm.pollAllControls()
                gm.contactUnreadSweep()
                d.mm.runQueuedRelayPurges()
            }
            for (d in listOf(a, b)) assertTwoPairsOnly(d.vault)
            val pairIds = setOf(V3Messaging.IN_A, V3Messaging.IN_B, V3Messaging.CTL_A, V3Messaging.CTL_B)
            val named = relay.inboxIdsNamed()
            assertTrue(named.isNotEmpty())
            assertTrue(pairIds.containsAll(named), "aScansFirst=$aScansFirst: relay calls named ${named - pairIds}")
        }
    }

    @Test
    fun aCodeCarryingTheOldGroupPair_isAccepted_andNothingIsStoredFromIt() {
        if (!up()) return
        val relay = RecordingLeasingRelay()
        val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)
        val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)
        twoScan(a, b, oldFields = true)
        settleAndTalk(a, b)
        for (d in listOf(a, b)) {
            assertTwoPairsOnly(d.vault)
            assertTrue(d.vault.inner.inboxes.none { it.inboxId == GR_GRP })
        }
    }

    @Test
    fun theCodec_buildsNoGroupPair_andIgnoresAWellFormedMalformedOrHalfOne() {
        fun parse(json: String, full: Boolean = true) = PairingPayload.parse(json, null, null, requireFull = full)
        val code = PairingPayload.buildFull(GR_MAIN, GR_CAP, GR_CTL, GR_CAP, secret)
        assertFalse(code.contains("gib") || code.contains("gwcap"))
        val head = """{"inbox":"$GR_MAIN","wcap":"$GR_CAP","cib":"$GR_CTL","cwcap":"$GR_CAP","""
        // 2.0 rejected each of these; 3.0 does not read the fields, so each parses as the code without them.
        for (extra in listOf(
            """"gib":"$GR_GRP",""", """"gwcap":"$GR_CAP2",""", """"gib":"nope","gwcap":"$GR_CAP2",""",
            """"gib":"$GR_GRP","gwcap":"short",""", """"gib":"$GR_MAIN","gwcap":"$GR_CAP2",""",
            """"gib":"$GR_CTL","gwcap":"$GR_CAP2",""", """"gib":"$GR_GRP","gwcap":"$GR_CAP2",""",
        )) {
            val scan = assertNotNull(parse(head + extra + """"secret":"$secret"}"""), extra)
            assertEquals(GR_MAIN, scan.inboxId); assertEquals(GR_CTL, scan.ctlInboxId)
        }
        // A group pair on a secret-only code (2.0: malformed) is ignored too.
        val so = assertNotNull(parse("""{"gib":"$GR_GRP","gwcap":"$GR_CAP2","secret":"$secret"}""", full = false))
        assertNull(so.inboxId)
    }
}

// ---------------------------------------------------------------------------
// The introduction (referral) accept.
// ---------------------------------------------------------------------------

private val RG_PEER_IB = "in" + "A".repeat(30)
private val RG_PEER_CIB = "ct" + "B".repeat(30)
private val RG_PEER_GIB = "gr" + "P".repeat(30)

private fun rgMint() = MintedInboxPair(
    MintedInbox("in" + "M".repeat(30), "R".repeat(43), "w".repeat(43), Long.MAX_VALUE),
    MintedInbox("ct" + "N".repeat(30), "S".repeat(43), "x".repeat(43), Long.MAX_VALUE),
)

private fun rgAcceptBody(introId: String, peerPub: ByteArray, withGrp: Boolean): String {
    val grp = if (withGrp) ""","gib":${jsonEscapeString(RG_PEER_GIB)},"gwc":${jsonEscapeString("Z".repeat(43))}""" else ""
    return """{"ii":${jsonEscapeString(introId)},"pk":${jsonEscapeString(encodeBase64(peerPub))},""" +
        """"ib":${jsonEscapeString(RG_PEER_IB)},"wc":${jsonEscapeString("W".repeat(43))},""" +
        """"cib":${jsonEscapeString(RG_PEER_CIB)},"cwc":${jsonEscapeString("X".repeat(43))}$grp}""".let(::threePointOhAccept)
}

class GroupInboxRemovedReferralTest {

    private fun up() = x25519Up() && mlKemUp()

    private fun accepted(vault: InMemoryVault, introId: String): ReferralManager {
        vault.insertContact(ContactRecord("alice", generateSecureRandom(32), 0, "Alice", 0L))
        val rm = ReferralManager(vault) { null }
        rm.handleControl(
            "alice", MessageManager.CONTROL_KIND_REFERRAL_OFFER,
            """{"ii":${jsonEscapeString(introId)},"pa":${jsonEscapeString("Running Fox")}}""",
        )
        rm.registerAccepted(introId, rm.pendingOffers().single(), x25519GenerateKeypair(), rgMint())
        return rm
    }

    private fun referred(vault: InMemoryVault) = vault.getAllContacts().singleOrNull { it.contactId != "alice" && it.contactId != "victim" }

    private fun assertTwoPairsOnly(vault: InMemoryVault, contactId: String) {
        assertEquals(
            setOf("inbound", "outbound", MessageManager.DIR_INBOUND_CTL, MessageManager.DIR_OUTBOUND_CTL),
            vault.inboxes.filter { it.contactId == contactId }.map { it.direction }.toSet(),
        )
        assertEquals(4, vault.inboxes.count { it.contactId == contactId })
        assertNull(vault.getMeta(V3OldData.groupInboxBackfillKey(contactId)))
        val retired = retiredRatchetMetaKeysForContact(contactId).toSet()
        assertTrue(vault.metaKeys().none { it in retired })
        assertNotNull(vault.getMeta(VaultRatchetStore.stateKey(contactId, MessageManager.RATCHET_TEXT_CHANNEL)))
    }

    @Test
    fun aFreshIntroduction_leavesTwoInboxPairs_noGroupRow_noRetiredKey() {
        if (!up()) return
        val vault = InMemoryVault()
        val rm = accepted(vault, "g1")
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, rgAcceptBody("g1", x25519GenerateKeypair().publicKey, withGrp = false))
        assertTwoPairsOnly(vault, assertNotNull(referred(vault), "the referral must commit").contactId)
    }

    @Test
    fun anAcceptCarryingTheOldGroupPair_finalizes_andStoresNothingFromIt() {
        if (!up()) return
        val vault = InMemoryVault()
        val rm = accepted(vault, "g2")
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, rgAcceptBody("g2", x25519GenerateKeypair().publicKey, withGrp = true))
        val c = assertNotNull(referred(vault), "a 2.0-shaped accept still completes the introduction")
        assertTwoPairsOnly(vault, c.contactId)
        assertNull(vault.getInboxId(RG_PEER_GIB))
    }

    /** 2.0 refused the whole finalize on a `gib` claim collision; 3.0 does not read it. */
    @Test
    fun aGibNamingAnotherContactsInbox_isIgnored_theIntroductionCommits_andTheVictimKeepsItsRow() {
        if (!up()) return
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord("victim", generateSecureRandom(32), 1, "Victim", 0L))
        vault.insertInboxId(InboxIdRecord(RG_PEER_GIB, "victim", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_GRP, "V".repeat(43)))
        val rm = accepted(vault, "g3")
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, rgAcceptBody("g3", x25519GenerateKeypair().publicKey, withGrp = true))
        assertTwoPairsOnly(vault, assertNotNull(referred(vault)).contactId)
        assertEquals("victim", vault.getInboxId(RG_PEER_GIB)?.contactId)
        assertEquals("V".repeat(43), vault.getInboxId(RG_PEER_GIB)?.cap)
    }

    @Test
    fun acceptBody_carriesNoGroupPair_andTheBootstrapFlagFollowsRv() {
        val rm = ReferralManager(InMemoryVault()) { null }
        val legacy = rm.acceptBody("intro-1", ByteArray(32) { 2 }, rgMint(), bootstrapV3 = false)
        val v3 = rm.acceptBody("intro-1", ByteArray(32) { 2 }, rgMint(), bootstrapV3 = true)
        for (b in listOf(legacy, v3)) {
            assertNull(firstStringFieldAnywhere(b, "gib")); assertNull(firstStringFieldAnywhere(b, "gwc"))
            assertEquals("in" + "M".repeat(30), firstStringFieldAnywhere(b, "ib"))
        }
        assertTrue(legacy.endsWith(""""$ROLE_RULE_FIELD":"$ROLE_RULE_V2"}"""), "rv stays last")
        assertEquals(legacy.dropLast(1) + ""","bv":"3"}""", v3)
    }

    @Test
    fun aStoredAcceptFromAnEarlierBuild_withAGroupInbox_decodes_andTheNextPersistDropsIt() {
        val rec = StoredAccept(
            introducerContactId = "intro", peerAlias = "P",
            privateKey = ByteArray(32) { 3 }, publicKey = ByteArray(32) { 4 },
            minted = rgMint(), sent = true, attempts = 1, createdAt = 5L,
        )
        val now = encodeStoredAccept(rec)
        assertFalse(now.contains("\"gi\""))
        // The 2.0 record: the group inbox's four fields before `st`, as 2.0 wrote them.
        val old = now.replace(
            ""","st":""",
            ""","gi":"$GR_GRP","gr":"${"T".repeat(43)}","gw":"${"y".repeat(43)}","gx":"9","st":""",
        )
        assertTrue(old.contains("\"gi\""))
        val decoded = assertNotNull(decodeStoredAccept(old), "a live handshake must decode, never be dropped")
        assertEquals(rgMint().main.inboxId, decoded.minted.main.inboxId)
        assertEquals(rgMint().ctl.inboxId, decoded.minted.ctl.inboxId)
        assertFalse(encodeStoredAccept(decoded).contains(GR_GRP), "re-persisted without it")
    }
}
