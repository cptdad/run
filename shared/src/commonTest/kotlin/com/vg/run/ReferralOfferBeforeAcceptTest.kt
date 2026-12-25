package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The introducer forwards an acceptance only to a phone that HAS its offer.
//
// Seen on phones (3.0, three-phone group suite): the introducer introduced two
// contacts seconds after pairing with one of them. That channel could not carry
// content yet (the first send of a fresh 3.0 pairing is a key message), so the
// offer to that phone was refused and queued. The other phone approved at once;
// its acceptance reached the introducer after the channel had become ready, and
// the introducer forwarded it straight away, BEFORE the queued offer went out.
// The receiving phone read an acceptance for an introduction it did not know and
// dropped it for good; the introducer counted it as delivered (no resend) and
// showed "Introduction complete"; the offer arrived next, the user approved, the
// first phone finalized, and the second phone never did.
//
// The harness runs the introducer's real MessageManager over a storing relay and
// reads what each introducee's phone would read, in post order, by opening the
// posted RAT2 wires with the peer side of each pairing. The two introducees are
// real ReferralManagers that finalize against each other (ML-KEM birth included).
// ---------------------------------------------------------------------------

private const val OB_RELAY = "http://relay.test"
private val OB_CAP_W = "W".repeat(43)
private val OB_CAP_X = "X".repeat(43)

private fun obMint(c: Char, d: Char) = MintedInboxPair(
    MintedInbox("m$c" + c.toString().repeat(30), "R".repeat(43), "S".repeat(43), Long.MAX_VALUE),
    MintedInbox("m$d" + d.toString().repeat(30), "T".repeat(43), "U".repeat(43), Long.MAX_VALUE),
)

/** [cid]'s row (it must exist) becomes a 3.0 contact right after a QR pairing whose key
 *  exchange has NOT run yet: the RAT2 state exists, but no chain is content-ready, so the
 *  first content send is refused and a key message goes instead. */
private fun obSettingUp(v: InMemoryVault, cid: String) {
    val p = Rat2Fixture.qr()
    val row = checkNotNull(v.getContact(cid))
    v.insertContact(row.copy(ratchetBootstrapV3 = true))
    PairingVault.writeV3RatchetStateInTxn(v, cid, p.alice.serialize())
    v.putMeta(V3FirstUnlock.rowMarkKey(cid), "1")
}

private class ObHarness(notReadyYet: String?) {
    val relay = LeasingRelay()
    val vI = InMemoryVault()
    val vA = InMemoryVault()
    val vB = InMemoryVault()
    val ctlOf = mapOf("aa" to "aact" + "1".repeat(28), "bb" to "bbct" + "2".repeat(28))
    private val peers = mutableMapOf<String, DoubleRatchet>()
    private val readUpTo = mutableMapOf("aa" to 0, "bb" to 0)
    var mgr: MessageManager
    var rmI: ReferralManager
    val rmA: ReferralManager
    val rmB: ReferralManager
    val events = mutableListOf<ReferralRelayEvent>()
    /** Every kind each introducee's phone has read, in order. */
    val readBy = mapOf("aa" to mutableListOf<String>(), "bb" to mutableListOf())

    init {
        vI.insertContact(ContactRecord("aa", generateSecureRandom(32), 0, "Alice", 0L))
        vI.insertContact(ContactRecord("bb", generateSecureRandom(32), 0, "Bob", 0L))
        vI.insertInboxId(InboxIdRecord(ctlOf.getValue("aa"), "aa", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, OB_CAP_W))
        vI.insertInboxId(InboxIdRecord(ctlOf.getValue("bb"), "bb", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, OB_CAP_X))
        for (cid in listOf("aa", "bb")) {
            if (cid == notReadyYet) obSettingUp(vI, cid) else peers[cid] = Rat2Births.makeReady(vI, cid)
        }
        seedReferralContact(vA, "ii", "Ivy")
        seedReferralContact(vB, "ii", "Ivy")
        mgr = MessageManager(vI, OB_RELAY, relay).syncAcks()
        rmI = newIntroducer()
        rmA = ReferralManager(vA) { null }
        rmB = ReferralManager(vB) { null }
    }

    private fun newIntroducer() = ReferralManager(vI) { mgr }.also { rm -> rm.onIntroRelayed = { events.add(it) } }

    /** The introducer's key exchange with [cid] has run: content can go from now on.
     *  What was posted before (key messages) is not readable by this harness and skipped. */
    fun channelBecomesReady(cid: String) {
        peers[cid] = Rat2Births.makeReady(vI, cid)
        readUpTo[cid] = relay.total(ctlOf.getValue(cid))
        mgr.scrubInMemory()
        mgr = MessageManager(vI, OB_RELAY, relay).syncAcks()
    }

    /** Process death of the introducer's app and the next launch on the same vault. */
    fun restartIntroducer() {
        rmI.scrubInMemory()
        mgr.scrubInMemory()
        mgr = MessageManager(vI, OB_RELAY, relay).syncAcks()
        rmI = newIntroducer()
    }

    /** [cid]'s phone drains its control inbox: every new referral control, in post
     *  order, goes to its ReferralManager exactly as the control sweep hands it over. */
    fun drain(cid: String) {
        val rm = if (cid == "aa") rmA else rmB
        val peer = peers.getValue(cid)
        val blobs = relay.blobsOf(ctlOf.getValue(cid))
        val from = readUpTo.getValue(cid)
        for (bytes in blobs.drop(from)) {
            val msg = assertNotNull(Rat2Message.decodeWire(bytes), "a posted wire must parse")
            val r = peer.decryptRat2(msg)
            if (r !is Rat2DecryptResult.Opened || r.messageClass != Rat2MessageClass.CONTENT) continue
            val p = r.payload
            val len = ((p[0].toInt() and 0xFF) shl 24) or ((p[1].toInt() and 0xFF) shl 16) or
                ((p[2].toInt() and 0xFF) shl 8) or (p[3].toInt() and 0xFF)
            val env = p.copyOfRange(4, 4 + len).decodeToString()
            val kind = firstStringFieldAnywhere(env, "k") ?: continue
            if (kind !in MessageManager.DIRECT_REFERRAL_KINDS) continue
            val body = assertNotNull(firstStringFieldAnywhere(env, "b"))
            readBy.getValue(cid).add(kind)
            rm.handleControl("ii", kind, body)
        }
        readUpTo[cid] = blobs.size
    }

    /** [cid]'s user taps Approve on the offer that is up (the send is taken as made);
     *  the acceptance then reaches the introducer. False when no offer is up. */
    fun approve(cid: String): Boolean {
        val rm = if (cid == "aa") rmA else rmB
        val offer = rm.pendingOffers().singleOrNull() ?: return false
        val body = rm.registerAccepted(
            offer.introId, offer, x25519GenerateKeypair(),
            if (cid == "aa") obMint('a', 'b') else obMint('c', 'd'),
        )
        rmI.handleControl(cid, MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, body)
        return true
    }

    fun session(introId: String): StoredSession? =
        vI.getMeta(ReferralMetaKeys.SESSION_PREFIX + introId)?.let { decodeStoredSession(it) }

    fun redrive(introId: String, to: String): StoredRedrive? =
        vI.getMeta(ReferralMetaKeys.REDRIVE_PREFIX + "$introId:$to")?.let { decodeStoredRedrive(it) }

    fun referredOn(v: InMemoryVault): Int = v.getAllContacts().count { it.contactId != "ii" }

    fun summary() = "A read ${readBy["aa"]}, B read ${readBy["bb"]}, A referred=${referredOn(vA)}, " +
        "B referred=${referredOn(vB)}, events=${events.map { "${it.acceptedByContactId}->${it.otherContactId} relayed=${it.relayed} complete=${it.complete}" }}"
}

private val OFFER = MessageManager.CONTROL_KIND_REFERRAL_OFFER
private val ACCEPT = MessageManager.CONTROL_KIND_REFERRAL_ACCEPT

private fun obCryptoUp() = aeadUp() && x25519Up() && mlKemUp()

class ReferralOfferBeforeAcceptTest {

    /** THE run on phones: B's channel is not ready when the introduction starts, becomes
     *  ready before A's acceptance reaches the introducer, and the offer to B is still queued. */
    @Test
    fun anAcceptanceIsNeverForwardedAheadOfTheOffer_andBothSidesFinalize() {
        if (!obCryptoUp()) return
        val h = ObHarness(notReadyYet = "bb")
        val introId = assertNotNull(h.rmI.startReferral("aa", "bb"))
        assertEquals(setOf("aa"), assertNotNull(h.session(introId)).offered, "precondition: the offer to B was refused and queued")

        h.channelBecomesReady("bb")
        h.drain("aa")
        assertTrue(h.approve("aa"), "A has the offer and approves")
        h.rmI.runMaintenance()                    // the next control sweep
        h.drain("bb")
        assertEquals(listOf(OFFER, ACCEPT), h.readBy.getValue("bb").toList(), "B must read its offer before A's acceptance — ${h.summary()}")
        assertTrue(h.approve("bb"), "B has the offer and approves — ${h.summary()}")
        h.drain("aa")

        assertEquals(1, h.referredOn(h.vB), "B finalizes from the acceptance it held — ${h.summary()}")
        assertEquals(1, h.referredOn(h.vA), "A finalizes from B's acceptance — ${h.summary()}")
        assertTrue(h.events.dropLast(1).none { it.complete }, "no event before the last says complete — ${h.summary()}")
        assertTrue(h.events.last().complete, "the last forward completes the introduction — ${h.summary()}")
    }

    /** The same defect the other way round: A's channel is the one not ready, B approves first. */
    @Test
    fun theSymmetricCase_holdsBsAcceptanceUntilAHasTheOffer() {
        if (!obCryptoUp()) return
        val h = ObHarness(notReadyYet = "aa")
        val introId = assertNotNull(h.rmI.startReferral("aa", "bb"))
        assertEquals(setOf("bb"), assertNotNull(h.session(introId)).offered, "precondition")

        h.channelBecomesReady("aa")
        h.drain("bb")
        assertTrue(h.approve("bb"))
        h.rmI.runMaintenance()
        h.drain("aa")
        assertEquals(listOf(OFFER, ACCEPT), h.readBy.getValue("aa").toList(), "A must read its offer first — ${h.summary()}")
        assertTrue(h.approve("aa"))
        h.drain("bb")

        assertEquals(1, h.referredOn(h.vA), h.summary())
        assertEquals(1, h.referredOn(h.vB), h.summary())
        assertTrue(h.events.last().complete, h.summary())
    }

    /** The held acceptance is the persisted resend task: after an introducer restart the
     *  first sweep sends the offer, then the acceptance. */
    @Test
    fun afterARestart_theSweepSendsTheOfferBeforeTheHeldAcceptance() {
        if (!obCryptoUp()) return
        val h = ObHarness(notReadyYet = "bb")
        val introId = assertNotNull(h.rmI.startReferral("aa", "bb"))
        h.channelBecomesReady("bb")
        h.drain("aa")
        assertTrue(h.approve("aa"))
        assertNotNull(h.redrive(introId, "bb"), "the held acceptance is a persisted resend task — ${h.summary()}")
        assertFalse("bb" in assertNotNull(h.session(introId)).relayed, "a held acceptance is not counted as forwarded")

        h.restartIntroducer()
        h.rmI.runMaintenance()
        h.drain("bb")
        assertEquals(listOf(OFFER, ACCEPT), h.readBy.getValue("bb").toList(), h.summary())
        assertTrue(h.approve("bb"))
        h.drain("aa")
        assertEquals(1, h.referredOn(h.vA), h.summary())
        assertEquals(1, h.referredOn(h.vB), h.summary())
    }

    /** While B's offer cannot go, the held acceptance is not tried: no attempt is spent
     *  from its budget and it is not counted as forwarded; nothing says complete. */
    @Test
    fun whileTheOfferCannotGo_theHeldAcceptanceSpendsNoAttempt() {
        if (!obCryptoUp()) return
        val h = ObHarness(notReadyYet = "bb")
        val introId = assertNotNull(h.rmI.startReferral("aa", "bb"))
        h.drain("aa")
        assertTrue(h.approve("aa"))
        repeat(5) { h.rmI.runMaintenance() }       // B's channel stays not ready

        val r = assertNotNull(h.redrive(introId, "bb"), "the acceptance stays queued")
        assertEquals(0, r.attempts, "waiting for the offer must not spend the resend budget")
        val s = assertNotNull(h.session(introId))
        assertEquals(setOf("aa"), s.offered)
        assertTrue(s.relayed.isEmpty(), "nothing has been forwarded")
        assertTrue(h.events.none { it.complete || it.relayed }, "the introducer is told 'queued', never 'complete' — ${h.summary()}")
    }
}
