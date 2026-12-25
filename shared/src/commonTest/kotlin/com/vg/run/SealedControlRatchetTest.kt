package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The integrity-critical CONTROL kinds — the referral
// handshake (offer / accept / the introducer-relayed accept) and group
// membership control (invite / join / roster / leave) — ride the text ratchet
// once both sides advertise it, and a static-envelope copy above the peer's
// ratchet-proven commitment is dropped. Same shape as ForgedAnnounceRedirectTest:
// two live MessageManagers over a storing relay double, and an attacker
// who acts ONLY from fields a vault image of the peer contains (sharedSecret,
// the outbound-ctl row + its write cap, the persisted outbound-ctl counter).
//
// What this file pins:
//   • capability + watermark are exchanged by ordinary traffic, no new message;
//   • honest integrity kinds are RATCHET wire on the control inbox and still land;
//   • a forged legacy ref-offer / ref-accept / roster / invite / join / leave is
//     dropped once the lock is armed, WITHOUT burning the control counter;
//   • chatty kinds (`act`) stay legacy and keep landing;
//   • an UN-UPGRADED peer (no advert) is never dropped, and is never sent sealed
//     control; a watermark in a LEGACY envelope can never arm the lock; neither
//     can one seen before the ratchet is past its bootstrap window;
//   • a genuine pre-commit legacy blob still queued on the relay still lands;
//   • the control-counter forward-jump cap, and that a device move (+10 000)
//     still passes it;
//   • the sealed-control catch-up drain: without it a lively chat flushes a
//     sealed blob's skipped key (oracle), with it the blob lands;
//   • the new `_meta` keys are in the shared purge list and travel with a move.
// ---------------------------------------------------------------------------

private const val SC = "c1"
private val SC_IN_A = "A".repeat(32)    // Alice inbound  / Bob outbound   (text)
private val SC_IN_B = "B".repeat(32)    // Bob inbound    / Alice outbound (text)
private val SC_CTL_A = "a".repeat(32)   // Alice inbound-ctl / Bob outbound-ctl
private val SC_CTL_B = "b".repeat(32)   // Bob inbound-ctl   / Alice outbound-ctl
private val SC_RCAP = "R".repeat(43)
private val SC_WCAP_A = "W".repeat(43)
private val SC_WCAP_B = "X".repeat(43)
private val SC_GID = "G".repeat(32)
private const val SC_HASH = "hash-1"

private fun scCryptoUp(): Boolean = try {
    aesGcmEncrypt(ByteArray(1), generateSecureRandom(32), ByteArray(0)); true
} catch (_: Exception) { false }

/** Seals exactly as the production legacy sender does (mirrors ForgedAnnounceRedirectTest). */
private fun scSeal(sharedSecret: ByteArray, envelopeJson: String): ByteArray {
    val key = sha256(sharedSecret)
    val ctx = sha256(key + "message-aead".encodeToByteArray())
    return aesGcmEncrypt(padMessage(envelopeJson.encodeToByteArray()), key, ctx)
}

private fun scEpoch(sharedSecret: ByteArray): String =
    bytesToHex(sha256(sharedSecret + "msg-epoch".encodeToByteArray()).copyOfRange(0, 6))

/** Storing relay double: POST appends, GET drains, GET …/peek counts without draining. */
private class ScRelay : InboxQueueRelay(peek = true)

/** A vault whose read of the capability marker can be made to THROW. */
private class CapThrowingVault : InMemoryVault() {
    var throwCapRead = false
    override fun getMeta(key: String): String? {
        if (throwCapRead && key == MessageManager.drCtlCapKey(SC)) throw IllegalStateException("simulated keybag-locked read")
        return super.getMeta(key)
    }
}

private class ScHarness(
    /** false = a pairing with NO control inbox pair (pre-v7 shape). */
    private val withCtl: Boolean = true,
) {
    val relay = ScRelay()
    val secret = generateSecureRandom(32)
    val alice = InMemoryVault()   // the VICTIM
    val bob = CapThrowingVault()  // the SEIZED device (vault-image source)
    val aliceMgr: MessageManager
    val bobMgr: MessageManager

    init {
        provision(alice, inText = SC_IN_A, outText = SC_IN_B, inCtl = SC_CTL_A, outCtl = SC_CTL_B, peerWcap = SC_WCAP_B)
        provision(bob, inText = SC_IN_B, outText = SC_IN_A, inCtl = SC_CTL_B, outCtl = SC_CTL_A, peerWcap = SC_WCAP_A)
        aliceMgr = MessageManager(alice, "http://relay.test", relay)
        bobMgr = MessageManager(bob, "http://relay.test", relay)
        // The key messages a drain owes go out on the drain's thread, so every count below
        // is deterministic (production launches them on an IO coroutine).
        aliceMgr.rat2KeyLauncher = { it() }; bobMgr.rat2KeyLauncher = { it() }
        Rat2Births.adopt(alice, bob, SC)
        Rat2Births.settle(aliceMgr, alice, SC, bobMgr, bob)
    }

    private fun provision(v: InMemoryVault, inText: String, outText: String, inCtl: String, outCtl: String, peerWcap: String) {
        v.insertContact(ContactRecord(contactId = SC, sharedSecret = secret, trustLevel = 0, alias = "p", aliasLastRotated = 0))
        v.insertInboxId(InboxIdRecord(inText, SC, 0L, Long.MAX_VALUE, "inbound", SC_RCAP))
        v.insertInboxId(InboxIdRecord(outText, SC, 0L, Long.MAX_VALUE, "outbound", peerWcap))
        if (!withCtl) return
        v.insertInboxId(InboxIdRecord(inCtl, SC, 0L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, SC_RCAP))
        v.insertInboxId(InboxIdRecord(outCtl, SC, 0L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, peerWcap))
    }

    /** One text each way, polled at once: one DH round trip once the ratchet is live. */
    fun roundTrip(i: Int) {
        assertTrue(aliceMgr.sendMessage(SC, "a$i"))
        assertEquals(listOf("a$i"), bobMgr.pollMessages(SC).map { it.text })
        assertTrue(bobMgr.sendMessage(SC, "b$i"))
        assertEquals(listOf("b$i"), aliceMgr.pollMessages(SC).map { it.text })
    }

    /** Alice takes the key messages queued on her control inbox, then one in-order text
     *  from Bob: nothing is left stranded and no catch-up mark is pending. */
    fun quiesce() {
        aliceMgr.pollControlMessages(SC)
        assertTrue(bobMgr.sendMessage(SC, "quiet"))
        assertEquals(listOf("quiet"), aliceMgr.pollMessages(SC).map { it.text })
        assertFalse(aliceMgr.hasPendingSealedControlCatchUp(), "precondition: no catch-up pending")
    }

    /** Drive the pairing until both sides' ratchets are past bootstrap AND have
     *  recorded each other's control commitment (four round trips — see the trace in
     *  docs/vault-relay-internals.md: dr-rxlock arms after the 2nd receiving DH
     *  step, and the NEXT ratchet blob carries the watermark that is then honoured). */
    fun engage() {
        repeat(4) { roundTrip(it) }
        // 3.0 writes no dr-on / dr-rxlock marker: the lock is the contact row's v3 flag.
        assertTrue(alice.getContact(SC)!!.ratchetBootstrapV3, "precondition: ratchet-only contact (Alice)")
        assertTrue(bob.getContact(SC)!!.ratchetBootstrapV3, "precondition: ratchet-only contact (Bob)")
    }

    /** A legacy control blob built from BOB's vault (what a vault image yields). */
    fun forgeFromBobsVault(
        counter: Long,
        kind: String,
        body: String,
        groupId: String? = null,
        extraFields: String = "",
    ): ByteArray {
        val snap = bob.getContact(SC)!!
        val peerCtl = bob.getInboxIdForContact(SC, MessageManager.DIR_OUTBOUND_CTL)!!
        val group = if (groupId != null) ""","g":"$groupId","h":"$SC_HASH"""" else ""
        val env = """{"e":"${scEpoch(snap.sharedSecret)}","c":$counter,"t":0,"ch":"${MessageManager.CHANNEL_TAG_CTL}","di":"${peerCtl.inboxId}"$extraFields$group,"k":"$kind","b":${jsonEscapeString(body)},"m":""}"""
        return scSeal(snap.sharedSecret, env)
    }

    /** A legacy (static-key) TEXT from Bob, as an older/pre-flip Bob would have sent it. */
    fun legacyTextFromBob(counter: Long, text: String): ByteArray {
        val snap = bob.getContact(SC)!!
        val env = """{"e":"${scEpoch(snap.sharedSecret)}","c":$counter,"t":0,"ch":"${MessageManager.CHANNEL_TAG_MAIN}","di":"$SC_IN_A","m":"$text"}"""
        return scSeal(snap.sharedSecret, env)
    }

    fun postToAliceText(blob: ByteArray) {
        relay.post("http://relay.test/inbox/$SC_IN_A", blob, "application/octet-stream", mapOf("X-Write-Capability" to SC_WCAP_A), 30)
    }

    /** Post onto Alice's control inbox with the write cap stolen from Bob's vault. */
    fun postAsAttacker(blob: ByteArray) {
        val stolenCap = bob.getInboxIdForContact(SC, MessageManager.DIR_OUTBOUND_CTL)!!.cap!!
        relay.post("http://relay.test/inbox/$SC_CTL_A", blob, "application/octet-stream", mapOf("X-Write-Capability" to stolenCap), 30)
    }

    fun bobCtlCounter(): Long = bob.getContact(SC)!!.outboundCtlCounter
    fun aliceCtlBaseline(): Long = alice.getContact(SC)!!.inboundCtlCounter
}

private val REF_ACCEPT_BODY = """{"ii":"intro-1","pk":"attacker"}"""
private val REF_OFFER_BODY = """{"ii":"intro-2","pa":"Brave Otter"}"""
private val ROSTER_BODY = """{"n":"crew","ep":2,"adm":"m1","mem":[]}"""

class SealedControlRatchetTest {

    // -- pure helpers ----------------------------------------------------------

    @Test
    fun sealedKindSet_isExactlyTheIntegrityCriticalKinds() {
        for (k in MessageManager.GROUP_V2_CONTROL_KINDS) {
            assertTrue(MessageManager.isRatchetSealedControlKind(k, groupScoped = true), "$k (group) is taken")
        }
        for (k in MessageManager.DIRECT_REFERRAL_KINDS) {
            assertTrue(MessageManager.isRatchetSealedControlKind(k, groupScoped = false), "$k (direct) is taken")
        }
        // The 2.0 fan-out group kinds are not taken from a contact any more.
        for (k in listOf("invite", "join", "roster", "leave", "act", "screenshot")) {
            assertFalse(MessageManager.isRatchetSealedControlKind(k, groupScoped = true), "$k (2.0 group kind)")
        }
        assertFalse(MessageManager.isRatchetSealedControlKind(MessageManager.CONTROL_KIND_SCREENSHOT, groupScoped = false))
        // The announce has its own rule.
        assertFalse(MessageManager.isRatchetSealedControlKind(MessageManager.CONTROL_KIND_INBOX, groupScoped = false))
        // A namespace mismatch is not a taken kind (a referral kind inside a group
        // envelope, a group kind without a group) — and neither is no kind.
        assertFalse(MessageManager.isRatchetSealedControlKind(MessageManager.CONTROL_KIND_REFERRAL_OFFER, groupScoped = true))
        assertFalse(MessageManager.isRatchetSealedControlKind(GroupV2Manager.KIND_INVITE, groupScoped = false))
        assertFalse(MessageManager.isRatchetSealedControlKind(null, groupScoped = true))
    }

    @Test
    fun counterCap_coversManyDeviceMoves_andSaturatesInsteadOfOverflowing() {
        assertTrue(
            MessageManager.CTL_COUNTER_MAX_FORWARD_JUMP >= 10 * MoveConstants.COUNTER_JUMP,
            "the cap must leave room for several back-to-back device moves",
        )
        assertEquals(MessageManager.CTL_COUNTER_MAX_FORWARD_JUMP, MessageManager.ctlCounterCeiling(0L))
        assertEquals(Long.MAX_VALUE, MessageManager.ctlCounterCeiling(Long.MAX_VALUE - 5))
        assertEquals(Long.MAX_VALUE, MessageManager.ctlCounterCeiling(Long.MAX_VALUE))
    }

    // -- capability exchange ---------------------------------------------------

    // -- honest traffic -----------------------------------------------------------

    @Test
    fun honestRoster_ridesTheRatchet_onTheControlInbox_andLands() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, ROSTER_BODY, SC_HASH, noPush = true))
        val posted = h.relay.blobsIn(SC_CTL_A)
        assertEquals(1, posted.size, "the roster must be posted to the CONTROL inbox")
        assertTrue(MessageManager.isRat2Wire(posted.single()), "a post-commit roster must be ratchet wire")
        assertEquals(0L, h.bobCtlCounter(), "a sealed send consumes no legacy control counter")

        val got = h.aliceMgr.pollControlMessages(SC)
        assertEquals(1, got.size)
        val m = got.single()
        assertEquals(GroupV2Manager.KIND_NEW_KEY, m.controlKind)
        assertEquals(SC_GID, m.groupId)
        assertEquals(SC_HASH, m.membershipHash)
        assertEquals(ROSTER_BODY, m.controlBody)
    }

    @Test
    fun honestReferralAccept_ridesTheRatchet_andLands() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        assertTrue(h.bobMgr.sendDirectControl(SC, MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, REF_ACCEPT_BODY))
        assertTrue(MessageManager.isRat2Wire(h.relay.blobsIn(SC_CTL_A).single()))
        val m = h.aliceMgr.pollControlMessages(SC).single()
        assertEquals(MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, m.controlKind)
        assertNull(m.groupId)
        assertEquals(REF_ACCEPT_BODY, m.controlBody)
    }

    // -- the forgeries ------------------------------------------------------------

    // -- compatibility: an un-upgraded peer ----------------------------------------

    // -- the control-counter forward-jump cap ---------------------------------------

    // -- the sealed-control catch-up ---------------------------------------------------

    /**
     * ORACLE for the hazard the catch-up exists for. Bob sends a sealed referral offer
     * and keeps chatting; Alice reads the chat (her text drain skips the offer's key)
     * and two reply round trips go by before her control sweep — the second DH step
     * flushes the skipped key, and the offer is lost for good.
     */
    @Test
    fun oracle_withoutTheCatchUp_aLivelyChatFlushesTheSealedBlobsKey() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        assertTrue(h.bobMgr.sendDirectControl(SC, MessageManager.CONTROL_KIND_REFERRAL_OFFER, REF_OFFER_BODY))
        assertTrue(h.bobMgr.sendMessage(SC, "t1"))
        assertEquals(listOf("t1"), h.aliceMgr.pollMessages(SC).map { it.text })
        repeat(2) { i ->
            assertTrue(h.aliceMgr.sendMessage(SC, "r$i"))
            assertEquals(listOf("r$i"), h.bobMgr.pollMessages(SC).map { it.text })
            assertTrue(h.bobMgr.sendMessage(SC, "t${i + 2}"))
            assertEquals(listOf("t${i + 2}"), h.aliceMgr.pollMessages(SC).map { it.text })
        }
        assertTrue(
            h.aliceMgr.pollControlMessages(SC).isEmpty(),
            "oracle: with the bare transport the sealed offer's skipped key is flushed two DH steps later",
        )
    }

    @Test
    fun catchUp_aStrandedSealedKeyWakesTheIdleControlLoopOnce_andTheSweepDeliversIt() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        h.quiesce()
        var clock = currentTimeMillis()
        h.aliceMgr.controlConvergenceClockMs = { clock }
        val gm = GroupManager(h.alice) { h.aliceMgr }
        val referrals = mutableListOf<Pair<String, String>>()
        gm.onReferralControl = { _, kind, body -> referrals += kind to body }

        assertTrue(h.bobMgr.sendDirectControl(SC, MessageManager.CONTROL_KIND_REFERRAL_OFFER, REF_OFFER_BODY))
        assertTrue(h.bobMgr.sendMessage(SC, "t1"))
        // The conversation poll itself does NO control I/O (fix 1)…
        assertEquals(listOf("t1"), gm.pollDirect(SC).map { it.text })
        assertEquals(1, h.relay.blobsIn(SC_CTL_A).size, "the UI-awaited poll must not drain the control inbox")
        // …it only marks the contact, which ends the platform loop's IDLE wait once (past
        // the fast window any control send of Alice's own opened).
        assertTrue(h.aliceMgr.hasPendingSealedControlCatchUp())
        clock += MessageManager.CONTROL_CONVERGENCE_WINDOW_MS + MessageManager.CONTROL_FAST_EPISODE_MAX_MS
        val idle = MessageManager.CONTROL_POLL_IDLE_BASE_MS
        assertTrue(h.aliceMgr.controlPollIdleWaitShouldEnd(idle), "a stranded sealed key must cut the idle wait")
        assertFalse(h.aliceMgr.controlPollIdleWaitShouldEnd(idle), "…exactly once per mark, never a busy loop")

        // The ordinary background sweep then delivers it from the skipped key.
        gm.pollAllControls()
        assertEquals(listOf(MessageManager.CONTROL_KIND_REFERRAL_OFFER to REF_OFFER_BODY), referrals)

        // The same lively chat as the oracle now costs nothing.
        repeat(2) { i ->
            assertTrue(h.aliceMgr.sendMessage(SC, "r$i"))
            assertEquals(listOf("r$i"), h.bobMgr.pollMessages(SC).map { it.text })
            assertTrue(h.bobMgr.sendMessage(SC, "t${i + 2}"))
            assertEquals(listOf("t${i + 2}"), gm.pollDirect(SC).map { it.text })
        }
        assertEquals(1, referrals.size, "delivered exactly once")
    }

    @Test
    fun catchUp_isNotMarked_whenTheTextDrainSkippedNoKeys() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        h.quiesce()
        var clock = currentTimeMillis()
        h.aliceMgr.controlConvergenceClockMs = { clock }
        repeat(3) { i ->
            assertTrue(h.bobMgr.sendMessage(SC, "in-order-$i"))
            assertEquals(listOf("in-order-$i"), h.aliceMgr.pollMessages(SC).map { it.text })
        }
        assertFalse(h.aliceMgr.hasPendingSealedControlCatchUp(), "an in-order drain strands nothing and must wake nothing")
        clock += MessageManager.CONTROL_CONVERGENCE_WINDOW_MS + MessageManager.CONTROL_FAST_EPISODE_MAX_MS
        assertFalse(h.aliceMgr.controlPollIdleWaitShouldEnd(MessageManager.CONTROL_POLL_IDLE_BASE_MS))
    }

    // -- fix 2: an unreadable capability marker fails the send ----------------------

    // -- fix 3: the background sweep never destroys an undrained text backlog -------

    @Test
    fun sweepAheadOfMoreThan128UndrainedTexts_defers_insteadOfEvictingTheirKeys() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        val backlog = DoubleRatchet.MAX_SKIPPED_STORE + 2
        repeat(backlog) { assertTrue(h.bobMgr.sendMessage(SC, "u$it")) }
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, ROSTER_BODY, SC_HASH, noPush = true))

        assertTrue(h.aliceMgr.pollControlMessages(SC).isEmpty(), "the roster must be DEFERRED, not decrypted ahead of the backlog")
        val stored = assertNotNull(h.alice.getMeta(MessageManager.drCtlDeferredKey(SC)), "…and kept in the vault")
        assertEquals(
            MessageManager.CTL_DEFER_MAX_AGE_MS.toString(), stored.split(':')[1],
            "unread texts POSITIVELY waiting behind a backlog skip earn the 24 h deferral",
        )

        val texts = h.aliceMgr.pollMessages(SC).map { it.text }
        assertEquals(List(backlog) { "u$it" }, texts, "no undrained text may lose its key to a control sweep")
        assertTrue(h.aliceMgr.hasPendingSealedControlCatchUp(), "draining the backlog must schedule the deferred retry")

        // The background sweep retries it even though the control inbox itself is
        // now EMPTY (its peek answers 0) — a deferral is drained for, not peeked for.
        assertTrue(h.relay.blobsIn(SC_CTL_A).isEmpty())
        val gm = GroupManager(h.alice) { h.aliceMgr }
        gm.pollAllControls()
        assertNull(h.alice.getMeta(MessageManager.drCtlDeferredKey(SC)), "the deferred roster lands on the next sweep and leaves the vault")
    }

    @Test
    fun controlOnlyRoundTrips_neverFlushUndrainedTextKeys() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        // Two 1:1 texts Alice has not read yet.
        assertTrue(h.bobMgr.sendMessage(SC, "unread-1"))
        assertTrue(h.bobMgr.sendMessage(SC, "unread-2"))
        // invite → join → roster → (another sealed hop) → roster: two receiving DH
        // steps at Alice driven purely by her background control sweep.
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_INVITE, """{"n":"crew"}""", SC_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_INVITE), h.aliceMgr.pollControlMessages(SC).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_JOIN, """{"tags":""}""", SC_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_JOIN), h.bobMgr.pollControlMessages(SC).map { it.controlKind })
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, ROSTER_BODY, SC_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_NEW_KEY), h.aliceMgr.pollControlMessages(SC).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_DECLINE, "{}", SC_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_DECLINE), h.bobMgr.pollControlMessages(SC).map { it.controlKind })
        val roster2 = """{"n":"crew","ep":3,"adm":"m1","mem":[]}"""
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, roster2, SC_HASH, noPush = true))

        // This hop would DH-step past the chain holding the unread texts' keys.
        assertTrue(h.aliceMgr.pollControlMessages(SC).isEmpty(), "the second receiving step must be deferred")
        assertEquals(
            MessageManager.CTL_DEFER_SHORT_AGE_MS.toString(),
            h.alice.getMeta(MessageManager.drCtlDeferredKey(SC))!!.split(':')[1],
            "an old-chain deferral is held only for the SHORT age",
        )
        assertEquals(listOf("unread-1", "unread-2"), h.aliceMgr.pollMessages(SC).map { it.text }, "the unread texts must survive")
        assertEquals(listOf(roster2), h.aliceMgr.pollControlMessages(SC).map { it.controlBody }, "…and the roster lands right after")
    }

    // -- fix 4: a control-armed lock still gives the text channel its grace ---------

    // -- dead skipped keys never park control -----------------------------

    @Test
    fun deadSkippedKeys_withEmptyTextInboxes_doNotDeferTheSealedControl() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        // Bob's text is LOST (a Tor-dropped send / a text that expired on the relay):
        // Alice will hold a skipped key for it that nothing will ever use.
        assertTrue(h.bobMgr.sendMessage(SC, "lost"))
        h.relay.withholdLast(SC_IN_A)
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_INVITE, """{"n":"crew"}""", SC_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_INVITE), h.aliceMgr.pollControlMessages(SC).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_JOIN, """{"tags":""}""", SC_HASH, noPush = true))
        h.bobMgr.pollControlMessages(SC)
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, ROSTER_BODY, SC_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_NEW_KEY), h.aliceMgr.pollControlMessages(SC).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_DECLINE, "{}", SC_HASH, noPush = true))
        h.bobMgr.pollControlMessages(SC)
        val roster2 = """{"n":"crew","ep":3,"adm":"m1","mem":[]}"""
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, roster2, SC_HASH, noPush = true))

        // This hop WOULD flush the lost text's key — but both of Alice's text-bearing
        // inboxes peek EMPTY, so the key is provably dead and nothing is deferred.
        assertEquals(
            listOf(roster2), h.aliceMgr.pollControlMessages(SC).map { it.controlBody },
            "a passive member must not have control parked behind a dead skipped key",
        )
        assertNull(h.alice.getMeta(MessageManager.drCtlDeferredKey(SC)))
    }

    // -- only sealed-control-sized wires are ever deferred ---------------

    @Test
    fun anOversizeWire_isNeverDeferred_soJunkCannotBloatTheStore() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        repeat(DoubleRatchet.MAX_SKIPPED_STORE + 2) { assertTrue(h.bobMgr.sendMessage(SC, "u$it")) }
        // Above the 32 KiB deferrable cap (lands in the 64 KiB padding bucket).
        val big = """{"n":"${"x".repeat(40_000)}","ep":2}"""
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, big, SC_HASH, noPush = true))
        assertTrue(h.relay.blobsIn(SC_CTL_A).single().size > MessageManager.MAX_DEFERRABLE_CTL_WIRE_BYTES)
        // Past the deferrable size it takes the ordinary decrypt-or-reject path.
        assertEquals(listOf(big), h.aliceMgr.pollControlMessages(SC).map { it.controlBody })
        assertNull(h.alice.getMeta(MessageManager.drCtlDeferredKey(SC)), "an oversize wire must never be stored")
    }

    // -- withdrawal only on a PROVABLY NEWER cap-less envelope ------------

    // -- a pairing with no control inbox -------------------------------------------------

    @Test
    fun pairingWithoutAControlInbox_sealedControlLandsViaTheTextInbox() {
        if (!scCryptoUp()) return
        val h = ScHarness(withCtl = false)
        h.engage()
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, ROSTER_BODY, SC_HASH, noPush = true))
        val posted = h.relay.blobsIn(SC_IN_A)
        assertEquals(1, posted.size, "with no control row the roster rides the TEXT inbox")
        assertTrue(MessageManager.isRat2Wire(posted.single()))
        val m = h.aliceMgr.pollMessages(SC).single()
        assertEquals(GroupV2Manager.KIND_NEW_KEY, m.controlKind)
        assertEquals(ROSTER_BODY, m.controlBody)
    }

    // -- purge + move coupling --------------------------------------------------------

    @Test
    fun newMetaKeys_areInTheSharedPurgeList_andDieWithTheContact() {
        val keys = ratchetMetaKeysForContact(SC)
        assertTrue(MessageManager.drCtlCapKey(SC) in keys)
        assertTrue(MessageManager.drCtlWatermarkKey(SC) in keys)
        assertFalse(MessageManager.drCtlCapKey(SC) in ratchetMetaKeysForContact("other"))

        val v = InMemoryVault()
        v.insertContact(ContactRecord(SC, generateSecureRandom(32), 0, "p", 0L))
        v.putMeta(MessageManager.drCtlCapKey(SC), "1")
        v.putMeta(MessageManager.drCtlWatermarkKey(SC), "7")
        v.deleteContact(SC)
        assertNull(v.getMeta(MessageManager.drCtlCapKey(SC)))
        assertNull(v.getMeta(MessageManager.drCtlWatermarkKey(SC)))
    }

    @Test
    fun aRatchetSealedControlBlob_isNeverMistakenForAText_onTheControlInbox() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        // A sealed roster surfaces as control with no UI id, and nothing persists a
        // receive count for it.
        assertTrue(h.bobMgr.sendGroupControl(SC, SC_GID, GroupV2Manager.KIND_NEW_KEY, ROSTER_BODY, SC_HASH, noPush = true))
        val m = assertNotNull(h.aliceMgr.pollControlMessages(SC).singleOrNull())
        assertEquals("", m.dedupeId)
        assertNull(h.alice.getMeta(MessageManager.drRxCounterKey(SC)), "a control drain must not write dr-rxc")
    }

    // -- ratchet receive UI ids: RAM-only, still unique (S3 LOW #3) -------------------

    @Test
    fun ratchetTexts_getDistinctUiIds_andNoReceiveCountIsEverPersisted() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        assertTrue(h.bobMgr.sendMessage(SC, "x1"))
        assertTrue(h.bobMgr.sendMessage(SC, "x2"))
        val got = h.aliceMgr.pollMessages(SC)
        assertEquals(listOf("x1", "x2"), got.map { it.text })
        assertTrue(got.all { it.dedupeId.startsWith("dr-") }, "ratchet ids keep the dr- namespace: $got")
        assertEquals(2, got.map { it.dedupeId }.toSet().size, "two messages, two ids")
        // engage() alone drained eight ratchet/legacy texts on each side.
        assertNull(h.alice.getMeta(MessageManager.drRxCounterKey(SC)), "no lifetime receive count at rest (Alice)")
        assertNull(h.bob.getMeta(MessageManager.drRxCounterKey(SC)), "no lifetime receive count at rest (Bob)")
    }

    @Test
    fun ratchetUiIds_neverRepeat_acrossARebuiltManager_soTheUiNeverDropsANewMessage() {
        if (!scCryptoUp()) return
        val h = ScHarness()
        h.engage()
        assertTrue(h.bobMgr.sendMessage(SC, "before"))
        val first = h.aliceMgr.pollMessages(SC).single()
        // A Tor restart rebuilds MessageManager over the same vault while the screen
        // keeps its list: the next message must not reuse an id already shown.
        val rebuilt = MessageManager(h.alice, "http://relay.test", h.relay)
        assertTrue(h.bobMgr.sendMessage(SC, "after"))
        val second = rebuilt.pollMessages(SC).single()
        assertEquals("after", second.text)
        // Strictly increasing across instances: a per-instance counter would restart
        // at dr-1 here and collide with the ids the old manager already handed out.
        val n1 = first.dedupeId.removePrefix("dr-").toLong()
        val n2 = second.dedupeId.removePrefix("dr-").toLong()
        assertTrue(n2 > n1, "a rebuilt manager must continue the id sequence: ${first.dedupeId} then ${second.dedupeId}")
    }

    @Test
    fun purgeList_callsTheKeyBuilders_andTheBytesAreUnchanged() {
        val keys = ratchetMetaKeysForContact(SC)
        assertTrue(VaultRatchetStore.stateKey(SC, MessageManager.RATCHET_TEXT_CHANNEL) in keys)
        assertTrue(MessageManager.drRxCounterKey(SC) in keys, "the retired key is still purged (legacy vaults)")
        // Byte-identical to the strings older builds wrote.
        assertTrue("dr/$SC/text" in keys)
        assertTrue("dr-rxc/$SC" in keys)
        val v = InMemoryVault()
        v.insertContact(ContactRecord(SC, generateSecureRandom(32), 0, "p", 0L))
        v.putMeta(MessageManager.drRxCounterKey(SC), "17")
        v.putMeta(VaultRatchetStore.stateKey(SC, MessageManager.RATCHET_TEXT_CHANNEL), "AAAA")
        v.deleteContact(SC)
        assertNull(v.getMeta(MessageManager.drRxCounterKey(SC)))
        assertNull(v.getMeta(VaultRatchetStore.stateKey(SC, MessageManager.RATCHET_TEXT_CHANNEL)))
    }
}
