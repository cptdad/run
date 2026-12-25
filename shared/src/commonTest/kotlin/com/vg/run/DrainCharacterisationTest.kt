package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Characterisation of the drain (`finishDrainCoreHoldingSecret`): what each phase
// does TODAY, pinned through the one observable a split can silently break — the
// per-blob outcome as it reaches `POST /ack` (acked = ACCEPTED / REJECTED /
// DEFERRED; absent = NOT_PROCESSED, re-delivered after the lease) — plus the
// counters, latches and the deferral store the phase writes.
//
// Every crypto test opens with `if (!legacyEnvelopeCryptoUp()) return` (the iOS
// simulator test run has no AES bridge).
// ---------------------------------------------------------------------------

private val DC_MAIN = "DCmainIN".padEnd(32, 'n')
private val DC_CTL = "DCctlIN".padEnd(32, 'n')
private val DC_OUT = "DCmainOUT".padEnd(32, 't')
private val DC_CAP = "C".repeat(43)
private val DC_GID = "Q".repeat(32)

private var dcSeq = 0

// Receiver of one pairing over a [LeasingRelay]: inbound MAIN + CTL rows, and
// (unless [withOutbound] is false) our outbound TEXT row. A fresh contact id per
// instance, because the uncommitted-legacy registry is process-wide.
private class Rx(ctlInboxId: String = DC_CTL, withOutbound: Boolean = true) {
    val cid = "dc-${++dcSeq}"
    val secret = generateSecureRandom(32)
    val vault = InMemoryVault()
    val relay = LeasingRelay()
    val mgr = MessageManager(vault, "http://relay.test", relay).syncAcks()
    val epoch = legacyEpochFor(secret)

    init {
        vault.insertContact(ContactRecord(cid, secret, 0, "A", 0L))
        vault.insertInboxId(InboxIdRecord(DC_MAIN, cid, 1L, Long.MAX_VALUE, "inbound", DC_CAP))
        vault.insertInboxId(InboxIdRecord(ctlInboxId, cid, 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, DC_CAP))
        if (withOutbound) vault.insertInboxId(InboxIdRecord(DC_OUT, cid, 1L, Long.MAX_VALUE, "outbound", DC_CAP))
    }

    // A legacy envelope; [ch] / [di] null = the field is absent.
    fun env(
        c: Long,
        text: String = "x",
        ch: String? = MessageManager.CHANNEL_TAG_MAIN,
        di: String? = DC_MAIN,
        extra: String = "",
        epochTag: String = epoch,
    ): String {
        val chField = ch?.let { ""","ch":"$it"""" } ?: ""
        val diField = di?.let { ""","di":"$it"""" } ?: ""
        return """{"e":"$epochTag","c":$c,"t":0$chField$diField$extra,"m":"$text"}"""
    }

    fun deliver(inboxId: String, envelopeJson: String): String =
        relay.deliver(inboxId, sealLegacyEnvelopeBytes(secret, envelopeJson))

    fun contact(): ContactRecord = vault.getContact(cid)!!
}

// The delete ids of every `POST /ack` a [FakeRelayHttp] saw, in order.
private fun FakeRelayHttp.ackDeletes(): List<String> =
    requestsOf("POST").filter { it.url.endsWith("/ack") }.flatMap { r ->
        parseObjectArrayField(r.body.decodeToString(), "items", 64)!!.flatMap { parseStringArrayField(it, "delete")!! }
    }

private fun FakeRelayHttp.ackPostCount(): Int = requestsOf("POST").count { it.url.endsWith("/ack") }

// A receiver over a plain [FakeRelayHttp] (scripted answers), MAIN inbound only.
private class ScriptedRx(onGet: (FakeRelayHttp.Request) -> HttpResult) {
    val cid = "dcs-${++dcSeq}"
    val secret = generateSecureRandom(32)
    val vault = InMemoryVault()
    val relay = FakeRelayHttp(onGet = onGet, onPost = { HttpResult(200, """{"v":1,"results":[]}""", true) })
    val mgr = MessageManager(vault, "http://relay.test", relay).syncAcks()

    init {
        vault.insertContact(ContactRecord(cid, secret, 0, "A", 0L))
        vault.insertInboxId(InboxIdRecord(DC_MAIN, cid, 1L, Long.MAX_VALUE, "inbound", DC_CAP))
    }

    /** The peer's side of a settled RAT2 pairing, made on first use. */
    val peer: DoubleRatchet by lazy { Rat2Births.makeReady(vault, cid) }

    /** A ratchet CONTENT wire carrying [text], base64 as the relay serves it. */
    fun rat2Text(text: String): String {
        val headerBytes = Rat2Padding.headerBytesFor(peer.rat2Status()!!)
        val payload = Rat2Padding.payloadFor(Rat2MessageClass.CONTENT, """{"t":0,"m":"$text"}""", headerBytes)!!
        return encodeBase64((peer.encryptRat2(Rat2MessageClass.CONTENT, payload) as Rat2EncryptResult.Sealed).message.encodeWire())
    }
}

class DrainCharacterisationTest {

    // --- Phase A: status and parse ------------------------------------------

    // A1: a non-2xx (or a 2xx with no body / an unparseable one) yields nothing, acks
    // nothing and writes no baseline.
    @Test
    fun nonSuccessAnswers_returnEmpty_ackNothing_andWriteNoBaseline() {
        val answers = listOf(
            HttpResult(404, """{"error":"request rejected"}""", false),
            HttpResult(429, "", false),
            HttpResult(500, "", false),
            HttpResult(200, null, true),
            HttpResult(200, """{"blobs":"x"}""", true),
        )
        for (answer in answers) {
            val rx = ScriptedRx { answer }
            assertTrue(rx.mgr.pollMessages(rx.cid).isEmpty(), "code ${answer.code}")
            assertEquals(0, rx.relay.ackPostCount(), "code ${answer.code}: nothing to ack")
            assertEquals(0L, rx.vault.getContact(rx.cid)!!.inboundCounter, "code ${answer.code}")
        }
    }

    // A1: 429, 500 and a body-less 200 neither break nor extend the 404 streak — they
    // return before the health bookkeeping.
    @Test
    fun transientAnswers_doNotResetThe404Streak() {
        var answer = HttpResult(404, "", false)
        val rx = ScriptedRx { answer }
        var clock = 0L
        rx.mgr.relayLostClockMs = { clock }
        repeat(rx.mgr.RELAY_LOST_404_STREAK - 1) { rx.mgr.pollMessages(rx.cid) }
        for (a in listOf(HttpResult(429, "", false), HttpResult(500, "", false), HttpResult(200, null, true))) {
            answer = a
            rx.mgr.pollMessages(rx.cid)
        }
        answer = HttpResult(404, "", false)
        clock = rx.mgr.RELAY_LOST_MIN_WINDOW_MS
        rx.mgr.pollMessages(rx.cid)
        assertTrue(rx.cid in rx.mgr.relayLostContacts(), "the streak survived the transient answers")
    }

    // A1b: an UNPARSEABLE 2xx still proves the inbox alive — the health bookkeeping
    // runs before the parse — so it clears the 404 streak and re-stamps the row.
    @Test
    fun unparseable2xx_clearsThe404Streak_andRestampsTheInboxLease() {
        var answer = HttpResult(404, "", false)
        val rx = ScriptedRx { answer }
        rx.vault.insertInboxId(InboxIdRecord(DC_MAIN, rx.cid, 1L, 1L, "inbound", DC_CAP))
        var clock = 0L
        rx.mgr.relayLostClockMs = { clock }
        repeat(rx.mgr.RELAY_LOST_404_STREAK - 1) { rx.mgr.pollMessages(rx.cid) }
        assertEquals(1L, rx.vault.getInboxIdForContact(rx.cid, "inbound")!!.expiresAt, "a 404 never re-stamps")
        answer = HttpResult(200, """{"blobs":"x"}""", true)
        assertTrue(rx.mgr.pollMessages(rx.cid).isEmpty())
        assertTrue(rx.vault.getInboxIdForContact(rx.cid, "inbound")!!.expiresAt > 1L, "the 2xx re-stamped the lease")
        answer = HttpResult(404, "", false)
        clock = rx.mgr.RELAY_LOST_MIN_WINDOW_MS
        repeat(rx.mgr.RELAY_LOST_404_STREAK - 1) { rx.mgr.pollMessages(rx.cid) }
        assertFalse(rx.cid in rx.mgr.relayLostContacts(), "the unparseable 2xx restarted the streak")
    }

    // --- Phase B: split + receive lock + legacy hold ------------------------

    // B1: a blob that is not base64 is REJECTED (acked) and the poll goes on.
    @Test
    fun malformedBase64Blob_isRejectedAndAcked_theNextBlobStillLands() {
        if (!(legacyEnvelopeCryptoUp() && x25519Up() && mlKemUp())) return
        val idBad = "i1".padEnd(22, 'q')
        val idGood = "i2".padEnd(22, 'q')
        val token = "t".repeat(22)
        var body = ""
        val rx = ScriptedRx { HttpResult(200, body, true) }
        val good = rx.rat2Text("ok")
        body = """{"blobs":["!!notb64!!","$good"],"ids":["$idBad","$idGood"],"token":"$token"}"""
        assertEquals(listOf("ok"), rx.mgr.pollMessages(rx.cid).map { it.text })
        assertEquals(setOf(idBad, idGood), rx.relay.ackDeletes().toSet())
    }

    // B2: once the text lock is armed (no grace owed), a static-key text is REJECTED —
    // acked, nothing surfaced, the baseline untouched.
    @Test
    fun recvLocked_legacyText_isRejectedAcked_andTheCounterUntouched() {
        if (!legacyEnvelopeCryptoUp()) return
        val h = LaHarness()
        val base = h.textBaseline()
        val forged = sealLegacyEnvelopeBytes(
            h.secret,
            """{"e":"${legacyEpochFor(h.secret)}","c":${base + 1},"t":0,"ch":"m","di":"$LA_IN_A","m":"forged"}""",
        )
        val id = h.relay.deliver(LA_IN_A, forged)
        assertTrue(h.aliceMgr.pollMessages(LA).isEmpty())
        assertTrue(id in h.relay.ackedIds(LA_IN_A), "a receive-lock drop is a final refusal: acked")
        assertEquals(base, h.textBaseline())
    }

    // B3: a PERSISTING drain over a channel whose legacy advance a screen holds
    // uncommitted leaves its own legacy blobs NOT_PROCESSED (released at once by the
    // empty ack, never deleted); they land after the screen commits.
    @Test
    fun legacyHeldByAnUncommittedScreenDrain_isNotProcessedByAPersistingDrain() {
        if (!legacyEnvelopeCryptoUp()) return
        val h = LaHarness()
        assertTrue(h.bobMgr.sendMessage(LA, "L1"))
        val pd = h.aliceMgr.pollMessagesPending(LA)
        assertEquals(listOf("L1"), pd.messages.map { it.text })
        assertTrue(h.bobMgr.sendMessage(LA, "L2"))
        val l2 = h.relay.idsOf(LA_IN_A).last()
        assertTrue(h.aliceMgr.pollMessages(LA).isEmpty(), "held behind the uncommitted screen drain")
        assertFalse(l2 in h.relay.ackedIds(LA_IN_A), "a held legacy blob is never deleted")
        pd.commit()
        assertEquals(listOf("L2"), h.aliceMgr.pollMessages(LA).map { it.text })
        assertEquals(0, h.relay.total(LA_IN_A))
    }

    // --- Phase C + the missing-text-row rule (B1 of the review) ---------------

    // The contact was DELETED while the drain was in flight: its ratchet wires are
    // REJECTED and acked (nothing will ever drain this inbox again), and nothing about
    // the contact is resurrected — no row, no dr-rxseen.
    @Test
    fun ratchetWires_ofAContactDeletedMidDrain_resurrectNothing() {
        if (!legacyEnvelopeCryptoUp()) return
        val h = LaHarness()
        assertTrue(h.bobMgr.sendMessage(LA, "too late"))
        val id = h.relay.idsOf(LA_IN_A).single()
        h.relay.beforeGet = { url -> if ("/inbox/$LA_IN_A?" in url) h.alice.deleteContact(LA) }
        assertTrue(h.aliceMgr.pollMessages(LA).isEmpty())
        h.relay.beforeGet = null
        // 3.0: the state went with the contact, so the wire is not processed (an absent
        // state decides nothing); the relay inbox goes with the contact too.
        assertTrue(id !in h.relay.ackedIds(LA_IN_A), "nothing decided on an absent state")
        assertNull(h.alice.getMeta(VaultRatchetStore.stateKey(LA, MessageManager.RATCHET_TEXT_CHANNEL)), "no state written back")
        assertNull(h.alice.getContact(LA), "the contact row is not resurrected")
        assertNull(h.alice.getMeta(MessageManager.drRxSeenKey(LA)), "no dr-rxseen for a deleted contact")
    }

    // C1: stored deferrals the batch did not process are RE-STORED with their original
    // stamps and hold ages (here: none can be processed, the text row is missing), so
    // the store reads back byte-identical.
    @Test
    fun storedDeferrals_notProcessed_areReStoredWithTheirOriginalStamps() {
        val rx = Rx(withOutbound = false)
        val now = currentTimeMillis()
        val raw = (0 until 9).joinToString(",") { i ->
            "${now - 1000 + i}:${MessageManager.CTL_DEFER_SHORT_AGE_MS}:${encodeBase64(generateSecureRandom(80))}"
        }
        rx.vault.putMeta(MessageManager.drCtlDeferredKey(rx.cid), raw)
        assertTrue(rx.mgr.pollControlMessages(rx.cid).isEmpty())
        assertEquals(raw, rx.vault.getMeta(MessageManager.drCtlDeferredKey(rx.cid)), "kept as stored, stamps included")
    }

    // C2 (BACKLOG): a sealed control wire drained ahead of a > 128-text backlog is
    // DEFERRED — acked (the vault copy is the one retried) and stored with the 24 h
    // hold, because unread texts are positively waiting.
    @Test
    fun backlogDeferral_isAcked_andStoredWithTheLongHold() {
        if (!legacyEnvelopeCryptoUp()) return
        val h = LaHarness()
        repeat(DoubleRatchet.MAX_SKIPPED_STORE + 2) { assertTrue(h.bobMgr.sendMessage(LA, "u$it")) }
        assertTrue(h.bobMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_NEW_KEY, LA_ROSTER, LA_HASH, noPush = true))
        val rosterId = h.relay.idsOf(LA_CTL_A).single()
        assertTrue(MessageManager.isRat2Wire(h.relay.blobsOf(LA_CTL_A).single()), "precondition: the roster is sealed")
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty(), "deferred, not decrypted")
        assertTrue(rosterId in h.relay.ackedIds(LA_CTL_A), "a DEFERRED wire is acked")
        assertEquals(0, h.relay.total(LA_CTL_A))
        val stored = assertNotNull(h.alice.getMeta(MessageManager.drCtlDeferredKey(LA)))
        assertEquals(MessageManager.CTL_DEFER_MAX_AGE_MS.toString(), stored.split(':')[1])
    }

    // C2 (OLD_CHAIN): a control-only hop that would DH-step past the chain holding two
    // unread texts is DEFERRED with the SHORT hold, and acked.
    @Test
    fun oldChainDeferral_isAcked_andStoredWithTheShortHold() {
        if (!legacyEnvelopeCryptoUp()) return
        val h = LaHarness()
        assertTrue(h.bobMgr.sendMessage(LA, "unread-1"))
        assertTrue(h.bobMgr.sendMessage(LA, "unread-2"))
        assertTrue(h.bobMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_INVITE, """{"n":"crew"}""", LA_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_INVITE), h.aliceMgr.pollControlMessages(LA).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_JOIN, """{"tags":""}""", LA_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_JOIN), h.bobMgr.pollControlMessages(LA).map { it.controlKind })
        assertTrue(h.bobMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_NEW_KEY, LA_ROSTER, LA_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_NEW_KEY), h.aliceMgr.pollControlMessages(LA).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_DECLINE, "{}", LA_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_DECLINE), h.bobMgr.pollControlMessages(LA).map { it.controlKind })
        val roster2 = """{"n":"crew","ep":3,"adm":"m1","mem":[]}"""
        assertTrue(h.bobMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_NEW_KEY, roster2, LA_HASH, noPush = true))
        val roster2Id = h.relay.idsOf(LA_CTL_A).last()
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty(), "the second receiving step is deferred")
        assertTrue(roster2Id in h.relay.ackedIds(LA_CTL_A), "a DEFERRED wire is acked")
        assertEquals(
            MessageManager.CTL_DEFER_SHORT_AGE_MS.toString(),
            h.alice.getMeta(MessageManager.drCtlDeferredKey(LA))!!.split(':')[1],
        )
        assertEquals(listOf("unread-1", "unread-2"), h.aliceMgr.pollMessages(LA).map { it.text })
    }

    // C3: with both text-bearing inboxes peeking EMPTY the skipped key is dead, so the
    // would-be deferral is decrypted at once (the late decrypt): surfaced, ACCEPTED,
    // acked, and nothing is stored.
    @Test
    fun deadSkippedKeys_lateDecrypt_isAcceptedAndAcked_andNothingIsStored() {
        if (!legacyEnvelopeCryptoUp()) return
        val h = LaHarness()
        assertTrue(h.bobMgr.sendMessage(LA, "lost"))
        h.relay.withhold(LA_IN_A, h.relay.idsOf(LA_IN_A).single())
        assertTrue(h.bobMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_INVITE, """{"n":"crew"}""", LA_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_INVITE), h.aliceMgr.pollControlMessages(LA).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_JOIN, """{"tags":""}""", LA_HASH, noPush = true))
        h.bobMgr.pollControlMessages(LA)
        assertTrue(h.bobMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_NEW_KEY, LA_ROSTER, LA_HASH, noPush = true))
        assertEquals(listOf(GroupV2Manager.KIND_NEW_KEY), h.aliceMgr.pollControlMessages(LA).map { it.controlKind })
        assertTrue(h.aliceMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_DECLINE, "{}", LA_HASH, noPush = true))
        h.bobMgr.pollControlMessages(LA)
        val roster2 = """{"n":"crew","ep":3,"adm":"m1","mem":[]}"""
        assertTrue(h.bobMgr.sendGroupControl(LA, LA_GID, GroupV2Manager.KIND_NEW_KEY, roster2, LA_HASH, noPush = true))
        val roster2Id = h.relay.idsOf(LA_CTL_A).last()
        assertEquals(listOf(roster2), h.aliceMgr.pollControlMessages(LA).map { it.controlBody })
        assertTrue(roster2Id in h.relay.ackedIds(LA_CTL_A), "the late-decrypted wire is ACCEPTED: acked")
        assertNull(h.alice.getMeta(MessageManager.drCtlDeferredKey(LA)))
    }

    // C4 (rule 3): while a screen holds an uncommitted advance of the text ratchet, a
    // control drain neither loads nor rewrites the deferral store — byte-identical —
    // and leaves the text path's retry request in place; its fresh ratchet wire is
    // NOT_PROCESSED (not acked).
    @Test
    fun rule3ControlDrain_leavesTheDeferralStoreByteIdentical_andTheRetryRequestPending() {
        if (!legacyEnvelopeCryptoUp()) return
        val h = LaHarness()
        val raw = "${currentTimeMillis()}:${MessageManager.CTL_DEFER_SHORT_AGE_MS}:${encodeBase64(generateSecureRandom(80))}"
        h.alice.putMeta(MessageManager.drCtlDeferredKey(LA), raw)
        assertTrue(h.bobMgr.sendMessage(LA, "t1"))
        val pd = h.aliceMgr.pollMessagesPending(LA)
        assertEquals(listOf("t1"), pd.messages.map { it.text })
        assertTrue(h.aliceMgr.sealedControlDrainDue(LA), "precondition: the text drain asked for a retry")
        assertTrue(h.bobMgr.sendDirectControl(LA, MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, "{}"))
        val ctlId = h.relay.idsOf(LA_CTL_A).single()
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertEquals(raw, h.alice.getMeta(MessageManager.drCtlDeferredKey(LA)), "not even loaded")
        assertTrue(h.aliceMgr.sealedControlDrainDue(LA), "the retry request is not consumed")
        assertFalse(ctlId in h.relay.ackedIds(LA_CTL_A), "the fresh wire is NOT_PROCESSED")
        pd.commit()
    }

    // --- Phase F: the sorted apply ------------------------------------------------

    // --- Phase E: the legacy first pass ---------------------------------------

    private enum class Ch { MAIN, CTL }

    private class DropRow(
        val name: String,
        val ch: Ch,
        val ctlInboxId: String = DC_CTL,
        val setup: (Rx) -> Unit = {},
        val blob: (Rx) -> ByteArray,
    )

    private fun counterOf(rx: Rx, ch: Ch): Long = rx.contact().let {
        when (ch) { Ch.MAIN -> it.inboundCounter; Ch.CTL -> it.inboundCtlCounter }
    }

    private fun inboxOf(ch: Ch, ctlInboxId: String) = when (ch) { Ch.MAIN -> DC_MAIN; Ch.CTL -> ctlInboxId }

    private fun poll(rx: Rx, ch: Ch): List<ReceivedMessage> = when (ch) {
        Ch.MAIN -> rx.mgr.pollMessages(rx.cid)
        Ch.CTL -> rx.mgr.pollControlMessages(rx.cid)
    }

    private fun sealUnpadded(secret: ByteArray, json: String): ByteArray {
        val key = sha256(secret)
        return aesGcmEncrypt(json.encodeToByteArray(), key, sha256(key + "message-aead".encodeToByteArray()))
    }

    // E1: every drop class of the first pass is a final refusal — acked, nothing
    // surfaced, the channel's counter untouched.
    @Test
    fun legacyFirstPass_everyDropClass_isRejectedAcked_andAdvancesNothing() {
        if (!legacyEnvelopeCryptoUp()) return
        val ref = ""","k":"ref-offer","b":"{}""""
        val rows = listOf(
            DropRow("too short", Ch.MAIN) { generateSecureRandom(27) },
            DropRow("other secret", Ch.MAIN) { sealLegacyEnvelopeBytes(generateSecureRandom(32), it.env(1)) },
            DropRow("not padded", Ch.MAIN) { sealUnpadded(it.secret, it.env(1)) },
            DropRow("no counter / epoch", Ch.MAIN) { sealLegacyEnvelopeBytes(it.secret, """{"t":0,"m":"x"}""") },
            DropRow("stale epoch", Ch.MAIN) { sealLegacyEnvelopeBytes(it.secret, it.env(1, epochTag = "000000000000")) },
            DropRow("main-tagged on the control inbox", Ch.CTL, ctlInboxId = DC_MAIN) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, ch = "m", di = DC_MAIN, extra = ref))
            },
            DropRow("untagged from a tagging peer", Ch.MAIN,
                setup = { it.vault.putMeta(MessageManager.channelTagSeenKey(it.cid), "1") }) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, ch = null))
            },
            DropRow("di is our outbound", Ch.MAIN) { sealLegacyEnvelopeBytes(it.secret, it.env(1, di = DC_OUT)) },
            DropRow("di-less from a binding peer", Ch.MAIN,
                setup = { it.vault.putMeta(MessageManager.inboxBoundSeenKey(it.cid), "1") }) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, di = null))
            },
            DropRow("malformed group id", Ch.MAIN) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, extra = ""","g":"bad id","h":"h""""))
            },
            DropRow("17-char control kind", Ch.CTL) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, ch = "c", di = DC_CTL,
                    extra = ""","g":"$DC_GID","h":"h","k":"abcdefghijklmnopq","b":"{}""""))
            },
            DropRow("unknown direct control", Ch.MAIN) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, extra = ""","k":"zzz","b":"{}""""))
            },
            DropRow("bare text on the control inbox", Ch.CTL) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, ch = "c", di = DC_CTL))
            },
            DropRow("group-tagged bare text on the control inbox", Ch.CTL) {
                sealLegacyEnvelopeBytes(it.secret, it.env(1, ch = "c", di = DC_CTL, extra = ""","g":"$DC_GID","h":"h""""))
            },
        )
        for (row in rows) {
            val rx = Rx(ctlInboxId = row.ctlInboxId)
            row.setup(rx)
            val inbox = inboxOf(row.ch, row.ctlInboxId)
            val id = rx.relay.deliver(inbox, row.blob(rx))
            assertTrue(poll(rx, row.ch).isEmpty(), "${row.name}: nothing surfaced")
            assertTrue(id in rx.relay.ackedIds(inbox), "${row.name}: a drop is acked")
            assertEquals(0L, counterOf(rx, row.ch), "${row.name}: the counter does not move")
        }
    }

    // --- Phase G: persist + outcome ---------------------------------------------

}
