package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The wiring of the RAT2 ratchet (build spec 3.0, stage 2): a QR pairing made by 3.0 is born
 * on RAT2 and all of its traffic runs on it. Two in-memory phones, the real pairing session
 * and the real message manager over a fake leasing relay.
 */
class Rat2WiringTest {
    private fun up() = aeadUp() && x25519Up() && mlKemUp()
    private val cid = V3Messaging.CID
    private val R = V3Messaging.READ_CAP
    private val W = V3Messaging.WRITE_CAP

    /** The rate limit's clock; moved forward by the drive loops as the app's later retries would be. */
    private var clockMs = 1_000_000L

    private enum class Fault { LOST, DUPLICATED, REORDERED }

    /**
     * A leasing relay that records every inbox post and can lose, duplicate or hold back
     * (deliver after the next one) the RAT2 post number [faultAt] to a CONTROL inbox: the
     * handshake messages (announces and key messages) go there, content goes to the text
     * inboxes (a lost content message is lost; the handshake must survive any loss).
     */
    private class FaultyRelay(val inner: LeasingRelay = LeasingRelay()) : RelayHttp by inner {
        val posted = mutableListOf<ByteArray>()
        val rat2Posts = mutableListOf<ByteArray>()
        val rat2Inboxes = mutableListOf<String>()
        private var ctlPosts = 0
        var faultAt = -1
        var fault = Fault.LOST
        /** Called with the inbox and the wire of every RAT2 post BEFORE the relay takes it. */
        var onRat2Post: ((String, ByteArray) -> Unit)? = null
        private var held: Pair<String, ByteArray>? = null

        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            if (!url.contains("/inbox/") || url.endsWith("/ack")) return inner.post(url, body, contentType, headers, timeoutSeconds)
            posted.add(body.copyOf())
            if (!MessageManager.isRat2Wire(body)) return inner.post(url, body, contentType, headers, timeoutSeconds)
            val inbox = url.substringAfter("/inbox/").substringBefore("/").substringBefore("?")
            rat2Posts.add(body.copyOf())
            rat2Inboxes.add(inbox)
            onRat2Post?.invoke(inbox, body)
            val i = if (inbox == V3Messaging.CTL_A || inbox == V3Messaging.CTL_B) ctlPosts++ else -1
            if (i < 0 || i != faultAt) {
                val r = inner.post(url, body, contentType, headers, timeoutSeconds)
                flushHeld()
                return r
            }
            when (fault) {
                Fault.LOST -> Unit
                Fault.DUPLICATED -> { inner.deliver(inbox, body); inner.deliver(inbox, body) }
                Fault.REORDERED -> held = inbox to body.copyOf()
            }
            return HttpResult(200, "{}", true)
        }

        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean): HttpResult =
            post(url, body, contentType, headers, timeoutSeconds)

        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean, cancelOnNewCircuit: Boolean): HttpResult =
            post(url, body, contentType, headers, timeoutSeconds)

        fun ctlPostCount(): Int = ctlPosts

        fun flushHeld() {
            held?.let { inner.deliver(it.first, it.second) }
            held = null
        }
    }

    private inner class Phone(relay: RelayHttp, val inId: String, val ctlId: String) {
        val vault = V3TestVault()
        val session = PairingSession.start()
        val mm = MessageManager(vault, "http://relay.test", relay).syncAcks().also { it.rat2NowMs = { clockMs } }
        val got = mutableListOf<String>()

        fun full(): String = session.fullCode(inId, W, ctlId, W)!!

        fun saveFrom(code: String, requireFull: Boolean): PairingSaveOutcome {
            val scan = assertNotNull(session.parsePeerCode(code, inId, requireFull), "the peer's code must parse")
            return session.save(vault, cid, scan, inId, R, ctlId, R, alias = "peer")
        }

        /** What the app does on a wake or a screen refresh: drain the control inbox, then the text inbox. */
        fun drain() {
            mm.pollControlMessages(cid)
            got += mm.pollMessages(cid).map { it.text }
        }

        fun stateBlob(): ByteArray =
            decodeBase64(vault.inner.meta.getValue(VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)))

        fun status(): Rat2Status = assertNotNull(DoubleRatchet.deserialize(stateBlob()).rat2Status(), "a RAT2 state")

        fun outbound(): String? = vault.getInboxIdForContact(cid, "outbound")?.inboxId
    }

    private enum class Form { TWO_SCAN_A_SCANS_FIRST, TWO_SCAN_B_SCANS_FIRST, BOTH_FULL }

    /** Pairs [a] and [b] through their QR codes the way the screens do. */
    private fun pair(a: Phone, b: Phone, form: Form) {
        when (form) {
            Form.BOTH_FULL -> {
                assertEquals(PairingSaveOutcome.SAVED_V3, a.saveFrom(b.full(), requireFull = true))
                assertEquals(PairingSaveOutcome.SAVED_V3, b.saveFrom(a.full(), requireFull = true))
            }
            else -> {
                val (scanner, shower) = if (form == Form.TWO_SCAN_A_SCANS_FIRST) a to b else b to a
                assertEquals(PairingSaveOutcome.SAVED_V3, scanner.saveFrom(shower.session.secretOnlyCode()!!, requireFull = false))
                assertEquals(PairingSaveOutcome.SAVED_V3, shower.saveFrom(scanner.full(), requireFull = true))
                // The show-first side announces its inboxes (the screens do this after the save).
                assertTrue(shower.mm.sendInboxAnnounce(cid, shower.inId, W, shower.ctlId, W), "the announce leaves")
            }
        }
        for (p in listOf(a, b)) {
            assertTrue(p.vault.getContact(cid)!!.ratchetBootstrapV3)
            assertEquals(DoubleRatchet.SER_VERSION_RAT2, p.stateBlob()[0], "born on RAT2")
            assertEquals(Rat2Birth.QR_PAIRING, p.status().birth)
        }
    }

    private fun world(relay: FaultyRelay = FaultyRelay()): Triple<FaultyRelay, Phone, Phone> =
        Triple(relay, Phone(relay, V3Messaging.IN_A, V3Messaging.CTL_A), Phone(relay, V3Messaging.IN_B, V3Messaging.CTL_B))

    /**
     * Each person writes once; the apps drain on their own and retry a send that did not
     * leave (the send loop, then the person's Retry later). Returns the round both texts
     * had arrived in; fails after [maxRounds].
     */
    private fun converse(x: Phone, y: Phone, relay: FaultyRelay, maxRounds: Int = 8, failHere: Boolean = true): Int {
        val xText = "from x"; val yText = "from y"
        var xSent = false; var ySent = false
        for (round in 1..maxRounds) {
            if (!xSent) xSent = x.mm.sendMessage(cid, xText)
            x.drain(); y.drain()
            if (!ySent) ySent = y.mm.sendMessage(cid, yText)
            y.drain(); x.drain()
            relay.flushHeld()
            relay.inner.expireLeases()
            clockMs += MessageManager.RAT2_READINESS_KEY_MIN_INTERVAL_MS
            if (xText in y.got && yText in x.got) {
                assertEquals(1, y.got.count { it == xText }, "delivered once")
                assertEquals(1, x.got.count { it == yText }, "delivered once")
                return round
            }
        }
        if (!failHere) return -1
        fail("the texts did not arrive in $maxRounds rounds")
    }

    /**
     * Both sending chains content-ready. [contentFlowed]: each side has also received content,
     * so its receiving chain is content-ready too (before that, a receiving chain may still be
     * the peer's last key-message chain: readiness is recorded per chain at its derivation).
     */
    private fun assertSettled(a: Phone, b: Phone, relay: FaultyRelay, contentFlowed: Boolean = true) {
        for (p in listOf(a, b)) {
            val s = p.status()
            assertTrue(s.sendChainContentReady, "the sending chain is content-ready")
            if (contentFlowed) assertTrue(s.recvChainContentReady, "the receiving chain is content-ready")
            assertFalse(s.pendingKeyMessage, "no key message owed")
            assertNull(p.vault.inner.meta[MessageManager.drLostKey(cid)], "never dr-lost")
            assertEquals(MessageManager.KEY_CONFIRMED, p.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
        }
        assertTrue(relay.posted.all { MessageManager.isRat2Wire(it) }, "nothing static and nothing RAT1")
        assertWireSizes(relay.rat2Posts)
    }

    /** Every RAT2 wire, key messages included, fills a power-of-two bucket from 4096 to 65 536. */
    private fun assertWireSizes(wires: List<ByteArray>) {
        for (w in wires) {
            val n = w.size
            val bucket = n >= Rat2Padding.MIN_WIRE_BYTES && n <= Rat2Padding.MAX_WIRE_BYTES && (n and (n - 1)) == 0
            assertTrue(bucket, "wire of $n bytes is not a bucket")
        }
    }

    // --- the handshake ----------------------------------------------------------------------

    @Test
    fun aQrPairing_textFlowsBothWays_withNoUserActionBeyondTheFirstSend_inEveryFormAndOrder() {
        if (!up()) return
        for (form in Form.entries) for (aFirst in listOf(true, false)) {
            val (relay, a, b) = world()
            pair(a, b, form)
            val rounds = if (aFirst) converse(a, b, relay) else converse(b, a, relay)
            // Round 1 may only start the key exchange (the first send is refused for readiness and
            // a key message goes instead); by round 3 both texts have arrived.
            assertTrue(rounds <= 3, "$form aFirst=$aFirst: took $rounds rounds")
            assertSettled(a, b, relay)
        }
    }

    @Test
    fun theHandshake_endsContentReady_onDrainsAlone_inAtMostAnAnnounceAndThreeKeyMessages_andThenGoesQuiet() {
        if (!up()) return
        for (form in Form.entries) {
            val (relay, a, b) = world()
            pair(a, b, form)
            repeat(4) { a.drain(); b.drain() }
            assertTrue(relay.rat2Posts.size <= 4 + (if (form == Form.BOTH_FULL) 0 else 1),
                "$form: ${relay.rat2Posts.size} handshake messages")
            val before = relay.rat2Posts.size
            repeat(3) { a.drain(); b.drain() }
            assertEquals(before, relay.rat2Posts.size, "$form: an idle content-ready pair sends nothing")
            // The first send on each side leaves at once.
            assertTrue(a.mm.sendMessage(cid, "a1")); b.drain()
            assertTrue(b.mm.sendMessage(cid, "b1")); a.drain()
            assertEquals(listOf("a1"), b.got); assertEquals(listOf("b1"), a.got)
            assertSettled(a, b, relay)
        }
    }

    @Test
    fun aLostDuplicatedOrReorderedHandshakeMessage_stillEndsInDeliveredText_neverDrLost() {
        if (!up()) return
        val problems = mutableListOf<String>()
        // How many RAT2 messages the undisturbed handshake + first texts take, per form.
        for (form in Form.entries) {
            val (r0, a0, b0) = world()
            pair(a0, b0, form)
            converse(a0, b0, r0)
            val total = r0.ctlPostCount()
            for (fault in Fault.entries) for (k in 0 until total) {
                val relay = FaultyRelay().also { it.fault = fault; it.faultAt = k }
                val (_, a, b) = world(relay)
                pair(a, b, form)
                val rounds = converse(a, b, relay, maxRounds = 10, failHere = false)
                val sizes = relay.rat2Posts.map { it.size }
                if (rounds < 0 || rounds > 6) problems += "$form $fault at $k (of $total): rounds=$rounds posts=$sizes"
                for (p in listOf(a, b)) assertNull(p.vault.inner.meta[MessageManager.drLostKey(cid)], "$form $fault at $k: dr-lost")
                assertWireSizes(relay.rat2Posts)
            }
        }
        assertTrue(problems.isEmpty(), problems.joinToString("\n"))
    }

    // --- a send before the channel is ready -------------------------------------------------

    @Test
    fun aContentSendBeforeReadiness_sendsAKeyMessageInstead_failsForTheRetry_andWritesNothing() {
        if (!up()) return
        for (aSends in listOf(true, false)) {
            val (relay, a, b) = world()
            pair(a, b, Form.BOTH_FULL)
            val (x, y) = if (aSends) a to b else b to a
            val canary = "canary-never-on-disk-7d1c"
            val metaBefore = x.vault.inner.meta.keys.toSet()
            assertFalse(x.status().sendChainContentReady, "precondition: not ready at birth")
            assertFalse(x.mm.sendMessage(cid, canary), "refused for readiness")
            assertEquals(y.ctlId, relay.rat2Inboxes.last(), "a key message went to the peer's control inbox instead")
            assertEquals(Rat2Padding.MIN_WIRE_BYTES, relay.rat2Posts.last().size, "padded like any other message")
            // A second refused send inside the rate limit sends no second key message.
            val posts = relay.rat2Posts.size
            assertFalse(x.mm.sendMessage(cid, canary))
            assertEquals(posts, relay.rat2Posts.size, "rate-limited")
            // Nothing of the text anywhere in the vault: no new key, no value holding it.
            for ((k, v) in x.vault.inner.meta) {
                assertFalse(v.contains(canary), "meta $k holds the text")
                val raw = try { decodeBase64(v) } catch (_: Exception) { null } ?: continue
                assertFalse(raw.decodeToString(throwOnInvalidSequence = false).contains(canary), "meta $k holds the text")
            }
            assertTrue((x.vault.inner.meta.keys - metaBefore).none { it.startsWith("pending") || it.startsWith("outbox") })
            // The app's retry after the peer's drains: the text arrives once.
            clockMs += MessageManager.RAT2_READINESS_KEY_MIN_INTERVAL_MS
            var sent = false
            for (i in 1..3) {
                y.drain(); x.drain()
                if (x.mm.sendMessage(cid, canary)) { sent = true; break }
            }
            assertTrue(sent, "the retry leaves once the channel is ready")
            y.drain()
            assertEquals(listOf(canary), y.got)
        }
    }

    // --- the announce -----------------------------------------------------------------------

    @Test
    fun theProvisionalAnnounce_neverReplacesAConfirmedAddress_andIsConfirmedOnceTheChainIsReady() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        assertEquals("1", a.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)], "the code's address is confirmed")
        val newIn = "N".repeat(32); val newCtl = "n".repeat(32)
        assertFalse(b.status().sendChainContentReady)
        assertTrue(b.mm.sendInboxAnnounce(cid, newIn, W, newCtl, W), "a provisional announce leaves")
        a.mm.pollControlMessages(cid)
        assertEquals(V3Messaging.IN_B, a.outbound(), "a provisional announce does not replace a confirmed address")
        // The apps' own drains: the handshake completes and the announce goes again on the ready chain.
        repeat(5) { a.mm.pollControlMessages(cid); b.mm.pollControlMessages(cid); b.mm.pollMessages(cid) }
        assertEquals(newIn, a.outbound(), "the announce from the ready chain is applied")
        assertEquals("1", a.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)])
        assertWireSizes(relay.rat2Posts)
    }

    @Test
    fun thePendingSide_takesTheProvisionalAnnounce_andMarksTheAddressConfirmedAfterTheSecond() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.TWO_SCAN_A_SCANS_FIRST)   // a scanned first: pending
        assertNull(a.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)])
        assertEquals("1", b.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)])
        a.mm.pollControlMessages(cid)
        assertEquals(V3Messaging.IN_B, a.outbound(), "no confirmed address yet: the provisional one is taken")
        assertNull(a.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)], "but not marked confirmed")
        repeat(4) { a.drain(); b.drain() }
        assertEquals("1", a.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)])
        assertEquals(V3Messaging.IN_B, a.outbound())
        assertSettled(a, b, relay, contentFlowed = false)
    }

    /**
     * A FAILED read of the confirmed-address marker counts as confirmed: a provisional
     * announce is not taken then (fails toward keeping the address), and the pairing still
     * completes once the read works again and the announce comes from a ready chain.
     */
    @Test
    fun aFailedReadOfTheConfirmedMarker_countsAsConfirmed_soAProvisionalAnnounceIsNotTaken() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.TWO_SCAN_A_SCANS_FIRST)   // a is pending: no marker, no outbound row
        a.vault.hookedKey = MessageManager.drAnnounceConfirmedKey(cid)
        a.vault.hook = { throw RuntimeException("read failed") }
        a.mm.pollControlMessages(cid)
        assertNull(a.outbound(), "a provisional announce is not taken on a failed read")
        a.vault.hook = null; a.vault.hookedKey = null
        converse(a, b, relay)
        assertEquals(V3Messaging.IN_B, a.outbound())
        assertEquals("1", a.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)])
    }

    /**
     * The iOS shape of the same failure: the plain read answers null (looks absent) and only
     * the checked read can tell it failed. The provisional announce must still be dropped.
     */
    @Test
    fun aFailedReadOfTheConfirmedMarker_thatLooksAbsent_stillCountsAsConfirmed() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.TWO_SCAN_A_SCANS_FIRST)   // a is pending: no marker, no outbound row
        a.vault.hookedKey = MessageManager.drAnnounceConfirmedKey(cid)
        a.vault.hook = { null }
        a.vault.hookedReadFailsWhenChecked = true
        a.mm.pollControlMessages(cid)
        assertNull(a.outbound(), "a provisional announce is not taken when the marker read failed")
        a.vault.hook = null; a.vault.hookedKey = null; a.vault.hookedReadFailsWhenChecked = false
        converse(a, b, relay)
        assertEquals(V3Messaging.IN_B, a.outbound())
        assertEquals("1", a.vault.inner.meta[MessageManager.drAnnounceConfirmedKey(cid)])
    }

    /** Group text, a sealed group control, a relay-group control and a referral leg: none leaves before readiness, nothing static. */
    @Test
    fun everyContentKind_isRefusedBeforeReadiness_andNothingFallsBackToTheStaticEnvelope() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        assertFalse(a.status().sendChainContentReady, "precondition: not ready at birth")
        val gid = "G".repeat(32)
        val sends = listOf<Pair<String, () -> Boolean>>(
            "relay-group control" to { a.mm.sendGroupControl(cid, gid, MessageManager.GROUP_V2_CONTROL_KINDS.first(), "{}", "hash") },
            "referral leg" to { a.mm.sendDirectControl(cid, MessageManager.DIRECT_REFERRAL_KINDS.first(), "{}") },
        )
        for ((what, send) in sends) {
            val before = relay.posted.size
            assertFalse(send(), "$what must not leave before readiness")
            val sent = relay.posted.drop(before)
            assertTrue(sent.all { MessageManager.isRat2Wire(it) }, "$what fell back to the static envelope")
            assertTrue(relay.rat2Inboxes.takeLast(sent.size).all { it == b.ctlId }, "$what: only a key message, to the control inbox")
        }
        assertNull(a.vault.inner.meta[MessageManager.drLostKey(cid)])
    }

    /** A stored state that cannot be read for now: the send fails, nothing leaves, nothing is latched. */
    @Test
    fun anUnreadableState_failsTheSend_withoutDrLost_andWithoutAnyPost() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        val before = relay.posted.size
        a.vault.hookedKey = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        a.vault.hook = { throw RuntimeException("read failed") }
        assertFalse(a.mm.sendMessage(cid, "later"))
        assertEquals(before, relay.posted.size, "nothing left")
        assertNull(a.vault.inner.meta[MessageManager.drLostKey(cid)], "a read failure is not a lost state")
        a.vault.hook = null; a.vault.hookedKey = null
        assertTrue(a.mm.sendMessage(cid, "later"))
    }

    /** A blob that arrives while the stored state cannot be read: left on the relay, nothing latched. */
    @Test
    fun aTransientStateReadFailure_leavesTheBlob_andLatchesNothing() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        assertTrue(b.mm.sendMessage(cid, "waits"))
        val ackedBefore = relay.inner.ackedIds(V3Messaging.IN_A).toSet()
        a.vault.hookedKey = VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)
        a.vault.hook = { throw RuntimeException("read failed") }
        a.mm.pollMessages(cid).also { assertTrue(it.isEmpty()) }
        assertEquals(ackedBefore, relay.inner.ackedIds(V3Messaging.IN_A).toSet(), "the blob is left unacknowledged")
        assertNull(a.vault.inner.meta[MessageManager.drLostKey(cid)])
        a.vault.hook = null; a.vault.hookedKey = null
        relay.inner.expireLeases()
        a.drain()
        assertTrue("waits" in a.got, "delivered once the read works")
    }

    /** A stored state that is present but not decodable: the drain runs the proof and latches dr-lost (as before RAT2). */
    @Test
    fun anUndecodableStoredState_withABlobWaiting_runsTheProof_andLatchesDrLost() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        assertTrue(b.mm.sendMessage(cid, "to a corrupt state"))
        a.vault.inner.meta[VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)] = "!!not base64!!"
        a.mm.pollMessages(cid).also { assertTrue(it.isEmpty()) }
        assertNotNull(a.vault.inner.meta[MessageManager.drLostKey(cid)], "proven corrupt: lost")
    }

    /** The class sealed inside the AEAD must match the content: an ANNOUNCE carrying text and CONTENT carrying an announce are dropped. */
    @Test
    fun aClassContentMismatch_eitherWay_isDropped() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        // A genuine text and a genuine announce from b (the announce lost on the way): their plaintexts are the material.
        val s1 = b.stateBlob(); val v1 = Rat2StateView.parse(s1)
        assertTrue(b.mm.sendMessage(cid, "genuine"))
        val textPlain = assertNotNull(Rat2Math.open(Rat2Math.messageKey(v1.sendCk!!, v1.sendN, v1.sendN), Rat2Message.decodeWire(relay.rat2Posts.last())!!))
        assertEquals(Rat2MessageClass.CONTENT.code, textPlain[0])
        val newIn = "N".repeat(32); val newCtl = "n".repeat(32)
        val s2 = b.stateBlob(); val v2 = Rat2StateView.parse(s2)
        relay.faultAt = relay.ctlPostCount(); relay.fault = Fault.LOST
        assertTrue(b.mm.sendInboxAnnounce(cid, newIn, W, newCtl, W))
        val annPlain = assertNotNull(Rat2Math.open(Rat2Math.messageKey(v2.sendCk!!, v2.sendN, v2.sendN), Rat2Message.decodeWire(relay.rat2Posts.last())!!))
        assertEquals(Rat2MessageClass.ANNOUNCE.code, annPlain[0])
        // CONTENT class carrying the announce (at the lost message's index), ANNOUNCE class carrying the text (next index).
        val contentWithAnnounce = Rat2Math.forgeRaw(s2, byteArrayOf(Rat2MessageClass.CONTENT.code) + annPlain.copyOfRange(1, annPlain.size), v2.sendN)
        val announceWithText = Rat2Math.forgeRaw(s2, byteArrayOf(Rat2MessageClass.ANNOUNCE.code) + textPlain.copyOfRange(1, textPlain.size), v2.sendN + 1)
        relay.inner.deliver(V3Messaging.CTL_A, contentWithAnnounce.encodeWire())
        relay.inner.deliver(V3Messaging.IN_A, announceWithText.encodeWire())
        val gotBefore = a.got.toList()
        a.drain()
        assertEquals(gotBefore + "genuine", a.got, "the genuine text once, no forged one")
        assertEquals(V3Messaging.IN_B, a.outbound(), "no forged announce applied")
        assertNull(a.vault.inner.meta[MessageManager.drLostKey(cid)])
    }

    /** The advanced state is in the vault before the wire leaves (rule: persist, then post). */
    @Test
    fun theStateIsPersisted_beforeThePostLeaves() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        var checked = 0
        relay.onRat2Post = { inbox, body ->
            if (inbox == V3Messaging.IN_B) {
                val n = Rat2Message.decodeWire(body)!!.header.n
                val stored = Rat2StateView.parse(a.stateBlob())
                assertTrue(stored.sendN > n, "the stored state has already spent index $n")
                checked++
            }
        }
        assertTrue(a.mm.sendMessage(cid, "persist first"))
        assertTrue(a.mm.sendMessage(cid, "and again"))
        assertEquals(2, checked)
        relay.onRat2Post = null
    }

    /** The control deferral store holds its full 32 entries at the smallest RAT2 wire (the 2.0 byte cap held 16). */
    @Test
    fun theDeferralStore_holds32SmallestRat2Wires_andDropsTheOldestBeyond() {
        val wire = Rat2Padding.MIN_WIRE_BYTES
        val entries = (1..40).map { MessageManager.DeferredCtl(it.toLong(), 1_000L, ByteArray(wire)) }
        val kept = MessageManager.deferralsToKeep(entries)
        assertEquals(MessageManager.MAX_DEFERRED_CTL_STORED, kept.size)
        assertEquals(32, kept.size)
        assertEquals((9L..40L).toList(), kept.map { it.stampMs }, "the newest, oldest first")
        assertTrue(MessageManager.MAX_DEFERRED_CTL_BYTES >= MessageManager.MAX_DEFERRED_CTL_STORED * wire)
        // Bytes still bound it: the largest deferrable wires fit only a few.
        val big = (1..10).map { MessageManager.DeferredCtl(it.toLong(), 1_000L, ByteArray(MessageManager.MAX_DEFERRABLE_CTL_WIRE_BYTES)) }
        assertEquals(MessageManager.MAX_DEFERRED_CTL_BYTES / MessageManager.MAX_DEFERRABLE_CTL_WIRE_BYTES, MessageManager.deferralsToKeep(big).size)
    }

    // --- status notices ---------------------------------------------------------------------

    /** Screenshot and protection level notices ride the ratchet for a RAT2 contact (spec 3.5 / 13.5). */
    @Test
    fun theStatusNotices_rideTheRatchet_andAreApplied() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        b.mm.drainDirectScreenshotNotices()
        val before = relay.posted.size
        assertTrue(a.mm.sendScreenshotNotice(cid))
        assertTrue(a.mm.sendMaximumAnnouncement(cid, max = true))
        val sent = relay.posted.drop(before)
        assertEquals(2, sent.size)
        assertTrue(sent.all { MessageManager.isRat2Wire(it) }, "no status notice on the static envelope")
        assertTrue(relay.rat2Inboxes.takeLast(2).all { it == b.ctlId })
        b.mm.pollControlMessages(cid)
        assertEquals(1, b.mm.drainDirectScreenshotNotices().size, "the screenshot notice is applied")
    }

    /** Before readiness a status notice is not sent (a key message goes instead); nothing static. */
    @Test
    fun aStatusNotice_beforeReadiness_isNotSent_andNothingStaticLeaves() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        assertFalse(a.status().sendChainContentReady)
        val before = relay.posted.size
        assertFalse(a.mm.sendScreenshotNotice(cid))
        assertTrue(relay.posted.drop(before).all { MessageManager.isRat2Wire(it) && it.size == Rat2Padding.MIN_WIRE_BYTES })
        assertTrue(relay.rat2Inboxes.drop(relay.rat2Inboxes.size - (relay.posted.size - before)).all { it == b.ctlId })
    }

    /** A static-envelope notice arriving for a RAT2 contact is acknowledged and dropped (a forgery from the stored secret). */
    @Test
    fun aStaticNotice_toARat2Contact_isAcknowledgedAndDropped() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        b.mm.drainDirectScreenshotNotices()
        val secret = b.vault.getContact(cid)!!.sharedSecret
        val forged = staticEnvelopeBytes(secret, counter = 5, di = b.ctlId, ch = MessageManager.CHANNEL_TAG_CTL,
            extra = ""","k":"${MessageManager.CONTROL_KIND_SCREENSHOT}","b":"{}"""")
        val id = relay.inner.deliver(b.ctlId, forged)
        b.mm.pollControlMessages(cid)
        assertTrue(id in relay.inner.ackedIds(b.ctlId), "acknowledged")
        assertFalse(id in relay.inner.idsOf(b.ctlId), "gone from the relay")
        assertTrue(b.mm.drainDirectScreenshotNotices().isEmpty(), "not applied")
    }

    /** A 3.0 group hand-off body (64 members, at least 8 192 characters) passes every size limit on the sealed control path. */
    @Test
    fun aHandoffValuesBody_ofSixtyFourMembers_passesEverySizeLimit() {
        if (!up()) return
        assertTrue(GroupV2Manager.KIND_HANDOFF_VALUES in MessageManager.GROUP_V2_CONTROL_KINDS)
        assertTrue(GroupV2Manager.KIND_HANDOFF_ACK in MessageManager.GROUP_V2_CONTROL_KINDS)
        assertTrue(MessageManager.isRatchetSealedControlKind(GroupV2Manager.KIND_HANDOFF_VALUES, groupScoped = true))
        assertTrue(MessageManager.isRatchetSealedControlKind(GroupV2Manager.KIND_HANDOFF_ACK, groupScoped = true))
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        // 64 members, each with a slot, a member key and a 43-character chain value: well over 8 192 characters.
        val members = (0 until 64).joinToString(",") { i ->
            """{"slot":"$i","pk":"${"k".repeat(43)}","cv":"${"v".repeat(64)}","n":"${i * 7}"}"""
        }
        val body = """{"v":"1","nonce":"${"x".repeat(22)}","values":[$members]}"""
        assertTrue(body.length >= GroupV2Manager.MAX_HANDOFF_BODY, "the body is at least 8 192 characters: ${body.length}")
        val gid = "G".repeat(32)
        assertTrue(a.mm.sendGroupControl(cid, gid, GroupV2Manager.KIND_HANDOFF_VALUES, body, "hash"))
        val wire = relay.rat2Posts.last()
        assertWireSizes(listOf(wire))
        assertTrue(wire.size <= MessageManager.MAX_DEFERRABLE_CTL_WIRE_BYTES, "deferrable: ${wire.size}")
        assertEquals(1, MessageManager.deferralsToKeep(listOf(MessageManager.DeferredCtl(1L, 1L, wire))).size)
        val got = b.mm.pollControlMessages(cid).single { it.controlKind == GroupV2Manager.KIND_HANDOFF_VALUES }
        assertEquals(body, got.controlBody, "delivered whole")
    }

    // --- the relay's view of a kept and an acknowledged refusal ----------------------------

    /**
     * A refusal for the drain's work budget keeps the blob (unacknowledged, still on the relay,
     * served again); a final refusal is acknowledged and gone. Forged headers far down the
     * current chain charge the budget; a genuine message between them keeps the
     * consecutive-failure cutoff from firing first.
     */
    @Test
    fun aKeptRefusal_leavesTheBlobOnTheRelay_andAnAcknowledgedOneIsGone() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        val before = relay.inner.idsOf(a.inId).toSet()
        assertTrue(b.mm.sendMessage(cid, "g1")); assertTrue(b.mm.sendMessage(cid, "g2"))
        val g1 = relay.rat2Posts[relay.rat2Posts.size - 2]; val g2 = relay.rat2Posts.last()
        for (id in relay.inner.idsOf(a.inId) - before) relay.inner.withhold(a.inId, id)
        val m = Rat2Message.decodeWire(g2)!!
        val h = m.header
        fun forged(k: Int) = Rat2Message(Rat2Header(h.dhPub, h.kemPk, h.kemCt, h.pn, h.n + k), m.ciphertext).encodeWire()
        val first = (0 until 7).map { relay.inner.deliver(a.inId, forged(250 - it)) }
        relay.inner.deliver(a.inId, g1)
        val eighth = relay.inner.deliver(a.inId, forged(242))
        val ninth = relay.inner.deliver(a.inId, forged(241))
        relay.inner.deliver(a.inId, g2)
        val texts = a.mm.pollMessages(cid).map { it.text }
        assertEquals(listOf("g1", "g2"), texts)
        val acked = relay.inner.ackedIds(a.inId)
        for (id in first + eighth) {
            assertTrue(id in acked, "a final refusal is acknowledged")
            assertFalse(id in relay.inner.idsOf(a.inId), "and gone")
        }
        assertFalse(ninth in acked, "the budget refusal is not acknowledged")
        assertTrue(ninth in relay.inner.idsOf(a.inId), "it stays on the relay")
        assertNull(a.vault.inner.meta[MessageManager.drLostKey(cid)])
        // Served again on the next drain, refused for good then.
        relay.inner.expireLeases()
        a.mm.pollMessages(cid)
        assertTrue(ninth in relay.inner.ackedIds(a.inId))
    }

    // --- refusals ---------------------------------------------------------------------------

    @Test
    fun theRefusalToAckMatrix_onlyTheBlobNeutralRefusalsKeepTheBlob() {
        val kept = Rat2Refusal.entries.filter { rat2RefusalKeepsTheBlob(it) }.toSet()
        assertEquals(setOf(Rat2Refusal.WORK_BUDGET, Rat2Refusal.PLATFORM_FAILURE, Rat2Refusal.LARGE_GAP_NOT_ALLOWED), kept)
    }

    @Test
    fun refusedAndForeignBlobs_toARat2Contact_areAcknowledgedAndDropped_theStateUnchanged() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        // A genuine text from b, opened by a: its wire is the material for the forgeries.
        assertTrue(b.mm.sendMessage(cid, "genuine"))
        val genuine = relay.rat2Posts.last()
        a.drain()
        assertTrue("genuine" in a.got)
        val m = Rat2Message.decodeWire(genuine)!!
        val h = m.header
        fun withN(n: Int) = Rat2Message(Rat2Header(h.dhPub, h.kemPk, h.kemCt, h.pn, n), m.ciphertext).encodeWire()
        val tampered = genuine.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() }
        val blobs = listOf(
            "RAT1" to (MessageManager.RATCHET_WIRE_MAGIC + ByteArray(120) { (it * 7).toByte() }),
            "junk" to (Rat2Header.MAGIC + ByteArray(120) { 3 }),
            "tampered" to tampered,
            "replay" to genuine,
            "gap" to withN(h.n + DoubleRatchet.MAX_SKIP + 10),
        )
        val stateBefore = a.vault.inner.meta[VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)]
        val ids = blobs.map { (_, w) -> relay.inner.deliver(V3Messaging.IN_A, w) }
        val gotBefore = a.got.toList()
        a.mm.pollMessages(cid).also { assertTrue(it.isEmpty(), "nothing opened") }
        for ((i, id) in ids.withIndex()) assertTrue(id in relay.inner.ackedIds(V3Messaging.IN_A), "${blobs[i].first} acknowledged")
        assertEquals(stateBefore, a.vault.inner.meta[VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)], "state unchanged")
        assertEquals(gotBefore, a.got)
        assertNull(a.vault.inner.meta[MessageManager.drLostKey(cid)], "never dr-lost")
        // And the channel still works.
        assertTrue(b.mm.sendMessage(cid, "after")); a.drain()
        assertTrue("after" in a.got)
    }

    // --- sizes ------------------------------------------------------------------------------

    /**
     * A KEY, an ANNOUNCE and a short CONTENT message have the same wire length, with and
     * without a kemCt in the header: nothing tells a key message apart by size. Sealed
     * through [Rat2Padding.payloadFor], the one path the message manager's sends take.
     */
    @Test
    fun keyAnnounceAndShortContent_haveTheSameWireLength_withAndWithoutAKemCt() {
        if (!up()) return
        val p = Rat2Fixture.qr()
        val net = Rat2Net(p.alice, p.bob)
        val seen = mutableSetOf<Pair<Rat2MessageClass, Boolean>>()
        fun sealPadded(r: DoubleRatchet, cls: Rat2MessageClass, text: String) {
            val headerBytes = Rat2Padding.headerBytesFor(r.rat2Status()!!)
            val payload = assertNotNull(Rat2Padding.payloadFor(cls, text, headerBytes))
            val m = assertIs<Rat2EncryptResult.Sealed>(r.encryptRat2(cls, payload)).message
            assertEquals(headerBytes, m.header.encodedSize())
            assertEquals(Rat2Padding.MIN_WIRE_BYTES, m.encodeWire().size, "$cls kemCt=${m.header.kemCt != null}")
            seen += cls to (m.header.kemCt != null)
        }
        val announce = "a".repeat(300)
        // At birth: the first chains carry no kemCt (sealed on a pairing of their own, never delivered).
        val birth = Rat2Fixture.qr()
        sealPadded(birth.alice, Rat2MessageClass.KEY, "")
        sealPadded(birth.alice, Rat2MessageClass.ANNOUNCE, announce)
        // After the exchange: content-ready chains, which carry a kemCt.
        net.pass(p.alice, Rat2MessageClass.ANNOUNCE, "inbox")
        net.settle()
        assertTrue(net.contentReadyBothWays())
        for (r in listOf(p.alice, p.bob)) {
            sealPadded(r, Rat2MessageClass.KEY, "")
            sealPadded(r, Rat2MessageClass.ANNOUNCE, announce)
            sealPadded(r, Rat2MessageClass.CONTENT, "hi")
        }
        assertTrue((Rat2MessageClass.KEY to false) in seen && (Rat2MessageClass.ANNOUNCE to false) in seen)
        assertTrue((Rat2MessageClass.KEY to true) in seen && (Rat2MessageClass.ANNOUNCE to true) in seen)
        assertTrue((Rat2MessageClass.CONTENT to true) in seen)
    }

    @Test
    fun sizes_everyContentWireFillsItsBucket_theLargestFits_aTooLargeTextIsRefusedUnsent() {
        if (!up()) return
        val (relay, a, b) = world()
        pair(a, b, Form.BOTH_FULL)
        converse(a, b, relay)
        for (len in listOf(1, 1_500, 2_000, 3_000, 9_000, 20_000, 40_000, 60_000)) {
            val text = "x".repeat(len)
            assertTrue(a.mm.sendMessage(cid, text), "$len chars")
            val wire = relay.rat2Posts.last()
            val headerBytes = Rat2Header.headerLengthFor(wire)!!
            // The smallest bucket that holds header + IV/tag/class + length + the text
            // (the envelope around the text only adds to it).
            val floor = headerBytes + 29 + 4 + len
            assertTrue(wire.size >= floor, "$len chars")
            assertTrue(wire.size == Rat2Padding.MIN_WIRE_BYTES || wire.size / 2 < floor + 1024, "$len chars: ${wire.size} is not the smallest fitting bucket")
            b.drain()
            // The receiver shows at most MAX_DISPLAY_MESSAGE_CHARS (existing display cap).
            val shown = MessageManager.capMessageForDisplay(text)
            assertTrue(b.got.last() == shown, "$len chars sent, ${b.got.last().length} received")
            // Alternate, so both header sizes (with and without kemCt) are measured.
            assertTrue(b.mm.sendMessage(cid, "ack")); a.drain()
        }
        val posts = relay.rat2Posts.size
        assertFalse(a.mm.sendMessage(cid, "x".repeat(Rat2Padding.MAX_WIRE_BYTES)), "too large")
        assertEquals(posts, relay.rat2Posts.size, "nothing posted")
        assertEquals(65_536 - 2_317 - 29 - 4, Rat2Padding.maxPayloadBytes(Rat2Sizes.HEADER_WITH_CT))
        assertEquals(63_186, Rat2Padding.maxPayloadBytes(Rat2Sizes.HEADER_WITH_CT))
        assertWireSizes(relay.rat2Posts)
    }
}
