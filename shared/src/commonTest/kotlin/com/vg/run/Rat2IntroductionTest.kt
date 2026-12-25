package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Introductions born on RAT2 (build spec 3.0, 3.3 / 13.1 / 14), through the real
 * [ReferralManager] handshake (support/V3ReferralFixture) and real
 * [MessageManager]s: A introduces B and C; each side's first ML-KEM key rides in its accept
 * (the seed in `ref_p` until finalize); both commit a RAT2 state born `introduction` and reach
 * content-ready on the apps' own drains, with any one handshake message lost or duplicated.
 * An introduction with a 2.0 app (no ML-KEM key) is refused on the 3.0 side.
 */
class Rat2IntroductionTest {
    private fun up() = aeadUp() && x25519Up() && mlKemUp()
    private var clockMs = 1_000_000L

    private enum class Fault { NONE, LOST, DUPLICATED }

    /** Records every inbox post; loses or duplicates the RAT2 post number [faultAt] to a control inbox. */
    private class FaultRelay(val inner: LeasingRelay = LeasingRelay()) : RelayHttp by inner {
        val posted = mutableListOf<ByteArray>()
        var faultAt = -1
        var fault = Fault.NONE
        private var ctlPosts = 0
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            if (!url.contains("/inbox/") || url.endsWith("/ack")) return inner.post(url, body, contentType, headers, timeoutSeconds)
            posted.add(body.copyOf())
            val inbox = url.substringAfter("/inbox/").substringBefore("/").substringBefore("?")
            val ctl = inbox == V3Referral.CTL_B || inbox == V3Referral.CTL_C
            if (!MessageManager.isRat2Wire(body) || !ctl || ctlPosts++ != faultAt) return inner.post(url, body, contentType, headers, timeoutSeconds)
            when (fault) {
                Fault.NONE -> return inner.post(url, body, contentType, headers, timeoutSeconds)
                Fault.LOST -> Unit
                Fault.DUPLICATED -> { inner.deliver(inbox, body); inner.deliver(inbox, body) }
            }
            return HttpResult(200, "{}", true)
        }
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean): HttpResult =
            post(url, body, contentType, headers, timeoutSeconds)
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean, cancelOnNewCircuit: Boolean): HttpResult =
            post(url, body, contentType, headers, timeoutSeconds)
    }

    private fun introduced(relay: FaultRelay): V3Referral {
        val r = V3Referral.pair()
        for (s in listOf(r.b, r.c)) s.mm = MessageManager(s.vault, "http://relay.test", relay).syncAcks().also { it.rat2NowMs = { clockMs } }
        return r
    }

    private fun drain(s: ReferralSide, cid: String, got: MutableList<String>) {
        s.mm.pollControlMessages(cid)
        got += s.mm.pollMessages(cid).map { it.text }
    }

    /** Each side writes once (the send loop retries); returns the round both texts arrived in. */
    private fun converse(r: V3Referral, relay: FaultRelay, firstIsB: Boolean, maxRounds: Int = 8): Int {
        val (x, y) = if (firstIsB) r.b to r.c else r.c to r.b
        val gotX = mutableListOf<String>(); val gotY = mutableListOf<String>()
        var xSent = false; var ySent = false
        for (round in 1..maxRounds) {
            if (!xSent) xSent = x.mm.sendMessage(r.cid, "from x")
            drain(x, r.cid, gotX); drain(y, r.cid, gotY)
            if (!ySent) ySent = y.mm.sendMessage(r.cid, "from y")
            drain(y, r.cid, gotY); drain(x, r.cid, gotX)
            relay.inner.expireLeases()
            clockMs += MessageManager.RAT2_READINESS_KEY_MIN_INTERVAL_MS
            if ("from x" in gotY && "from y" in gotX) {
                assertEquals(1, gotY.count { it == "from x" }); assertEquals(1, gotX.count { it == "from y" })
                return round
            }
        }
        fail("the texts did not arrive in $maxRounds rounds")
    }

    @Test
    fun bothSides_areBornOnRat2AsAnIntroduction_withTheKeysFromTheAccepts() {
        if (!up()) return
        val r = introduced(FaultRelay())
        for (s in listOf(r.b, r.c)) {
            assertNotNull(firstStringFieldAnywhere(s.acceptBody, ReferralManager.ACCEPT_KEM_FIELD), "${s.name}: the accept carries its ML-KEM key")
            assertNull(s.refP(), "${s.name}: ref_p (with the seed) died in the commit")
            assertEquals(DoubleRatchet.SER_VERSION_RAT2, s.stateBlob()!![0], "${s.name}: born on RAT2")
            assertEquals("1", s.inner.meta[MessageManager.drAnnounceConfirmedKey(r.cid)], "the accept's addresses are confirmed")
            val st = assertNotNull(s.mm.contactV3State(r.cid))
            assertEquals("introduction", st.birth)
            assertTrue(st.needsInPersonPairing)
            assertFalse(st.waiting)
        }
    }

    @Test
    fun theStagedRecord_carriesTheSeedAndKey_andRoundTrips() {
        if (!up()) return
        val r = V3Referral.stage()
        val rec = assertNotNull(decodeStoredAccept(assertNotNull(r.b.refP())))
        assertEquals(ML_KEM_768_SEED_BYTES, rec.kemSeed!!.size)
        assertEquals(ML_KEM_768_ENCAPSULATION_KEY_BYTES, rec.kemPk!!.size)
        assertEquals(encodeBase64(rec.kemPk!!), firstStringFieldAnywhere(r.b.acceptBody, ReferralManager.ACCEPT_KEM_FIELD))
        // The accept is rebuilt from the record only: a redrive sends the same bytes.
        assertEquals(r.b.acceptBody, r.b.rm.stagedAcceptBody(r.introId))
        // A record without the pair (or with half of it) decodes without it.
        val raw = r.b.refP()!!
        assertNull(decodeStoredAccept(raw.replace(Regex(""","ks":"[^"]*""""), ""))!!.kemSeed)
    }

    @Test
    fun textFlowsBothWays_withoutFurtherAction_inBothOrders() {
        if (!up()) return
        for (firstIsB in listOf(true, false)) {
            val relay = FaultRelay()
            val r = introduced(relay)
            assertTrue(converse(r, relay, firstIsB) <= 3)
            for (s in listOf(r.b, r.c)) {
                assertTrue(s.mm.contactV3State(r.cid)!!.ready)
                assertNull(s.inner.meta[MessageManager.drLostKey(r.cid)])
            }
            assertTrue(relay.posted.all { MessageManager.isRat2Wire(it) }, "nothing static, nothing RAT1")
        }
    }

    @Test
    fun eachHandshakeMessage_lostOrDuplicated_stillEndsInDeliveredText() {
        if (!up()) return
        for (fault in listOf(Fault.LOST, Fault.DUPLICATED)) for (at in 0..3) for (firstIsB in listOf(true, false)) {
            val relay = FaultRelay().also { it.fault = fault; it.faultAt = at }
            val r = introduced(relay)
            converse(r, relay, firstIsB, maxRounds = 10)
            for (s in listOf(r.b, r.c)) assertNull(s.inner.meta[MessageManager.drLostKey(r.cid)], "$fault at $at: never dr-lost")
        }
    }

    /** 3.0 meets 2.0 (C stages without an ML-KEM key): the 3.0 side refuses, writing nothing. */
    @Test
    fun anIntroductionWithATwoPointOhApp_isRefusedOnTheThreePointOhSide() {
        if (!up()) return
        val r = V3Referral.stage(olderC = OlderAccept.NO_KEM)
        assertNull(firstStringFieldAnywhere(r.c.acceptBody, ReferralManager.ACCEPT_KEM_FIELD))
        r.deliverToB(); r.deliverToC()
        assertNull(r.b.contact(), "3.0 commits nothing")
        assertNull(r.b.refP(), "the handshake record (seed and private key) is gone")
        assertTrue(r.b.inner.meta.keys.none { it.startsWith("dr/") })
        // A re-delivered accept is dropped (the introduction is closed).
        r.deliverToB()
        assertNull(r.b.contact())
    }

    /** Ported from ReferralBootstrapV3Test: the stored decision and key, the body order, a redrive after a restart. */
    @Test
    fun theStagedAccept_carriesBvAndKp_inTheirOrder_andARestartRedrivesTheSameBytes() {
        if (!up()) return
        val r = V3Referral.stage()
        val rec = assertNotNull(decodeStoredAccept(assertNotNull(r.b.refP())))
        assertTrue(rec.bootstrapV3)
        assertTrue(r.b.acceptBody.endsWith(""""rv":"2","bv":"3"}"""), "rv then bv, both last")
        assertTrue(r.b.acceptBody.indexOf(""""${ReferralManager.ACCEPT_KEM_FIELD}":""") < r.b.acceptBody.indexOf(""""rv":"""), "kp before rv")
        r.b.rm.scrubInMemory()
        assertEquals(r.b.acceptBody, ReferralManager(r.b.vault) { null }.stagedAcceptBody(r.introId))
    }

    /** An accept from an app before the one-time key exchange (no `bv`, no `kp`): refused, nothing written. */
    @Test
    fun anIntroductionWithAnAppBeforeTheOneTimeKeyExchange_isRefused_andWritesNothing() {
        if (!up()) return
        val r = V3Referral.stage(olderC = OlderAccept.NO_BOOTSTRAP)
        assertNull(firstStringFieldAnywhere(r.c.acceptBody, "bv"))
        r.deliverToB()
        assertNull(r.b.contact())
        assertTrue(r.b.inner.inboxes.none { it.contactId == r.cid }, "no inbox rows")
        assertTrue(r.b.inner.meta.keys.none { r.cid in it }, "no ratchet state or marker")
        assertNull(r.b.refP(), "the handshake record (and its one-time private key) is gone")
        r.deliverToB()
        assertNull(r.b.contact(), "a re-delivered accept is dropped")
    }

    /** Every key an introduced contact's birth and first conversation wrote is in the shared purge list. */
    @Test
    fun deletingAnIntroducedContact_purgesEveryKeyItWrote() {
        if (!up()) return
        val relay = FaultRelay()
        val r = introduced(relay)
        converse(r, relay, firstIsB = true)
        val purge = ratchetMetaKeysForContact(r.cid).toSet()
        for (k in r.b.inner.meta.keys.filter { r.cid in it }) assertTrue(k in purge, "$k is in the shared purge list")
        r.b.vault.deleteContact(r.cid)
        assertTrue(r.b.inner.meta.keys.none { r.cid in it }, "no residue: ${r.b.inner.meta.keys}")
    }

    /** Ported from ReferralBootstrapV3Test: a pending introduction moves with its seed and key and finalizes on RAT2. */
    @Test
    fun aPendingIntroduction_movesWithItsKey_andFinalizesOnRat2OnTheNewPhone() {
        if (!up()) return
        val r = V3Referral.stage()
        r.deliverToC()
        val snap = VaultSnapshotIo.export(r.b.vault)
        val bundle = MigrationBundle(
            schema = MigrationBundleCodec.exportSchemaFor(snap), from = MigrationBundle.FROM_ANDROID, createdMs = 1L,
            bundleId = MoveHandleCodec.newBundleId(), snapshot = snap,
        )
        val decoded = MigrationBundleCodec.decodeFromString(MigrationBundleCodec.encodeToString(bundle))
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, decoded.snapshot, MoveConstants.COUNTER_JUMP, decoded.bundleId)
        val moved = ReferralManager(fresh) { null }
        assertEquals(r.b.acceptBody, moved.stagedAcceptBody(r.introId), "the moved record emits the same accept")
        moved.handleControl(V3Referral.INTRODUCER, MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, r.c.acceptBody)
        assertTrue(assertNotNull(fresh.inner.contacts[r.cid]).ratchetBootstrapV3)
        assertEquals(DoubleRatchet.SER_VERSION_RAT2, decodeBase64(fresh.inner.meta[r.b.stateKey]!!)[0], "born on RAT2")
    }

    /** Pairing again in person onto an introduced contact: a fresh QR-born state, the old id purged. */
    @Test
    fun aLaterQrPairing_replacesTheIntroducedContact_withBirthQr() {
        if (!up()) return
        val relay = FaultRelay()
        val r = introduced(relay)
        converse(r, relay, firstIsB = true)
        val newId = "pair-again-0001"
        val inB = "P".repeat(32); val ctlB = "p".repeat(32); val inC = "Q".repeat(32); val ctlC = "q".repeat(32)
        val rc = V3Referral.READ_CAP; val wc = V3Referral.WRITE_CAP
        val sB = PairingSession.start(); val sC = PairingSession.start()
        val scanB = assertNotNull(sB.parsePeerCode(sC.fullCode(inC, wc, ctlC, wc)!!, inB, requireFull = true))
        val carry = PairAgain.carryOver(r.b.contact()!!)
        assertEquals(PairingSaveOutcome.SAVED_V3, sB.save(r.b.vault, newId, scanB, inB, rc, ctlB, rc, alias = carry.alias, mnemonic = carry.mnemonic))
        val scanC = assertNotNull(sC.parsePeerCode(sB.fullCode(inB, wc, ctlB, wc)!!, inC, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sC.save(r.c.vault, newId, scanC, inC, rc, ctlC, rc, alias = "B"))
        sB.end(); sC.end()
        for (s in listOf(r.b, r.c)) {
            assertTrue(deleteContactAndPurgeRelay(s.vault, null, r.cid))
            assertNull(s.mm.contactV3State(r.cid))
            assertTrue(s.inner.meta.keys.none { r.cid in it }, "${s.name}: no meta of the introduced contact")
            val st = assertNotNull(s.mm.contactV3State(newId))
            assertEquals("qr", st.birth)
            assertFalse(st.needsInPersonPairing)
        }
    }
}
