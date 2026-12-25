package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// 3.0 refuses the old message forms. A 3.0 contact talks on its RAT2 ratchet only; the one
// static-envelope message left is the channel-lost notice (`chlost`), which a side whose
// state is lost sends under the row secret. One test per rule:
//  - a RAT1 blob, or a static text, is acknowledged and dropped: no state change, no latch,
//    also while the stored state cannot be read;
//  - no downgrade: nothing but the channel-lost notice ever leaves on the static envelope;
//  - an envelope without a counter is hard-dropped;
//  - the channel-lost notice is taken only group-less, on the control inbox, with `ch` and
//    `di` present and correct, at a fresh counter under the forward ceiling: it cannot be
//    replayed, reflected or spliced;
//  - a failed ratchet send fails (nothing falls back to static);
//  - a state without ML-KEM keys can be neither created nor accepted.
// The two sides are a settled RAT2 pairing over a leasing relay ([LaHarness]); Alice receives.
// ---------------------------------------------------------------------------
class StaticEnvelopeRulesTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()

    /** Alice's vault; the read of her stored state can be made to throw. */
    private class StateReadVault : InMemoryVault() {
        var failStateRead = false
        override fun getMeta(key: String): String? {
            if (failStateRead && key == VaultRatchetStore.stateKey(LA, MessageManager.RATCHET_TEXT_CHANNEL)) {
                throw IllegalStateException("read failed")
            }
            return super.getMeta(key)
        }
    }

    private fun epoch(h: LaHarness) = legacyEpochFor(h.secret)

    /** A static envelope under the row secret (what the stored secret alone can mint). */
    private fun static(h: LaHarness, json: String): ByteArray = sealLegacyEnvelopeBytes(h.secret, json)

    private fun chlost(h: LaHarness, counter: Long, ch: String? = "c", di: String? = LA_CTL_A, group: Boolean = false): ByteArray {
        val chF = ch?.let { ""","ch":"$it"""" } ?: ""
        val diF = di?.let { ""","di":"$it"""" } ?: ""
        val g = if (group) ""","g":"$LA_GID","h":"$LA_HASH"""" else ""
        return static(h, """{"e":"${epoch(h)}","c":$counter,"t":0$chF$diF$g,"k":"chlost","b":"{}","m":""}""")
    }

    private fun lost(h: LaHarness): String? = h.alice.getMeta(MessageManager.drLostKey(LA))

    /** A RAT1 (2.0 ratchet) wire, as a 2.0 peer or a replaying relay would deliver it. */
    private fun rat1Wire(): ByteArray {
        val p = V3PairingFixture.pair()
        return Rat1Sim(p.alice.ratchet).encrypt("old form".encodeToByteArray()).encodeWire()
    }

    @Test
    fun aRat1Blob_isAckedAndDropped_noStateChange_noLatch_alsoWithUnreadableState() {
        if (!up()) return
        for (unreadable in listOf(false, true)) {
            val v = StateReadVault()
            val h = LaHarness(alice = v)
            val state = h.ratchetState()
            val counters = h.textBaseline() to h.ctlBaseline()
            v.failStateRead = unreadable
            val t = h.relay.deliver(LA_IN_A, rat1Wire())
            val c = h.relay.deliver(LA_CTL_A, rat1Wire())
            assertTrue(h.aliceMgr.pollMessages(LA).isEmpty(), "unreadable=$unreadable")
            assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty(), "unreadable=$unreadable")
            assertTrue(t in h.relay.ackedIds(LA_IN_A) && c in h.relay.ackedIds(LA_CTL_A), "acknowledged: unreadable=$unreadable")
            v.failStateRead = false
            assertEquals(state, h.ratchetState(), "no state change")
            assertEquals(counters, h.textBaseline() to h.ctlBaseline(), "no counter moved")
            assertNull(lost(h), "no latch")
        }
    }

    @Test
    fun aStaticText_isAckedAndDropped_noStateChange_noLatch_alsoWithUnreadableState() {
        if (!up()) return
        for (unreadable in listOf(false, true)) {
            val v = StateReadVault()
            val h = LaHarness(alice = v)
            val state = h.ratchetState()
            val counters = h.textBaseline() to h.ctlBaseline()
            v.failStateRead = unreadable
            // Well formed in every other way: fresh counter, right channel tag and inbox.
            val text = static(h, """{"e":"${epoch(h)}","c":${h.textBaseline() + 1},"t":0,"ch":"m","di":"$LA_IN_A","m":"forged"}""")
            val ctlText = static(h, """{"e":"${epoch(h)}","c":${h.ctlBaseline() + 1},"t":0,"ch":"c","di":"$LA_CTL_A","m":"forged"}""")
            val t = h.relay.deliver(LA_IN_A, text)
            val c = h.relay.deliver(LA_CTL_A, ctlText)
            assertTrue(h.aliceMgr.pollMessages(LA).isEmpty(), "unreadable=$unreadable")
            assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty(), "unreadable=$unreadable")
            assertTrue(t in h.relay.ackedIds(LA_IN_A) && c in h.relay.ackedIds(LA_CTL_A), "acknowledged: unreadable=$unreadable")
            v.failStateRead = false
            assertEquals(state, h.ratchetState())
            assertEquals(counters, h.textBaseline() to h.ctlBaseline())
            assertNull(lost(h))
            // The conversation itself is untouched.
            assertTrue(h.bobMgr.sendMessage(LA, "real"))
            assertEquals(listOf("real"), h.aliceMgr.pollMessages(LA).map { it.text })
        }
    }

    @Test
    fun noDowngrade_onlyTheChannelLostNoticeEverLeavesOnTheStaticEnvelope() {
        if (!up()) return
        val h = LaHarness()
        assertTrue(h.aliceMgr.sendMessage(LA, "t"))
        assertTrue(h.aliceMgr.sendInboxAnnounce(LA, LA_IN_A, LA_RCAP, LA_CTL_A, LA_RCAP))
        assertTrue(h.aliceMgr.sendDirectControl(LA, MessageManager.CONTROL_KIND_REFERRAL_OFFER, "{}"))
        val outbox = listOf(LA_IN_B, LA_CTL_B)
        assertTrue(outbox.flatMap { h.relay.blobsOf(it) }.all { MessageManager.isRat2Wire(it) }, "all on the ratchet")
        // The state is lost: every send fails and nothing leaves, except the one notice.
        // A RAT2 state whose body is damaged: proven corrupt by the load of the next receive.
        h.alice.putMeta(VaultRatchetStore.stateKey(LA, MessageManager.RATCHET_TEXT_CHANNEL), encodeBase64(ByteArray(48) { if (it == 0) DoubleRatchet.SER_VERSION_RAT2 else 3 }))
        assertTrue(h.bobMgr.sendMessage(LA, "to the lost side"))
        assertTrue(h.aliceMgr.pollMessages(LA).isEmpty())
        assertTrue(h.aliceMgr.secureChannelLost(LA))
        val before = outbox.sumOf { h.relay.total(it) }
        assertFalse(h.aliceMgr.sendMessage(LA, "after the loss"))
        assertFalse(h.aliceMgr.sendInboxAnnounce(LA, LA_IN_A, LA_RCAP, LA_CTL_A, LA_RCAP))
        assertFalse(h.aliceMgr.sendDirectControl(LA, MessageManager.CONTROL_KIND_REFERRAL_OFFER, "{}"))
        assertEquals(before, outbox.sumOf { h.relay.total(it) }, "nothing left")
        assertEquals(1, h.aliceMgr.redriveChannelLostNotices())
        val statics = outbox.flatMap { h.relay.blobsOf(it) }.filterNot { MessageManager.isRat2Wire(it) }
        assertEquals(1, statics.size, "exactly the channel-lost notice")
        assertEquals(1, h.relay.blobsOf(LA_CTL_B).count { !MessageManager.isRat2Wire(it) }, "on the control inbox")
        // …and the peer applies it.
        h.bobMgr.pollControlMessages(LA)
        assertEquals(MessageManager.DR_LOST_BY_PEER, h.bob.getMeta(MessageManager.drLostKey(LA)))
    }

    @Test
    fun anEnvelopeWithoutACounter_isHardDropped() {
        if (!up()) return
        val h = LaHarness()
        val noCounter = static(h, """{"e":"${epoch(h)}","t":0,"ch":"c","di":"$LA_CTL_A","k":"chlost","b":"{}","m":""}""")
        val plain = static(h, "not an envelope at all")
        val ids = listOf(h.relay.deliver(LA_CTL_A, noCounter), h.relay.deliver(LA_CTL_A, plain))
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertTrue(h.relay.ackedIds(LA_CTL_A).containsAll(ids))
        assertNull(lost(h))
        assertEquals(0L, h.ctlBaseline())
    }

    @Test
    fun theChannelLostNotice_isTaken_atAFreshCounter_andCannotBeReplayed() {
        if (!up()) return
        val h = LaHarness()
        val notice = chlost(h, h.ctlBaseline() + 1)
        h.relay.deliver(LA_CTL_A, notice)
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty(), "applied, never surfaced")
        assertEquals(MessageManager.DR_LOST_BY_PEER, lost(h))
        assertEquals(1L, h.ctlBaseline())
        // The same bytes again: dropped (the counter is spent), nothing latched again.
        h.alice.deleteMeta(MessageManager.drLostKey(LA))
        val again = h.relay.deliver(LA_CTL_A, notice)
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertTrue(again in h.relay.ackedIds(LA_CTL_A))
        assertNull(lost(h), "a replay latches nothing")
        assertEquals(1L, h.ctlBaseline())
    }

    @Test
    fun aChannelLostNotice_underAnotherEpoch_isDropped() {
        if (!up()) return
        val h = LaHarness()
        // Same key (it still opens), but sealed under another epoch: a blob of a previous
        // pairing replayed after a pair again.
        h.relay.deliver(LA_CTL_A, static(h, """{"e":"deadbeefcafe","c":1,"t":0,"ch":"c","di":"$LA_CTL_A","k":"chlost","b":"{}","m":""}"""))
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertNull(lost(h))
        assertEquals(0L, h.ctlBaseline())
    }

    @Test
    fun aReflectedChannelLostNotice_wrongOrMissingDi_isDropped() {
        if (!up()) return
        val h = LaHarness()
        // Our own outbound control inbox (a relay reflecting our notice back), the text inbox, none.
        for (di in listOf(LA_CTL_B, LA_IN_A, null)) {
            h.relay.deliver(LA_CTL_A, chlost(h, h.ctlBaseline() + 1, di = di))
            assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
            assertNull(lost(h), "di=$di")
            assertEquals(0L, h.ctlBaseline(), "di=$di: the counter does not move")
        }
    }

    @Test
    fun aSplicedChannelLostNotice_wrongOrMissingCh_orOnTheTextInbox_orGroupScoped_isDropped() {
        if (!up()) return
        val h = LaHarness()
        for (ch in listOf("m", "g", null)) {
            h.relay.deliver(LA_CTL_A, chlost(h, h.ctlBaseline() + 1, ch = ch))
            assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
            assertNull(lost(h), "ch=$ch")
        }
        // Spliced onto the text inbox (bound to it, so only the inbox is wrong).
        h.relay.deliver(LA_IN_A, chlost(h, h.textBaseline() + 1, ch = "m", di = LA_IN_A))
        assertTrue(h.aliceMgr.pollMessages(LA).isEmpty())
        assertNull(lost(h), "the text inbox carries no static envelope")
        // Group-scoped.
        h.relay.deliver(LA_CTL_A, chlost(h, h.ctlBaseline() + 1, group = true))
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertNull(lost(h), "group-scoped")
        assertEquals(0L, h.ctlBaseline())
    }

    @Test
    fun aChannelLostNotice_pastTheForwardCeiling_isDropped_withoutMovingTheBaseline() {
        if (!up()) return
        val h = LaHarness()
        h.relay.deliver(LA_CTL_A, chlost(h, Long.MAX_VALUE))
        h.relay.deliver(LA_CTL_A, chlost(h, MessageManager.CTL_COUNTER_MAX_FORWARD_JUMP + 1))
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertNull(lost(h))
        assertEquals(0L, h.ctlBaseline())
        // A genuine notice still lands afterwards.
        h.relay.deliver(LA_CTL_A, chlost(h, 1))
        h.aliceMgr.pollControlMessages(LA)
        assertEquals(MessageManager.DR_LOST_BY_PEER, lost(h))
    }

    @Test
    fun aFailedRatchetSend_fails_andNothingStaticLeaves() {
        if (!up()) return
        val h = LaHarness()
        val refusing = object : RelayHttp by h.relay {
            override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) =
                HttpResult(500, "no", false)
        }
        val mm = MessageManager(h.alice, "http://relay.test", refusing).syncAcks().also { it.sendRetrySleep = {} }
        val before = h.relay.total(LA_IN_B) + h.relay.total(LA_CTL_B)
        assertFalse(mm.sendMessage(LA, "refused"))
        assertFalse(mm.sendDirectControl(LA, MessageManager.CONTROL_KIND_REFERRAL_OFFER, "{}"))
        assertEquals(before, h.relay.total(LA_IN_B) + h.relay.total(LA_CTL_B))
        assertFalse(mm.secureChannelLost(LA), "a refusal is not a loss")
        // The relay accepts again: the next send rides the ratchet.
        assertTrue(h.aliceMgr.sendMessage(LA, "after"))
        assertTrue(MessageManager.isRat2Wire(h.relay.blobsOf(LA_IN_B).last()))
    }

    @Test
    fun aStateWithoutMlKemKeys_canNeitherBeCreated_norAccepted() {
        if (!up()) return
        // Created: the pairing save refuses a malformed ML-KEM key and writes nothing.
        val v = InMemoryVault()
        val mine = generateSecureRandom(32); val peer = generateSecureRandom(32)
        val r = PairingVault.savePairedContactV3(
            vault = v, contactId = "c", pairingSecretFromHalves = deriveSharedSecret(mine, peer),
            myEphemeralPriv = x25519GenerateKeypair().privateKey, peerEphemeralPub = x25519GenerateKeypair().publicKey,
            mySecretHalf = mine, peerSecretHalf = peer,
            peerInboxId = null, peerWriteCap = null, peerCtlInboxId = null, peerCtlWriteCap = null,
            myInboxId = "I".repeat(32), myReadCap = LA_RCAP, myCtlInboxId = "J".repeat(32), myCtlReadCap = LA_RCAP,
            alias = "x", myKemSeed = ByteArray(64), myKemPk = ByteArray(7), peerKemPkHash = ByteArray(32),
        )
        assertTrue(r is PairingVault.V3SaveResult.Refused, "refused: $r")
        assertNull(v.getContact("c")); assertTrue(v.meta.isEmpty())

        // Accepted: a 3.0 contact whose stored state has no ML-KEM keys (a 2.0 state) sends
        // nothing, and a ratchet wire from the peer is not run against it.
        val h = LaHarness()
        val p = V3PairingFixture.pair()
        val key = VaultRatchetStore.stateKey(LA, MessageManager.RATCHET_TEXT_CHANNEL)
        val kemLess = encodeBase64(p.alice.ratchet.serialize())
        h.alice.putMeta(key, kemLess)
        val before = h.relay.total(LA_IN_B) + h.relay.total(LA_CTL_B)
        assertFalse(h.aliceMgr.sendMessage(LA, "on a 2.0 state"))
        assertEquals(before, h.relay.total(LA_IN_B) + h.relay.total(LA_CTL_B), "nothing sent")
        assertTrue(h.bobMgr.sendMessage(LA, "to a 2.0 state"))
        assertTrue(h.aliceMgr.pollMessages(LA).isEmpty(), "not opened")
        assertEquals(kemLess, h.alice.getMeta(key), "the stored state is not touched")
    }

    /** Alice's vault; the latch write of the channel-lost marker can be made to throw. */
    private class LatchFailVault : InMemoryVault() {
        var failLatch = false
        override fun putMeta(key: String, value: String) {
            if (failLatch && key == MessageManager.drLostKey(LA)) throw IllegalStateException("write failed")
            super.putMeta(key, value)
        }
    }

    /** Alice's state is lost (a damaged RAT2 body, proven by the load of the next receive): the notice is owed. */
    private fun oweTheNotice(h: LaHarness) {
        h.alice.putMeta(VaultRatchetStore.stateKey(LA, MessageManager.RATCHET_TEXT_CHANNEL), encodeBase64(ByteArray(48) { if (it == 0) DoubleRatchet.SER_VERSION_RAT2 else 3 }))
        assertTrue(h.bobMgr.sendMessage(LA, "to the lost side"))
        assertTrue(h.aliceMgr.pollMessages(LA).isEmpty())
        assertEquals(MessageManager.DR_LOST_NOTICE_OWED, lost(h))
    }

    @Test
    fun theChannelLostNotice_withNoControlRow_isRefused_nothingSealed_nothingRecordedAsSent() {
        if (!up()) return
        val h = LaHarness()
        oweTheNotice(h)
        val ctlRow = h.alice.inboxes.single { it.direction == MessageManager.DIR_OUTBOUND_CTL }
        h.alice.inboxes.remove(ctlRow)
        val row = h.alice.getContact(LA)!!
        val counters = row.outboundCounter to row.outboundCtlCounter
        val posted = h.relay.total(LA_IN_B) + h.relay.total(LA_CTL_B)
        assertEquals(0, h.aliceMgr.redriveChannelLostNotices(), "not sent")
        assertEquals(posted, h.relay.total(LA_IN_B) + h.relay.total(LA_CTL_B), "nothing posted, not to the text inbox either")
        val after = h.alice.getContact(LA)!!
        assertEquals(counters, after.outboundCounter to after.outboundCtlCounter, "no counter moved")
        assertEquals(MessageManager.DR_LOST_NOTICE_OWED, lost(h), "still owed")
        // The control row is back: the notice goes, to the control inbox, and the peer applies it.
        h.alice.inboxes.add(ctlRow)
        assertEquals(1, h.aliceMgr.redriveChannelLostNotices())
        assertEquals(MessageManager.DR_LOST_NOTICE_SENT, lost(h))
        assertEquals(1, h.relay.blobsOf(LA_CTL_B).count { !MessageManager.isRat2Wire(it) })
        h.bobMgr.pollControlMessages(LA)
        assertEquals(MessageManager.DR_LOST_BY_PEER, h.bob.getMeta(MessageManager.drLostKey(LA)))
    }

    @Test
    fun aChannelLostNoticeWhoseApplyFailed_isNotAcked_andTheNextDrainAppliesIt() {
        if (!up()) return
        val v = LatchFailVault()
        val h = LaHarness(alice = v)
        val first = h.relay.deliver(LA_CTL_A, chlost(h, 1))
        val second = h.relay.deliver(LA_CTL_A, chlost(h, 2))
        v.failLatch = true
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertNull(lost(h))
        assertEquals(0L, h.ctlBaseline(), "the baseline did not move")
        assertTrue(h.relay.ackedIds(LA_CTL_A).none { it == first || it == second }, "neither acked")
        assertEquals(2, h.relay.total(LA_CTL_A), "both still on the relay")
        // The write works again: the re-delivery is applied, in order, and acked.
        v.failLatch = false
        h.relay.expireLeases()
        assertTrue(h.aliceMgr.pollControlMessages(LA).isEmpty())
        assertEquals(MessageManager.DR_LOST_BY_PEER, lost(h))
        assertEquals(2L, h.ctlBaseline())
        assertTrue(h.relay.ackedIds(LA_CTL_A).containsAll(listOf(first, second)))
    }
}
