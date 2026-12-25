package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The shared pairing session (docs/ratchet-bootstrap-plan.md §4.1, §6) end to end
// over the leasing relay double, exactly as both platforms run the two-scan flow:
//
//   SCAN-FIRST side ("pending"): scans the peer's SECRET-ONLY code, saves with no
//   peer inbox rows, then shows its FULL code;
//   SHOW-FIRST side: shows its secret-only code, then scans the peer's FULL code,
//   saves with the peer's rows and ANNOUNCES its own inboxes (ratchet-sealed for v3);
//   the pending side's control poll applies the announce.
// ---------------------------------------------------------------------------
class PairingSessionTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()   // 3.0: every QR pairing is born on RAT2
    private val cid = V3Messaging.CID
    private val R = V3Messaging.READ_CAP
    private val W = V3Messaging.WRITE_CAP
    private fun texts(l: List<ReceivedMessage>) = l.map { it.text }

    /** One device: a vault, a session, its manager on the shared relay, its inboxes. */
    private class Dev(val vault: V3TestVault, val session: PairingSession?, val mm: MessageManager, val inId: String, val ctlId: String)

    private fun dev(relay: RelayHttp, inId: String, ctlId: String, legacy: Boolean = false): Dev {
        val v = V3TestVault()
        return Dev(v, if (legacy) null else PairingSession.start(), MessageManager(v, "http://relay.test", relay).syncAcks(), inId, ctlId)
    }

    private fun Dev.full(): String = session!!.fullCode(inId, W, ctlId, W)!!

    private fun Dev.saveFrom(code: String, requireFull: Boolean): PairingSaveOutcome {
        val scan = assertNotNull(session!!.parsePeerCode(code, inId, requireFull), "the peer's code must parse")
        return session.save(vault, cid, scan, inId, R, ctlId, R, alias = "peer")
    }

    private fun Dev.announce() =
        assertTrue(mm.sendInboxAnnounce(cid, inId, W, ctlId, W), "the announce must leave")

    /**
     * The two-scan flow between two sessions: [scanner] scans [shower]'s secret-only
     * code first (pending), then [shower] scans [scanner]'s full code and announces.
     */
    private class TwoScan(val scannerOutcome: PairingSaveOutcome, val showerOutcome: PairingSaveOutcome,
                          val scannerIsBob: Boolean?, val showerIsBob: Boolean?)

    private fun twoScan(scanner: Dev, shower: Dev): TwoScan {
        val o1 = scanner.saveFrom(shower.session!!.secretOnlyCode()!!, requireFull = false)
        val o2 = shower.saveFrom(scanner.full(), requireFull = true)
        // Roles read off the states AT BIRTH, before any receive moves them.
        val rs = if (o1 == PairingSaveOutcome.SAVED_V3) isBob(scanner) else null
        val rh = if (o2 == PairingSaveOutcome.SAVED_V3) isBob(shower) else null
        shower.announce()
        scanner.mm.pollControlMessages(cid)
        return TwoScan(o1, o2, rs, rh)
    }

    private fun isBob(d: Dev): Boolean =
        V3BootstrapOracle.parseState(decodeBase64(d.vault.inner.meta.getValue(VaultRatchetStore.stateKey(cid, MessageManager.RATCHET_TEXT_CHANNEL)))).remote == null

    /**
     * RAT2: what the apps do on their own after a pairing — drain both inboxes in turns,
     * each drain sending the key message it left owed — until both sending chains are
     * content-ready. No user action.
     */
    private fun settle(x: Dev, y: Dev) {
        repeat(6) {
            for (d in listOf(x, y)) { d.mm.pollControlMessages(cid); d.mm.pollMessages(cid) }
        }
    }

    private fun talk(x: Dev, y: Dev) {
        settle(x, y)
        assertTrue(x.mm.sendMessage(cid, "x→y")); assertEquals(listOf("x→y"), texts(y.mm.pollMessages(cid)))
        assertTrue(y.mm.sendMessage(cid, "y→x")); assertEquals(listOf("y→x"), texts(x.mm.pollMessages(cid)))
        assertTrue(x.mm.sendMessage(cid, "again")); assertEquals(listOf("again"), texts(y.mm.pollMessages(cid)))
    }

    // --- new ↔ new: v3 on both sides -----------------------------------------------------

    private fun newNew(scannerIsA: Boolean, wantScannerBob: Boolean?) {
        repeat(64) {
            val relay = RecordingLeasingRelay()
            val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)
            val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)
            val (scanner, shower) = if (scannerIsA) a to b else b to a
            val t = twoScan(scanner, shower)
            assertEquals(PairingSaveOutcome.SAVED_V3, t.scannerOutcome); assertEquals(PairingSaveOutcome.SAVED_V3, t.showerOutcome)
            assertTrue(t.scannerIsBob != t.showerIsBob, "exactly one Bob")
            if (wantScannerBob != null && t.scannerIsBob != wantScannerBob) return@repeat
            for (d in listOf(a, b)) assertTrue(d.vault.getContact(cid)!!.ratchetBootstrapV3)
            assertContentEquals(a.vault.getContact(cid)!!.sharedSecret, b.vault.getContact(cid)!!.sharedSecret, "identical ss'")
            assertEquals(V3Messaging.IN_B.takeIf { scanner === a } ?: V3Messaging.IN_A,
                scanner.vault.getInboxIdForContact(cid, "outbound")?.inboxId, "the pending side applied the announce")
            talk(scanner, shower)
            assertTrue(relay.posted.all { MessageManager.isRat2Wire(it) }, "nothing static and nothing RAT1, from the first message")
            for (d in listOf(a, b)) {
                assertFalse(d.mm.pairingKeyConfirmationFailed(cid))
                assertEquals(MessageManager.KEY_CONFIRMED, d.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
            }
            noEphemeralPrivateKey(a, listOf(a, b)); noEphemeralPrivateKey(b, listOf(a, b))
            return
        }
        error("no pairing with the wanted role in 64 tries")
    }

    @Test fun newNew_scanFirstA_scannerIsBob() { if (up()) newNew(scannerIsA = true, wantScannerBob = true) }
    @Test fun newNew_scanFirstA_scannerIsAlice() { if (up()) newNew(scannerIsA = true, wantScannerBob = false) }
    @Test fun newNew_scanFirstB_scannerIsBob() { if (up()) newNew(scannerIsA = false, wantScannerBob = true) }
    @Test fun newNew_scanFirstB_scannerIsAlice() { if (up()) newNew(scannerIsA = false, wantScannerBob = false) }

    /**
     * No stored value is the private key of either published one-time key: every
     * 32-byte window of every `_meta` value and of the contact secret is tried as a
     * scalar against the base point.
     */
    private fun noEphemeralPrivateKey(d: Dev, both: List<Dev>) {
        val pubs = both.map { PairingPayload.decodeEphemeralKey(it.session!!.myEphemeralPubB64Url()!!)!! }
        val base = ByteArray(32).also { it[0] = 9 }
        val values = d.vault.inner.meta.values.mapNotNull { v -> try { decodeBase64(v) } catch (_: Exception) { null } } +
            listOf(d.vault.getContact(cid)!!.sharedSecret)
        for (raw in values) for (o in 0..raw.size - 32) {
            val cand = raw.copyOfRange(o, o + 32)
            val pub = try { x25519Ecdh(cand, base) } catch (_: Exception) { continue }
            assertTrue(pubs.none { it.contentEquals(pub) }, "a one-time private key is stored in the vault")
        }
    }

    // --- new ↔ old: this build refuses (older-pairing sunset, 2026-12-09) -----------------

    /**
     * An older build's code (no one-time key, no `h`) is refused by this build in both scan
     * orders: `OLDER_REFUSED` (the other phone needs the update), nothing written, nothing
     * spent — the same session still completes a pairing with a 3.0 code. The older build
     * may save its own side; that contact never hears from this phone.
     */
    @Test
    fun newOld_thisBuildRefusesTheOlderCode_inBothScanOrders_andWritesNothing() {
        if (!up()) return
        for (newScansFirst in listOf(true, false)) {
            val relay = RecordingLeasingRelay()
            val n = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)
            val o = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B, legacy = true)
            val oldHalf = generateSecureRandom(32)
            val oldCode = if (newScansFirst) PairingPayload.buildSecretOnly(encodeBase64(oldHalf))
                else PairingPayload.buildFull(o.inId, W, o.ctlId, W, encodeBase64(oldHalf))
            val metaBefore = n.vault.inner.meta.toMap()
            assertEquals(PairingSaveOutcome.OLDER_REFUSED, n.saveFrom(oldCode, requireFull = !newScansFirst))
            assertNull(n.vault.getContact(cid), "no older contact")
            assertTrue(n.vault.inner.contacts.isEmpty() && n.vault.inner.inboxes.isEmpty(), "no row written")
            assertEquals(metaBefore, n.vault.inner.meta, "no meta written")
            // Nothing was spent: a code WITH the one-time key still completes this session.
            val peer = PairingSession.start()
            assertEquals(PairingSaveOutcome.SAVED_V3, n.saveFrom(peer.secretOnlyCode()!!, requireFull = false))
            assertTrue(n.vault.getContact(cid)!!.ratchetBootstrapV3)
            peer.end()
        }
    }

    // --- the holder and the session lifetime -----------------------------------------------

    @Test
    fun keyHolder_unusableAfterWipe_andAfterSave() {
        if (!up()) return
        val h = PairingKeyHolder.generate()
        assertTrue(h.canSave); assertNotNull(h.publicKeyB64Url())
        val k = assertNotNull(h.takePrivateKeyForSave())
        assertFalse(h.canSave, "the private key is handed out exactly once")
        assertNull(h.takePrivateKeyForSave())
        assertNotNull(h.publicKeyB64Url(), "the public key stays for the full code shown after the save")
        k.secureWipe()
        val w = PairingKeyHolder.generate()
        w.wipe()
        assertFalse(w.canSave); assertNull(w.publicKeyB64Url()); assertNull(w.takePrivateKeyForSave())
    }

    /** 3.0: the ML-KEM key pair lives exactly as long as the X25519 one (build spec 3.2). */
    @Test
    fun keyHolder_kemKeyPair_handedOutOnce_hashStaysForTheCode_wipedWithTheSession() {
        if (!up()) return
        val h = PairingKeyHolder.generate()
        val hash = assertNotNull(h.kemPkHashB64Url())
        assertEquals(43, hash.length)
        val (seed, pk) = assertNotNull(h.takeKemForSave())
        assertContentEquals(sha256(pk), PairingPayload.decodeEphemeralKey(hash))
        assertFalse(h.canSave, "the KEM seed is handed out exactly once")
        assertNull(h.takeKemForSave())
        assertEquals(hash, h.kemPkHashB64Url(), "the hash stays for the full code shown after the save")
        seed.secureWipe()
        val w = PairingKeyHolder.generate()
        w.wipe()
        assertNull(w.kemPkHashB64Url()); assertNull(w.takeKemForSave())

        // Both codes carry our `h`; the peer's parse reads it.
        val s = PairingSession.start(); val peer = PairingSession.start()
        val mine = assertNotNull(peer.parsePeerCode(s.secretOnlyCode()!!, V3Messaging.IN_B, requireFull = false)?.kemPkHashB64)
        assertEquals(43, mine.length)
        val full = s.fullCode(V3Messaging.IN_A, W, V3Messaging.CTL_A, W)!!
        assertTrue(full.contains("\"${PairingPayload.KEM_HASH_FIELD}\":\"$mine\""), "the same key in both codes")
        assertEquals(mine, peer.parsePeerCode(full, V3Messaging.IN_B, requireFull = true)?.kemPkHashB64)
        assertNull(s.parsePeerCode(peer.secretOnlyCode()!!.replace(
            assertNotNull(s.parsePeerCode(peer.secretOnlyCode()!!, null, false)?.kemPkHashB64), mine), null, false),
            "our own `h` echoed in the peer's code is an invalid code")
        s.end(); peer.end()
    }

    @Test
    fun session_afterEnd_isUnusable() {
        if (!up()) return
        val s = PairingSession.start()
        val half = s.mySecretHalf()
        val code = PairingSession.start().secretOnlyCode()!!
        s.end()
        assertFalse(s.isActive)
        assertTrue(half.all { it.toInt() == 0 }, "end() zeroes the half in place (every alias)")
        assertNull(s.secretOnlyCode()); assertNull(s.fullCode("i".repeat(32), W, "c".repeat(32), W))
        assertNull(s.myEphemeralPubB64Url()); assertNull(s.parsePeerCode(code, null, false))
        var threw = false
        try { s.mySecretHalf() } catch (_: IllegalStateException) { threw = true }
        assertTrue(threw, "a wiped half is never handed out")
        val scan = PairingSession.start().parsePeerCode(code, null, false)!!
        assertEquals(PairingSaveOutcome.START_AGAIN, s.save(InMemoryVault(), cid, scan, V3Messaging.IN_A, R, V3Messaging.CTL_A, R, "p"))
    }

    @Test
    fun aSecondV3SaveInOneSession_neverPairsWithASpentKey() {
        if (!up()) return
        val s = PairingSession.start()
        val peer = PairingSession.start()
        val scan = s.parsePeerCode(peer.secretOnlyCode()!!, null, false)!!
        val v1 = InMemoryVault()
        assertEquals(PairingSaveOutcome.SAVED_V3, s.save(v1, cid, scan, V3Messaging.IN_A, R, V3Messaging.CTL_A, R, "p"))
        val v2 = InMemoryVault()
        assertEquals(PairingSaveOutcome.START_AGAIN, s.save(v2, cid, scan, V3Messaging.IN_A, R, V3Messaging.CTL_A, R, "p"))
        assertNull(v2.getContact(cid)); assertTrue(v2.meta.isEmpty(), "nothing written with a spent key")
    }

    @Test
    fun ourOwnCodeEchoedBack_isAnInvalidCode() {
        if (!up()) return
        val s = PairingSession.start()
        assertNull(s.parsePeerCode(s.secretOnlyCode()!!, null, false), "our own secret half and key echoed")
    }

    @Test
    fun saveOutcomes_mapOneToOne() {
        assertEquals(PairingSaveOutcome.SAVED_V3, PairingSession.outcomeOf(PairingVault.V3SaveResult.Saved))
        assertEquals(PairingSaveOutcome.INBOX_IN_USE, PairingSession.outcomeOf(PairingVault.V3SaveResult.InboxInUse))
        assertEquals(PairingSaveOutcome.START_AGAIN, PairingSession.outcomeOf(PairingVault.V3SaveResult.WriteFailed))
        assertEquals(PairingSaveOutcome.INVALID_CODE, PairingSession.outcomeOf(PairingVault.V3SaveResult.IdenticalSecretHalves))
        for (r in PairingVault.V3Refusal.entries) {
            val o = PairingSession.outcomeOf(PairingVault.V3SaveResult.Refused(r))
            assertTrue(o == PairingSaveOutcome.INVALID_CODE || o == PairingSaveOutcome.START_AGAIN)
        }
    }

    // --- key confirmation ------------------------------------------------------------------

    /**
     * The two phones derived DIFFERENT keys (here: the show-first side saved against a
     * substituted one-time key). The pending side cannot decrypt the ratchet-sealed
     * announce; after the grace it shows "pairing failed — start again" — not before,
     * and never silently.
     */
    @Test
    fun keyConfirmation_mismatchedKeys_failAfterTheBound_notBefore() {
        if (!up()) return
        val relay = RecordingLeasingRelay()
        val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)   // scans first: pending
        val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)
        assertEquals(PairingSaveOutcome.SAVED_V3, a.saveFrom(b.session!!.secretOnlyCode()!!, requireFull = false))
        val aFull = a.full()
        val swapped = aFull.replace(a.session!!.myEphemeralPubB64Url()!!, encodeBase64Url(x25519GenerateKeypair().publicKey))
        assertEquals(PairingSaveOutcome.SAVED_V3, b.saveFrom(swapped, requireFull = true))
        b.announce()
        a.mm.pollControlMessages(cid)
        assertNull(a.vault.getInboxIdForContact(cid, "outbound"), "the announce could not be read")
        val stamp = a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)]!!.toLong()
        assertFalse(MessageManager.pairingKeyConfirmationFailed(a.vault, cid, nowMs = stamp + MessageManager.KEY_CONFIRM_GRACE_MS - 1))
        assertTrue(MessageManager.pairingKeyConfirmationFailed(a.vault, cid, nowMs = stamp + MessageManager.KEY_CONFIRM_GRACE_MS))
        // A later failure does not move the stamp (the bound is from the FIRST refusal).
        b.announce(); relay.inner.expireLeases(); a.mm.pollControlMessages(cid)
        assertEquals(stamp, a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)]!!.toLong())
        // "Start again" = deleting the pending contact: nothing of it remains.
        a.vault.deleteContact(cid)
        assertNull(a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
    }

    @Test
    fun keyConfirmation_junkBeforeTheGenuineAnnounce_isCancelledByIt() {
        if (!up()) return
        val relay = RecordingLeasingRelay()
        val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)
        val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)
        assertEquals(PairingSaveOutcome.SAVED_V3, a.saveFrom(b.session!!.secretOnlyCode()!!, requireFull = false))
        // A relay puts a ratchet-shaped junk wire in front of everything.
        // RAT2-shaped (a RAT1 blob is refused before any decrypt for a RAT2 contact).
        relay.inner.deliver(V3Messaging.CTL_A, Rat2Header.MAGIC + ByteArray(120) { (it * 7).toByte() })
        a.mm.pollControlMessages(cid)
        assertNotNull(a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)]?.toLongOrNull(), "junk is stamped")
        assertEquals(PairingSaveOutcome.SAVED_V3, b.saveFrom(a.full(), requireFull = true))
        b.announce()
        a.mm.pollControlMessages(cid)
        assertEquals(MessageManager.KEY_CONFIRMED, a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
        assertFalse(MessageManager.pairingKeyConfirmationFailed(a.vault, cid, nowMs = Long.MAX_VALUE), "confirmed is sticky")
        relay.inner.deliver(V3Messaging.CTL_A, Rat2Header.MAGIC + ByteArray(120) { 5 })
        a.mm.pollControlMessages(cid)
        assertFalse(MessageManager.pairingKeyConfirmationFailed(a.vault, cid, nowMs = Long.MAX_VALUE))
    }

    /** A static-shaped (non-ratchet) wire nobody's keys open. */
    private fun staticJunk(seed: Int): ByteArray =
        ByteArray(120) { (it * 13 + seed).toByte() }.also { assertFalse(MessageManager.isRat2Wire(it)) }

    /**
     * The recording of a static wire is confined to the pairing wait: it never moves
     * a CONFIRMED contact, never stamps the show-first side (it has the peer's rows),
     * and an AUTHENTIC static chatty kind from a v3 peer (keyed by `ss'`) is not
     * mistaken for a legacy peer.
     */
    @Test
    fun keyConfirmation_staticWire_neverFlipsConfirmed_neverStampsTheAnnouncer_neverAnAuthenticChattyKind() {
        if (!up()) return
        // (1) A confirmed v3 pair: static junk on both control inboxes changes nothing.
        run {
            val relay = RecordingLeasingRelay()
            val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)
            val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)
            twoScan(a, b); talk(a, b)
            relay.inner.deliver(V3Messaging.CTL_A, staticJunk(1)); relay.inner.deliver(V3Messaging.CTL_B, staticJunk(2))
            a.mm.pollControlMessages(cid); b.mm.pollControlMessages(cid)
            for (d in listOf(a, b)) assertEquals(MessageManager.KEY_CONFIRMED, d.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
        }
        // (2) + (3) Mid-pairing, nothing confirmed yet.
        val relay = RecordingLeasingRelay()
        val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)   // pending
        val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)   // announcer
        assertEquals(PairingSaveOutcome.SAVED_V3, a.saveFrom(b.session!!.secretOnlyCode()!!, requireFull = false))
        assertEquals(PairingSaveOutcome.SAVED_V3, b.saveFrom(a.full(), requireFull = true))
        // 3.0: B's own status notices ride the ratchet (spec 3.5; before readiness a key
        // message goes instead, which would confirm the pairing here), so an AUTHENTIC
        // static chatty kind is modelled by sealing one under the row secret, as 2.0 sent it.
        relay.inner.deliver(V3Messaging.CTL_A, staticEnvelopeBytes(b.vault.getContact(cid)!!.sharedSecret, counter = 1,
            di = V3Messaging.CTL_A, ch = MessageManager.CHANNEL_TAG_CTL, extra = ""","k":"${MessageManager.CONTROL_KIND_PLEVEL}","b":"{}""""))
        a.mm.pollControlMessages(cid)
        assertNull(a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)], "an authentic static chatty kind is not a legacy peer")
        relay.inner.deliver(V3Messaging.CTL_B, staticJunk(3))
        b.mm.pollControlMessages(cid)
        assertNull(b.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)], "the announcer is not waiting for anything")
        assertFalse(b.mm.sendMaximumAnnouncement(cid, true), "before readiness a status notice is not sent")
        assertTrue(relay.posted.none { !MessageManager.isRat2Wire(it) }, "nothing static leaves")
        b.announce()
        a.mm.pollControlMessages(cid)
        assertEquals(MessageManager.KEY_CONFIRMED, a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
    }

    /** A PENDING v3 side: scanned the peer's secret-only code, holds no outbound row. */
    private fun pendingV3(): Pair<Dev, RecordingLeasingRelay> {
        val relay = RecordingLeasingRelay()
        val a = dev(relay, V3Messaging.IN_A, V3Messaging.CTL_A)
        val b = dev(relay, V3Messaging.IN_B, V3Messaging.CTL_B)
        assertEquals(PairingSaveOutcome.SAVED_V3, a.saveFrom(b.session!!.secretOnlyCode()!!, requireFull = false))
        assertNull(a.vault.getInboxIdForContact(cid, "outbound"), "pending")
        assertNull(a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)], "nothing seen yet")
        return a to relay
    }

    /**
     * Control inbox only: a static blob on the pending v3 side's TEXT inbox is not
     * counted. (Today the v3 birth lock already rejects every static text blob before
     * any decrypt, so this pins the outcome rather than the `Chan.CTL` guard itself.
     * No group inbox exists on a secret-only pending save.)
     */
    @Test
    fun keyConfirmation_staticBlobOnTheTextInbox_ofAPendingV3Side_isNotCounted() {
        if (!up()) return
        val (a, relay) = pendingV3()
        relay.inner.deliver(V3Messaging.IN_A, staticJunk(4))
        assertTrue(a.mm.pollMessages(cid).isEmpty())
        assertNull(a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
        assertFalse(MessageManager.pairingKeyConfirmationFailed(a.vault, cid, nowMs = Long.MAX_VALUE))
    }

    /** First stamp wins, with no same-millisecond loophole: a seeded old stamp is never moved. */
    @Test
    fun keyConfirmation_unopenableStaticBlob_neverMovesAnEarlierStamp() {
        if (!up()) return
        val (a, relay) = pendingV3()
        a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)] = "1000"
        relay.inner.deliver(V3Messaging.CTL_A, staticJunk(6))
        a.mm.pollControlMessages(cid)
        assertEquals("1000", a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
        assertTrue(MessageManager.pairingKeyConfirmationFailed(a.vault, cid))
    }

    /** "ok" with NO outbound row (seeded): an unopenable static blob never overwrites it. */
    @Test
    fun keyConfirmation_unopenableStaticBlob_neverOverwritesConfirmed_evenWithoutAnOutboundRow() {
        if (!up()) return
        val (a, relay) = pendingV3()
        a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)] = MessageManager.KEY_CONFIRMED
        relay.inner.deliver(V3Messaging.CTL_A, staticJunk(7))
        a.mm.pollControlMessages(cid)
        assertEquals(MessageManager.KEY_CONFIRMED, a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
        assertFalse(MessageManager.pairingKeyConfirmationFailed(a.vault, cid, nowMs = Long.MAX_VALUE))
    }

    /** Android semantics: a marker read that THROWS is not "absent" — nothing is stamped. */
    @Test
    fun keyConfirmation_unopenableStaticBlob_whenTheMarkerReadThrows_stampsNothing() {
        if (!up()) return
        val (a, relay) = pendingV3()
        a.vault.hookedKey = MessageManager.drKeyConfirmKey(cid)
        a.vault.hook = { throw IllegalStateException("read failed") }
        relay.inner.deliver(V3Messaging.CTL_A, staticJunk(8))
        a.mm.pollControlMessages(cid)
        assertNull(a.vault.inner.meta[MessageManager.drKeyConfirmKey(cid)])
    }

    @Test
    fun keyConfirmation_neverForALegacyContact_orWithNothingSeen() {
        if (!up()) return
        val v = InMemoryVault()
        v.insertContact(ContactRecord(cid, ByteArray(32) { 1 }, 0, "l", 0L))
        v.putMeta(MessageManager.drKeyConfirmKey(cid), "0")
        assertFalse(MessageManager.pairingKeyConfirmationFailed(v, cid, nowMs = Long.MAX_VALUE), "legacy contact")
        val w = InMemoryVault()
        w.insertContact(ContactRecord(cid, ByteArray(32) { 1 }, 0, "v", 0L, ratchetBootstrapV3 = true))
        assertFalse(MessageManager.pairingKeyConfirmationFailed(w, cid, nowMs = Long.MAX_VALUE), "nothing seen yet")
        w.putMeta(MessageManager.drKeyConfirmKey(cid), "garbage")
        assertFalse(MessageManager.pairingKeyConfirmationFailed(w, cid, nowMs = Long.MAX_VALUE), "unreadable marker")
    }

    // --- the refutation fix: a stored state that is not base64 ------------------------------

    @Test
    fun aStoredStateThatIsNotBase64_isProvenLost_notUnavailableForever() {
        if (!up()) return
        val p = V3Messaging.pair()
        p.a.vault.inner.meta[p.a.stateKey] = "!!! not base64 !!!"
        assertFalse(p.a.mm.sendMessage(cid, "x"))
        assertTrue(p.a.mm.secureChannelLost(cid), "a stable undecodable value is proven corrupt — 'pair again', not a silent dead end")
        assertEquals("!!! not base64 !!!", p.a.vault.inner.meta[p.a.stateKey], "and left untouched")
    }

    @Test
    fun aNonBase64ValueThatChangesBetweenReads_isOnlyUnavailable() {
        if (!up()) return
        val p = V3Messaging.pair()
        var n = 0
        p.a.vault.hookedKey = p.a.stateKey
        p.a.vault.hook = { n++; "!!! junk $n !!!" }
        assertFalse(p.a.mm.sendMessage(cid, "x"))
        assertFalse(p.a.mm.secureChannelLost(cid))
    }
}
