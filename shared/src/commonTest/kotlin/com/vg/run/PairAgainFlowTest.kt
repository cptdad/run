package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// "Pair again" through the real shared pairing session and the real MessageManager, in
// the order the in-app guide gives: pair again → check the new contact works both ways →
// delete the old one. In 3.0 the contact paired again is a 3.0 contact: one upgraded in
// place from 2.0 (birth UPGRADE), or one whose secure channel is lost.
//
// Pairing again is NOT an in-place upgrade: it makes a second, independent contact born
// by the QR pairing on RAT2 (RepairWhileAlreadyPairedTest pins the independence). These
// tests pin what the guide tells the user:
//  - a cancelled pair-again leaves the existing contact usable;
//  - a completed pair-again is a new RAT2 row born by the QR pairing, and its first text
//    from either side rides the ratchet; the old contact keeps working until it is deleted;
//  - pairing again onto a contact whose channel is lost makes the same new row;
//  - pairing again with a build that has no one-time key exchange is refused and
//    changes nothing;
//  - the new pairing's lost-state rule is unchanged (the send is refused).
// ---------------------------------------------------------------------------
class PairAgainFlowTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()   // 3.0: every QR pairing is born on RAT2
    private val r = V3Messaging.READ_CAP
    private val wc = V3Messaging.WRITE_CAP
    private fun texts(l: List<ReceivedMessage>) = l.map { it.text }

    /** One phone: its vault and its session manager on the shared relay. */
    private class Phone(val vault: V3TestVault, val mm: MessageManager)

    private class World(val relay: RecordingLeasingRelay, val a: Phone, val b: Phone)

    /**
     * Two phones that share [OLD], a pairing made by 2.0 and upgraded in place by the first
     * 3.0 unlock, its key exchange settled by the apps' drains.
     */
    private fun withUpgradedPairing(): World {
        val relay = RecordingLeasingRelay()
        val p = V3Messaging.pair(twoPointOh = true, relay = relay)
        for (d in listOf(p.a, p.b)) assertTrue(V3FirstUnlock.run(d.vault).proven, "the first 3.0 unlock upgrades the pairing")
        fun mm(v: VaultDatabase) = MessageManager(v, "http://relay.test", relay).syncAcks()
        val w = World(relay, Phone(p.a.vault, mm(p.a.vault)), Phone(p.b.vault, mm(p.b.vault)))
        Rat2Births.settle(w.a.mm, w.a.vault, OLD, w.b.mm, w.b.vault)
        assertEquals(Rat2Birth.UPGRADE, birth(w.a, OLD)); assertEquals(Rat2Birth.UPGRADE, birth(w.b, OLD))
        return w
    }

    private fun talk(x: Phone, y: Phone, id: String, tag: String) {
        assertTrue(x.mm.sendMessage(id, "$tag x→y")); assertEquals(listOf("$tag x→y"), texts(y.mm.pollMessages(id)))
        assertTrue(y.mm.sendMessage(id, "$tag y→x")); assertEquals(listOf("$tag y→x"), texts(x.mm.pollMessages(id)))
    }

    /** How the contact's stored RAT2 state was born (QR pairing, introduction, upgrade). */
    private fun birth(p: Phone, id: String): Rat2Birth {
        val raw = assertNotNull(p.vault.inner.meta[VaultRatchetStore.stateKey(id, MessageManager.RATCHET_TEXT_CHANNEL)])
        return assertNotNull(DoubleRatchet.deserialize(decodeBase64(raw)).rat2Status(), "a RAT2 state").birth
    }

    /** Every field of a row except identity-free formatting, secret included (as base64). */
    private fun rowPrint(c: ContactRecord) = listOf(
        c.contactId, encodeBase64(c.sharedSecret), c.alias, c.mnemonic, c.trustLevel, c.aliasLastRotated,
        c.outboundCounter, c.inboundCounter, c.inboundEpoch, c.outboundCtlCounter, c.inboundCtlCounter,
        c.outboundGrpCounter, c.inboundGrpCounter, c.vouchedByContactId, c.vouchedAt, c.ratchetBootstrapV3,
    )

    private fun oldPrint(v: V3TestVault) = Triple(
        rowPrint(v.inner.contacts.getValue(OLD)),
        v.inner.inboxes.filter { it.contactId == OLD }.map { Triple(it.inboxId, it.direction, it.cap) },
        // The contact-gain mark (contract 6.3, GroupV2ContactGain) is a singleton that names no
        // contact: a save writes it, and it is not part of the old pairing. Nor is the relay-purge
        // queue entry a delete of the new pairing leaves for its own inboxes.
        v.inner.meta.filterKeys { k ->
            NEW !in k && k != GroupV2MetaKeys.CONTACTS_GAINED && listOf(NEW_IN_A, NEW_CTL_A, NEW_IN_B, NEW_CTL_B).none { it in k }
        },
    )

    /**
     * The two-scan pair-again on a fresh session per phone: A scans B's secret-only
     * code (A is the pending side), B scans A's full code and announces, A applies it.
     */
    private fun pairAgain(w: World): Pair<PairingSaveOutcome, PairingSaveOutcome> {
        val sA = PairingSession.start()
        val sB = PairingSession.start()
        val scanA = assertNotNull(sA.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        val oA = sA.save(w.a.vault, NEW, scanA, NEW_IN_A, r, NEW_CTL_A, r, alias = "new")
        val scanB = assertNotNull(sB.parsePeerCode(sA.fullCode(NEW_IN_A, wc, NEW_CTL_A, wc)!!, NEW_IN_B, requireFull = true))
        val oB = sB.save(w.b.vault, NEW, scanB, NEW_IN_B, r, NEW_CTL_B, r, alias = "new")
        sB.end()
        sA.end()
        assertTrue(w.b.mm.sendInboxAnnounce(NEW, NEW_IN_B, wc, NEW_CTL_B, wc), "B's announce leaves")
        w.a.mm.pollControlMessages(NEW)
        assertNotNull(w.a.vault.getInboxIdForContact(NEW, "outbound"), "the pending side applied the announce")
        return oA to oB
    }

    // --- a cancelled pair-again ---------------------------------------------------------

    @Test
    fun aPairAgainAbandonedBeforeTheSave_changesNothing_andTheOldContactStillWorks() {
        if (!up()) return
        val w = withUpgradedPairing()
        talk(w.a, w.b, OLD, "before")
        val printA = oldPrint(w.a.vault); val printB = oldPrint(w.b.vault)
        val allMetaA = w.a.vault.inner.meta.toMap()

        // Both open Add contact, A scans B's code, then they give up (back out / leave).
        val sA = PairingSession.start(); val sB = PairingSession.start()
        assertNotNull(sA.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        sA.end(); sB.end()

        assertEquals(printA, oldPrint(w.a.vault)); assertEquals(printB, oldPrint(w.b.vault))
        assertEquals(allMetaA, w.a.vault.inner.meta, "nothing at all was written")
        assertEquals(1, w.a.vault.getAllContacts().size)
        assertEquals(Rat2Birth.UPGRADE, birth(w.a, OLD))
        talk(w.a, w.b, OLD, "after")
    }

    @Test
    fun aPairAgainCancelledAfterTheSave_deletesOnlyTheNewContact_andTheOldOneStillWorks() {
        if (!up()) return
        val w = withUpgradedPairing()
        talk(w.a, w.b, OLD, "before")
        val printA = oldPrint(w.a.vault)

        // A saved the half-done pairing ("Almost there"), then tapped Cancel pairing /
        // Start again: the screens delete exactly the pending contact through the
        // shared delete path.
        val sA = PairingSession.start(); val sB = PairingSession.start()
        val scan = assertNotNull(sA.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        assertEquals(PairingSaveOutcome.SAVED_V3, sA.save(w.a.vault, NEW, scan, NEW_IN_A, r, NEW_CTL_A, r, alias = "new"))
        assertEquals(2, w.a.vault.getAllContacts().size)
        assertTrue(deleteContactAndPurgeRelay(w.a.vault, null, NEW))
        sA.end(); sB.end()

        assertNull(w.a.vault.getContact(NEW))
        assertEquals(printA, oldPrint(w.a.vault), "the old row, its inboxes and its meta are untouched")
        assertTrue(w.a.vault.inner.meta.keys.none { NEW in it }, "no residue of the cancelled pairing")
        talk(w.a, w.b, OLD, "after")
    }

    // --- a completed pair-again ---------------------------------------------------------

    @Test
    fun aCompletedPairAgain_ontoAnUpgradedContact_isANewQrBornRat2Row_andTheOldOneWorksUntilDeleted() {
        if (!up()) return
        val w = withUpgradedPairing()
        talk(w.a, w.b, OLD, "old")
        val from = w.relay.posted.size

        assertEquals(PairingSaveOutcome.SAVED_V3 to PairingSaveOutcome.SAVED_V3, pairAgain(w))
        for (p in listOf(w.a, w.b)) {
            assertTrue(p.vault.getContact(NEW)!!.ratchetBootstrapV3)
            assertEquals(Rat2Birth.QR_PAIRING, birth(p, NEW), "a new row born by the QR pairing")
        }
        assertEquals(Rat2Birth.UPGRADE, birth(w.a, OLD), "the old contact is not changed by the new pairing")
        assertEquals("", w.a.vault.getContact(NEW)!!.mnemonic, "the new contact starts with no memory note")

        // RAT2: the apps' own drains finish the key exchange first (no user action).
        Rat2Births.settle(w.a.mm, w.a.vault, NEW, w.b.mm, w.b.vault)
        // The FIRST text on the new contact, from each side, is a ratchet message.
        assertTrue(w.a.mm.sendMessage(NEW, "first from A"))
        assertEquals(listOf("first from A"), texts(w.b.mm.pollMessages(NEW)))
        assertTrue(w.b.mm.sendMessage(NEW, "first from B"))
        assertEquals(listOf("first from B"), texts(w.a.mm.pollMessages(NEW)))
        val sinceRepair = w.relay.posted.drop(from)
        assertTrue(sinceRepair.isNotEmpty())
        assertTrue(sinceRepair.all { MessageManager.isRat2Wire(it) }, "nothing on the static envelope (nor RAT1) since the pair-again")

        // Step 3 of the guide: the old contact still works, then both delete it.
        talk(w.a, w.b, OLD, "still")
        for (p in listOf(w.a, w.b)) {
            assertTrue(deleteContactAndPurgeRelay(p.vault, null, OLD))
            assertTrue(p.vault.inner.meta.keys.none { it.endsWith("/$OLD") || it.contains("/$OLD/") }, "no residue of the old pairing")
        }
        talk(w.a, w.b, NEW, "after delete")
        assertEquals(Rat2Birth.QR_PAIRING, birth(w.a, NEW))
    }

    /** Older-pairing sunset: B runs a build without the one-time key exchange — A refuses its code. */
    @Test
    fun pairingAgainWithAnOlderBuild_isRefused_andTheOldContactStillWorks() {
        if (!up()) return
        val w = withUpgradedPairing()
        val before = oldPrint(w.a.vault)
        val sA = PairingSession.start()
        val scanA = assertNotNull(
            sA.parsePeerCode(PairingPayload.buildSecretOnly(encodeBase64(generateSecureRandom(32))), NEW_IN_A, requireFull = false)
        )
        val oA = sA.save(w.a.vault, NEW, scanA, NEW_IN_A, r, NEW_CTL_A, r, alias = "new")
        sA.end()
        assertEquals(PairingSaveOutcome.OLDER_REFUSED, oA)
        assertFalse(PairAgain.replacesOld(oA))
        assertNull(w.a.vault.getContact(NEW), "no new older contact")
        assertEquals(before, oldPrint(w.a.vault))
        talk(w.a, w.b, OLD, "old still")
    }

    // --- "Pair again" replacing the contact (owner order 2026-12-05) ---------------------

    /** Gives A's old contact a name, a memory note, a trust level, a vouch and some ratchet meta. */
    private fun dressOldContactOnA(w: World): ContactRecord {
        val dressed = w.a.vault.inner.contacts.getValue(OLD).copy(
            alias = "Quiet Fox", mnemonic = "met at the harbour", trustLevel = 3,
            vouchedByContactId = "introducer", vouchedAt = 77L,
        )
        w.a.vault.inner.contacts[OLD] = dressed
        w.a.vault.inner.meta[VaultRatchetStore.stateKey(OLD, MessageManager.RATCHET_TEXT_CHANNEL)] = "old-state"
        w.a.vault.inner.meta.remove(GroupV2MetaKeys.CONTACTS_GAINED)
        return dressed
    }

    /** What the screens do around `PairingSession.save`: carry over, save, then (only then) retire the old one. */
    private fun savePairingAgain(
        phone: Phone, session: PairingSession, scan: PairingScan, oldId: String,
        myIn: String = NEW_IN_A, myCtl: String = NEW_CTL_A,
    ): PairingSaveOutcome {
        val old = assertNotNull(phone.vault.getContact(oldId))
        val carry = PairAgain.carryOver(old)
        val outcome = session.save(
            phone.vault, NEW, scan, myIn, r, myCtl, r, alias = carry.alias, mnemonic = carry.mnemonic,
        )
        if (PairAgain.replacesOld(outcome)) assertTrue(deleteContactAndPurgeRelay(phone.vault, null, oldId))
        return outcome
    }

    @Test
    fun aCompletedPairAgain_replacesTheOldContact_carryingOnlyTheNameAndTheNote() {
        if (!up()) return
        val w = withUpgradedPairing()
        dressOldContactOnA(w)

        val sA = PairingSession.start(); val sB = PairingSession.start()
        val scanA = assertNotNull(sA.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        assertEquals(PairingSaveOutcome.SAVED_V3, savePairingAgain(w.a, sA, scanA, OLD))
        val scanB = assertNotNull(sB.parsePeerCode(sA.fullCode(NEW_IN_A, wc, NEW_CTL_A, wc)!!, NEW_IN_B, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, sB.save(w.b.vault, NEW, scanB, NEW_IN_B, r, NEW_CTL_B, r, alias = "plain"))
        sA.end(); sB.end()

        val v = w.a.vault
        assertEquals(listOf(NEW), v.getAllContacts().map { it.contactId }, "exactly one contact: the new one")
        assertNull(v.getContact(OLD))
        val fresh = assertNotNull(v.getContact(NEW))
        assertTrue(fresh.contactId != OLD)
        assertEquals("Quiet Fox", fresh.alias); assertEquals("met at the harbour", fresh.mnemonic)
        assertTrue(fresh.ratchetBootstrapV3, "the new pairing is the current one")
        // Nothing but name and note came across: same trust as a plain pairing, no vouch, fresh counters.
        assertEquals(assertNotNull(w.b.vault.getContact(NEW)).trustLevel, fresh.trustLevel)
        assertNull(fresh.vouchedByContactId); assertEquals(0L, fresh.vouchedAt)
        assertEquals(0L, fresh.outboundCounter); assertEquals(0L, fresh.inboundCounter)
        // Nothing keyed by the old id survives.
        assertTrue(v.inner.meta.keys.none { OLD in it }, "no meta of the old id")
        assertTrue(v.inner.inboxes.none { it.contactId == OLD }, "no inbox of the old id")
        assertNotNull(v.inner.meta[GroupV2MetaKeys.CONTACTS_GAINED], "the relay-group contact gain is marked")
    }

    @Test
    fun aPairAgainThatFailsOrIsCancelled_leavesTheOldContactAloneAndSavesNothing() {
        if (!up()) return
        val w = withUpgradedPairing()
        dressOldContactOnA(w)
        val before = oldPrint(w.a.vault)
        val sB = PairingSession.start()

        // A session that is over answers START_AGAIN: nothing saved, nothing deleted.
        val ended = PairingSession.start()
        val scan = assertNotNull(ended.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        ended.end()
        assertEquals(PairingSaveOutcome.START_AGAIN, savePairingAgain(w.a, ended, scan, OLD))

        // An unusable peer secret answers INVALID_CODE: same.
        val live = PairingSession.start()
        val scan2 = assertNotNull(live.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        assertEquals(PairingSaveOutcome.INVALID_CODE, savePairingAgain(w.a, live, scan2.copy(secretB64 = "not base64 !"), OLD))
        live.end(); sB.end()

        assertEquals(before, oldPrint(w.a.vault), "the old contact, its inboxes and its meta are untouched")
        assertEquals(listOf(OLD), w.a.vault.getAllContacts().map { it.contactId })
        assertEquals("met at the harbour", assertNotNull(w.a.vault.getContact(OLD)).mnemonic)
        assertNull(w.a.vault.getContact(NEW))
    }

    // --- D-02: pairing again never ends with a weaker pairing -----------------------------

    @Test
    fun d02_aPairAgainOfACurrentContact_withAnOlderBuild_isRefused_andNothingChanges() {
        if (!up()) return
        val w = withUpgradedPairing()
        dressOldContactOnA(w)
        val before = oldPrint(w.a.vault)
        val sA = PairingSession.start()
        val scan = assertNotNull(
            sA.parsePeerCode(PairingPayload.buildSecretOnly(encodeBase64(generateSecureRandom(32))), NEW_IN_A, requireFull = false)
        )
        val outcome = savePairingAgain(w.a, sA, scan, OLD)
        assertEquals(PairingSaveOutcome.OLDER_REFUSED, outcome)
        assertFalse(PairAgain.replacesOld(outcome))
        assertEquals(before, oldPrint(w.a.vault), "the old contact, its inboxes and its meta are untouched")
        assertEquals(listOf(OLD), w.a.vault.getAllContacts().map { it.contactId })
        assertNull(w.a.vault.getContact(NEW))
        assertTrue(w.a.vault.inner.meta.keys.none { NEW in it }, "no residue of the refused pairing")

        // The session was not spent by the refusal: a code with a one-time key completes it.
        val sB = PairingSession.start()
        val scan2 = assertNotNull(sA.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        assertEquals(PairingSaveOutcome.SAVED_V3, savePairingAgain(w.a, sA, scan2, OLD))
        sA.end(); sB.end()
        assertEquals(listOf(NEW), w.a.vault.getAllContacts().map { it.contactId })
        assertTrue(w.a.vault.getContact(NEW)!!.ratchetBootstrapV3)
    }

    @Test
    fun d02_retire_keepsACurrentContact_whenTheNewOneIsAnOlderPairing() {
        if (!up()) return
        val w = withUpgradedPairing()
        // A new OLDER contact exists beside the old one (a caller that got past the save rule —
        // the save refuses it since the older-pairing sunset; e.g. one that came in by a move).
        w.a.vault.inner.contacts[NEW] = w.a.vault.inner.contacts.getValue(OLD).copy(contactId = NEW, ratchetBootstrapV3 = false)
        assertFalse(PairAgain.retire(w.a.vault, null, null, OLD, NEW), "the delete itself refuses the downgrade")
        assertNotNull(w.a.vault.getContact(OLD))
    }

    // --- pairing again onto a contact whose secure channel is lost ------------------------

    @Test
    fun aCompletedPairAgain_ontoALostContact_isANewQrBornRat2Row_andReplacesIt() {
        if (!up()) return
        val w = withUpgradedPairing()
        val stateKey = VaultRatchetStore.stateKey(OLD, MessageManager.RATCHET_TEXT_CHANNEL)
        w.a.vault.inner.meta[stateKey] = encodeBase64(ByteArray(48) { if (it == 0) DoubleRatchet.SER_VERSION_RAT2 else (it * 7 + 3).toByte() })
        assertFalse(w.a.mm.sendMessage(OLD, "after corruption"))
        // Proven corrupt by the load of the next receive.
        assertTrue(w.b.mm.sendMessage(OLD, "to a corrupt state")); w.a.mm.pollMessages(OLD)
        assertTrue(w.a.mm.secureChannelLost(OLD), "precondition: the old contact's channel is lost")

        val sA = PairingSession.start(); val sB = PairingSession.start()
        val scanA = assertNotNull(sA.parsePeerCode(sB.secretOnlyCode()!!, NEW_IN_A, requireFull = false))
        assertEquals(PairingSaveOutcome.SAVED_V3, savePairingAgain(w.a, sA, scanA, OLD))
        val scanB = assertNotNull(sB.parsePeerCode(sA.fullCode(NEW_IN_A, wc, NEW_CTL_A, wc)!!, NEW_IN_B, requireFull = true))
        assertEquals(PairingSaveOutcome.SAVED_V3, savePairingAgain(w.b, sB, scanB, OLD, myIn = NEW_IN_B, myCtl = NEW_CTL_B))
        sA.end(); sB.end()
        assertTrue(w.b.mm.sendInboxAnnounce(NEW, NEW_IN_B, wc, NEW_CTL_B, wc), "B's announce leaves")
        w.a.mm.pollControlMessages(NEW)

        for (p in listOf(w.a, w.b)) {
            assertEquals(listOf(NEW), p.vault.getAllContacts().map { it.contactId }, "the lost contact is replaced")
            assertEquals(Rat2Birth.QR_PAIRING, birth(p, NEW))
            assertTrue(p.vault.inner.meta.keys.none { OLD in it }, "nothing of the lost contact survives")
        }
        assertFalse(w.a.mm.secureChannelLost(NEW))
        Rat2Births.settle(w.a.mm, w.a.vault, NEW, w.b.mm, w.b.vault)
        talk(w.a, w.b, NEW, "new")
    }

    // --- the new pairing keeps the lost-state rule ----------------------------------------

    @Test
    fun afterAPairAgain_aLostStateStillRefusesTheSend_andTheLabelStaysCurrent() {
        if (!up()) return
        val w = withUpgradedPairing()
        pairAgain(w)
        Rat2Births.settle(w.a.mm, w.a.vault, NEW, w.b.mm, w.b.vault)
        val stateKey = VaultRatchetStore.stateKey(NEW, MessageManager.RATCHET_TEXT_CHANNEL)

        // Absent state: the send fails, nothing is posted, nothing falls back to static.
        val saved = assertNotNull(w.a.vault.inner.meta.remove(stateKey))
        var posts = w.relay.posted.size
        assertFalse(w.a.mm.sendMessage(NEW, "no state"))
        assertEquals(posts, w.relay.posted.size)
        w.a.vault.inner.meta[stateKey] = saved

        // Proven corrupt: latched lost, still refused, still "Current" (kind is not health).
        w.a.vault.inner.meta[stateKey] = encodeBase64(ByteArray(48) { if (it == 0) DoubleRatchet.SER_VERSION_RAT2 else (it * 7 + 3).toByte() })
        posts = w.relay.posted.size
        assertFalse(w.a.mm.sendMessage(NEW, "after corruption"))
        assertEquals(posts, w.relay.posted.size, "never on the static envelope")
        // Proven corrupt by the load of the next receive.
        assertTrue(w.b.mm.sendMessage(NEW, "to a corrupt state")); w.a.mm.pollMessages(NEW)
        assertTrue(w.a.mm.secureChannelLost(NEW))
        assertTrue(w.a.vault.getContact(NEW)!!.ratchetBootstrapV3, "the row stays a 3.0 contact (lost is not a kind)")
        // The old pairing is a different contact and is unaffected.
        talk(w.a, w.b, OLD, "old still")
    }

    private companion object {
        const val OLD = V3Messaging.CID
        const val NEW = "c-new"
        val NEW_IN_A = "J".repeat(32)
        val NEW_IN_B = "K".repeat(32)
        val NEW_CTL_A = "j".repeat(32)
        val NEW_CTL_B = "k".repeat(32)
    }
}
