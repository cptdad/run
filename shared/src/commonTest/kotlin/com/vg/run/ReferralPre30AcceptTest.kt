package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// An introduction a 2.0 app accepted but never finished leaves a pending `ref_p` record
// in the 2.0 form (no `bv`, or no ML-KEM key). 3.0 can never finalize it, so the first
// rehydrate settles it on that positive evidence: the record and its handshake records are
// removed, the introduction id is blocked (a re-delivered offer is dropped), and nothing
// is sent. The same after a move: the record travels in the bundle and is settled on the
// new phone's first rehydrate.
// ---------------------------------------------------------------------------
class ReferralPre30AcceptTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()

    /** [raw] in the 2.0 form: without the ML-KEM fields, or also without `bv`. */
    private fun twoPointOhForm(raw: String, dropBootstrap: Boolean): String {
        var out = raw
        for (f in listOf("ks", "kp")) {
            out = out.replace(Regex(",\"$f\":\"[^\"]*\""), "").replace(Regex("\"$f\":\"[^\"]*\","), "")
        }
        if (dropBootstrap) out = out.replace(Regex(",\"bv\":\"[^\"]*\""), "").replace(Regex("\"bv\":\"[^\"]*\","), "")
        return out
    }

    /** A staged introduction whose B side's pending accept is rewritten into the 2.0 form. */
    private fun staged(dropBootstrap: Boolean): V3Referral {
        val r = V3Referral.stage()
        val key = ReferralMetaKeys.ACCEPT_PREFIX + r.introId
        val raw = assertNotNull(r.b.inner.meta[key], "precondition: a pending accept")
        assertTrue(!storedAcceptIsPre30Form(raw), "precondition: staged by 3.0")
        val old = twoPointOhForm(raw, dropBootstrap)
        assertTrue(storedAcceptIsPre30Form(old), "the rewrite is the 2.0 form")
        r.b.inner.meta[key] = old
        return r
    }

    private fun assertSettled(vault: InMemoryVault, introId: String, rm: ReferralManager, relay: RecordingLeasingRelay) {
        assertNull(vault.meta[ReferralMetaKeys.ACCEPT_PREFIX + introId], "the 2.0 accept is removed")
        assertTrue(vault.meta.keys.none { it.startsWith("ref_") && it.endsWith(introId) }, "no handshake record of it is left")
        assertTrue(relay.posted.isEmpty(), "nothing is sent")
        // Blocked: the introducer's offer, delivered again, is dropped.
        rm.handleControl(V3Referral.INTRODUCER, MessageManager.CONTROL_KIND_REFERRAL_OFFER, referralOfferJson(introId, "Running Fox"))
        assertTrue(rm.pendingOffers().none { it.introId == introId }, "the introduction id is blocked")
        assertNull(vault.contacts[ReferralManager.referredContactIdFor(introId)], "no contact")
    }

    @Test
    fun aPending20FormAccept_isRefusedAndCleanedAtRehydrate_andNothingIsSent() {
        if (!up()) return
        for (dropBootstrap in listOf(false, true)) {
            val r = staged(dropBootstrap)
            val relay = RecordingLeasingRelay()
            val mm = MessageManager(r.b.vault, "http://relay.test", relay).syncAcks()
            val rm = ReferralManager(r.b.vault) { mm }
            assertSettled(r.b.inner, r.introId, rm, relay)
            // The peer's accept arriving later finalizes nothing either.
            rm.handleControl(V3Referral.INTRODUCER, MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, r.c.acceptBody)
            assertNull(r.b.inner.contacts[r.cid], "dropBootstrap=$dropBootstrap")
        }
    }

    @Test
    fun aPending20FormAccept_carriedByAMove_isRefusedAndCleanedAtTheFirstRehydrate() {
        if (!up()) return
        val r = staged(dropBootstrap = false)
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, VaultSnapshotIo.export(r.b.vault), MoveConstants.COUNTER_JUMP, "bundle-x", firstUnlockWork = true)
        assertNotNull(fresh.inner.meta[ReferralMetaKeys.ACCEPT_PREFIX + r.introId], "precondition: the record travelled")
        val relay = RecordingLeasingRelay()
        val mm = MessageManager(fresh, "http://relay.test", relay).syncAcks()
        val rm = ReferralManager(fresh) { mm }
        assertSettled(fresh.inner, r.introId, rm, relay)
    }

    private fun queued(vault: InMemoryVault): Map<String, String> =
        vault.meta.filterKeys { it.startsWith(RelayPurgeQueue.PREFIX) }
            .map { (k, v) -> k.removePrefix(RelayPurgeQueue.PREFIX) to v.substringAfter('|') }.toMap()

    /**
     * The inboxes this side minted for the refused introduction (main, control, and a 2.0
     * record's group inbox) are owed a relay delete: queued, never sent at rehydrate, and the
     * control sweep deletes them. A failed queue write keeps everything for the next start.
     */
    @Test
    fun aRefused20FormAccept_queuesTheRelayDeleteOfTheInboxesWeMintedForIt() {
        if (!up()) return
        val r = staged(dropBootstrap = true)
        val key = ReferralMetaKeys.ACCEPT_PREFIX + r.introId
        val gi = "G".repeat(32)
        val gr = encodeBase64Url(ByteArray(32) { 7 })
        // A 2.0 record also minted a group inbox (`gi`/`gr`/`gw`/`gx`).
        r.b.inner.meta[key] = r.b.inner.meta.getValue(key).replaceFirst("{", "{\"gi\":\"$gi\",\"gr\":\"$gr\",\"gw\":\"$gr\",\"gx\":\"5\",")
        val rec = assertNotNull(decodeStoredAccept(r.b.inner.meta.getValue(key)))
        val expected = mapOf(
            rec.minted.main.inboxId to rec.minted.main.readCapability,
            rec.minted.ctl.inboxId to rec.minted.ctl.readCapability,
            gi to gr,
        )

        // A failed queue write: nothing settled, the record stays for the next start.
        val refusing = object : VaultDatabase by r.b.vault {
            override fun putMeta(key: String, value: String) {
                if (key.startsWith(RelayPurgeQueue.PREFIX)) throw IllegalStateException("refused")
                r.b.vault.putMeta(key, value)
            }
        }
        ReferralManager(refusing) { null }
        assertNotNull(r.b.inner.meta[key], "kept: no own inbox is forgotten unowed")
        assertTrue(queued(r.b.inner).isEmpty())

        val relay = RecordingLeasingRelay()
        val mm = MessageManager(r.b.vault, "http://relay.test", relay).syncAcks()
        val rm = ReferralManager(r.b.vault) { mm }
        assertEquals(expected, queued(r.b.inner))
        assertSettled(r.b.inner, r.introId, rm, relay)
        val deletes = RecordingRelayHttp().apply { script(HttpResult(204, "", true), HttpResult(204, "", true), HttpResult(204, "", true)) }
        assertEquals(3, MessageManager(r.b.vault, "http://relay.test", deletes).runQueuedRelayPurges(), "the control sweep deletes them")
        assertEquals(expected.keys, deletes.calls.map { it.url.substringAfter("/inbox/").substringBefore('/').substringBefore('?') }.toSet())
        assertTrue(queued(r.b.inner).isEmpty())
    }

    @Test
    fun a30FormAccept_isKept() {
        if (!up()) return
        val r = V3Referral.stage()
        val key = ReferralMetaKeys.ACCEPT_PREFIX + r.introId
        val raw = assertNotNull(r.b.inner.meta[key])
        ReferralManager(r.b.vault) { null }
        assertEquals(raw, r.b.inner.meta[key], "a 3.0 accept is left for its finalize")
    }
}
