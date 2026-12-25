package com.vg.run

import kotlin.test.Test
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Purge-list coverage for every 3.0 birth: what a QR pairing, an upgrade in place and a
// conversation after either write under the contact id is in the single purge list
// ([ratchetMetaKeysForContact], iterated by both platforms' deleteContact) or is the
// 3.0 row mark, and a delete leaves nothing of it. The introduction birth is covered the
// same way in Rat2IntroductionTest.
// ---------------------------------------------------------------------------
class Rat2BirthPurgeTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()
    private val cid = V3Messaging.CID

    private fun converse(p: V3Messaging) {
        repeat(2) { i ->
            assertTrue(p.a.mm.sendMessage(cid, "a$i")); p.b.mm.pollMessages(cid)
            assertTrue(p.b.mm.sendMessage(cid, "b$i")); p.a.mm.pollMessages(cid)
        }
        assertTrue(p.a.mm.sendDirectControl(cid, MessageManager.CONTROL_KIND_REFERRAL_OFFER, "{}"))
        p.b.mm.pollControlMessages(cid)
    }

    private fun assertCoveredAndPurged(p: V3Messaging, birth: String) {
        val purge = ratchetMetaKeysForContact(cid).toSet() + V3FirstUnlock.rowMarkKey(cid)
        val retired = retiredRatchetMetaKeysForContact(cid).toSet()
        // Any key that names the contact, whatever separator, prefix or suffix surrounds the id.
        fun namesContact(k: String) = k.contains(cid)
        for (d in listOf(p.a, p.b)) {
            val written = d.vault.inner.meta.keys.filter(::namesContact)
            assertTrue(written.isNotEmpty(), "$birth: the filter sees the contact's keys")
            for (k in written) assertTrue(k in purge, "$birth: $k is in the shared purge list")
            // 3.0 writes none of the keys the first unlock removes as retired.
            for (k in written) assertTrue(k !in retired, "$birth: $k is written by 3.0 but listed as retired")
            d.vault.deleteContact(cid)
            assertTrue(d.vault.inner.meta.keys.none(::namesContact), "$birth: no residue")
        }
    }

    @Test
    fun aQrBirth_writesOnlyPurgeListedKeys_andADeleteLeavesNone() {
        if (!up()) return
        val p = V3Messaging.pair().settle()
        converse(p)
        assertCoveredAndPurged(p, "qr")
    }

    @Test
    fun anUpgradeBirth_writesOnlyPurgeListedKeys_andADeleteLeavesNone() {
        if (!up()) return
        val p = V3Messaging.pair(twoPointOh = true)
        for (d in listOf(p.a, p.b)) assertTrue(V3FirstUnlock.run(d.vault).proven)
        val a = MessageManager(p.a.vault, "http://relay.test", p.relay).syncAcks()
        val b = MessageManager(p.b.vault, "http://relay.test", p.relay).syncAcks()
        Rat2Births.settle(a, p.a.vault, cid, b, p.b.vault)
        val q = V3Messaging(p.relay, V3Device(p.a.vault, a, p.a.half, p.a.ekPub, null, p.a.ekPrivHandedOver),
            V3Device(p.b.vault, b, p.b.half, p.b.ekPub, null, p.b.ekPrivHandedOver), p.ssHalves)
        converse(q)
        assertCoveredAndPurged(q, "upgrade")
    }
}
