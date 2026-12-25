package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Control drain order on 3.0: the introducer's two messages to an introducee (the offer, then
// the other side's accept it relays) both ride the RAT2 ratchet onto the introducee's control
// inbox. Nothing on the receive side sorts them any more, so a relay that serves the relayed
// accept BEFORE the offer is taken in that order: the accept names an introduction this side
// has not heard of, is dropped and acknowledged; the offer that follows is taken as usual.
// The relayed accept does not come back (the introducer relays a leg once), so this
// introduction never completes on this side. No crash, no new contact, no state latch, and
// the pairing with the introducer keeps working.
// ---------------------------------------------------------------------------
class IntroductionAcceptBeforeOfferTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()
    private val cid = V3Messaging.CID

    @Test
    fun aRelayedAcceptServedBeforeItsOffer_isDroppedAndAcked_theOfferIsTaken_nothingElseChanges() {
        if (!up()) return
        val p = V3Messaging.pair().settle()
        val introducer = p.a
        val introducee = p.b
        val relay = p.relay.inner
        val introId = "intro-order-1"
        assertTrue(introducer.mm.sendDirectControl(cid, MessageManager.CONTROL_KIND_REFERRAL_OFFER, referralOfferJson(introId, "Running Fox")))
        assertTrue(introducer.mm.sendDirectControl(cid, MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, """{"ii":"$introId","v":1}"""))
        // The relay serves them in the opposite order.
        val inbox = V3Messaging.CTL_B
        val sent = relay.blobsOf(inbox)
        assertEquals(2, sent.size)
        relay.idsOf(inbox).forEach { relay.withhold(inbox, it) }
        val acceptId = relay.deliver(inbox, sent[1])
        val offerId = relay.deliver(inbox, sent[0])

        val rm = ReferralManager(introducee.vault) { introducee.mm }
        val gm = GroupManager(introducee.vault) { introducee.mm }
        gm.onReferralControl = { from, kind, body -> rm.handleControl(from, kind, body) }
        val stateBefore = introducee.vault.inner.meta.keys.filter { it.startsWith("dr") }.toSet()
        gm.pollAllControls()

        // The offer is taken; the accept left no trace.
        assertEquals(listOf(introId), rm.pendingOffers().map { it.introId })
        assertTrue(introducee.vault.inner.meta.keys.none { it.startsWith(ReferralMetaKeys.STASH_PREFIX) }, "no stashed accept")
        assertTrue(introducee.vault.inner.meta.keys.none { it.startsWith(ReferralMetaKeys.ACCEPT_PREFIX) }, "nothing staged")
        assertEquals(setOf(cid), introducee.vault.inner.contacts.keys, "no new contact")
        // Both acknowledged; the accept does not come back.
        assertTrue(relay.ackedIds(inbox).containsAll(listOf(acceptId, offerId)))
        assertEquals(0, relay.total(inbox))
        gm.pollAllControls()
        assertTrue(introducee.vault.inner.meta.keys.none { it.startsWith(ReferralMetaKeys.STASH_PREFIX) })
        // No state latch, no new per-contact flag beyond what any control drain writes.
        assertNull(introducee.vault.inner.meta[MessageManager.drLostKey(cid)])
        assertTrue(introducee.mm.contactV3State(cid)!!.ready)
        val stateAfter = introducee.vault.inner.meta.keys.filter { it.startsWith("dr") }.toSet()
        assertEquals(stateBefore, stateAfter, "no ratchet-side key appeared or went")
        // The pairing with the introducer keeps working both ways.
        assertTrue(introducer.mm.sendMessage(cid, "after"))
        assertEquals(listOf("after"), introducee.mm.pollMessages(cid).map { it.text })
        assertTrue(introducee.mm.sendMessage(cid, "back"))
        assertEquals(listOf("back"), introducer.mm.pollMessages(cid).map { it.text })
    }
}
