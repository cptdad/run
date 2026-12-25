package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlinx.coroutines.test.runTest

// ---------------------------------------------------------------------------
// The two READ-ONLY accessors the contact list uses to say what an introduction is
// doing: ReferralManager.offersDelivered (introducer: both offers left?) and
// ReferralManager.waitingIntroductions (introducee: approved, other side not yet).
// Neither may change anything; the waiting list follows the stored accept (`ref_p`),
// so it survives a lock (a fresh manager over the same vault).
// ---------------------------------------------------------------------------

private val RPA_B_CTL = "rpab" + "1".repeat(28)
private val RPA_C_CTL = "rpac" + "2".repeat(28)
private const val RPA_CAP = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
private const val RPA_CAP_B = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
private const val RPA_CAP_C = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
private const val RPA_CAP_D = "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
private val RPA_P_IB = "rpi" + "A".repeat(29)
private val RPA_P_CIB = "rpc" + "B".repeat(29)

private fun rpaMint() = MintedInboxPair(
    MintedInbox("rmi" + "M".repeat(29), RPA_CAP, RPA_CAP_B, Long.MAX_VALUE),
    MintedInbox("rmc" + "N".repeat(29), RPA_CAP_C, RPA_CAP_D, Long.MAX_VALUE),
)

private fun rpaOffer(introId: String, peerAlias: String) =
    """{"ii":${jsonEscapeString(introId)},"pa":${jsonEscapeString(peerAlias)}}"""

private fun rpaAccept(introId: String, peerPub: ByteArray) =
    """{"ii":${jsonEscapeString(introId)},"pk":${jsonEscapeString(encodeBase64(peerPub))},""" +
        """"ib":${jsonEscapeString(RPA_P_IB)},"wc":${jsonEscapeString(RPA_CAP_B)},""" +
        """"cib":${jsonEscapeString(RPA_P_CIB)},"cwc":${jsonEscapeString(RPA_CAP_D)}}""".let(::threePointOhAccept)

/** Introducer paired with two introducees on the control channel. */
private class RpaIntroducer {
    val vault = InMemoryVault()
    val http = RecordingRelayHttp()
    val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)

    init {
        vault.insertContact(ContactRecord("bb", generateSecureRandom(32), 0, "Bob", 0L))
        Rat2Births.makeReady(vault, "bb")
        vault.insertContact(ContactRecord("cc", generateSecureRandom(32), 0, "Carol", 0L))
        Rat2Births.makeReady(vault, "cc")
        vault.insertInboxId(InboxIdRecord(RPA_B_CTL, "bb", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, RPA_CAP))
        vault.insertInboxId(InboxIdRecord(RPA_C_CTL, "cc", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, RPA_CAP))
    }

    fun newManager() = ReferralManager(vault) { mgr }
}

class ReferralProgressAccessorsTest {

    private val noTransport: () -> MessageManager? = { null }

    private fun ok() = HttpResult(202, "", true)
    private fun refused() = HttpResult(500, "nope", false)

    // -- offersDelivered ------------------------------------------------------

    @Test
    fun offersDelivered_trueOnlyWhenBothOffersLeft() {
        if (!aeadUp() || !x25519Up()) return
        val f = RpaIntroducer()
        f.http.script(ok(), ok())
        val rm = f.newManager()
        val id = assertNotNull(rm.startReferral("bb", "cc"))
        assertTrue(rm.offersDelivered(id), "both sends accepted: delivered")
    }

    @Test
    fun offersDelivered_falseWhileAnOfferIsOwed_thenTrueOnceTheSweepDeliversIt() {
        if (!aeadUp() || !x25519Up()) return
        val f = RpaIntroducer()
        f.http.script(ok(), refused())
        val rm = f.newManager()
        val id = assertNotNull(rm.startReferral("bb", "cc"))
        val sessionBefore = f.vault.getMeta(ReferralMetaKeys.SESSION_PREFIX + id)
        assertFalse(rm.offersDelivered(id), "one offer is still owed")
        assertEquals(sessionBefore, f.vault.getMeta(ReferralMetaKeys.SESSION_PREFIX + id), "a read changes nothing")

        f.http.script(ok())
        rm.runMaintenance()
        assertTrue(rm.offersDelivered(id), "the redrive delivered the owed offer")
    }

    @Test
    fun offersDelivered_falseForAnUnknownIntroduction() {
        val rm = ReferralManager(InMemoryVault(), noTransport)
        assertFalse(rm.offersDelivered("nope"))
    }

    // -- waitingIntroductions ---------------------------------------------------

    private fun introducee(): InMemoryVault {
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord("alice", generateSecureRandom(32), 0, "Alice", 0L))
        Rat2Births.makeReady(vault, "alice")
        return vault
    }

    @Test
    fun waiting_emptyWhileOnlyOffered_listedOnceApproved() {
        if (!x25519Up()) return
        val vault = introducee()
        val rm = ReferralManager(vault, noTransport)
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_OFFER, rpaOffer("wt1", "Running Fox"))
        assertTrue(rm.waitingIntroductions().isEmpty(), "an unanswered offer is the offer row, not a waiting row")

        rm.registerAccepted("wt1", rm.pendingOffers().single(), x25519GenerateKeypair(), rpaMint())
        assertEquals(listOf(WaitingIntroduction("wt1", "Running Fox")), rm.waitingIntroductions())
        assertTrue(rm.pendingOffers().isEmpty())
    }

    @Test
    fun waiting_survivesALock_fromTheStoredAccept() {
        if (!x25519Up()) return
        val vault = introducee()
        val rm1 = ReferralManager(vault, noTransport)
        rm1.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_OFFER, rpaOffer("wt2", "Running Fox"))
        rm1.registerAccepted("wt2", rm1.pendingOffers().single(), x25519GenerateKeypair(), rpaMint())
        rm1.scrubInMemory()

        val rm2 = ReferralManager(vault, noTransport)
        assertEquals(listOf(WaitingIntroduction("wt2", "Running Fox")), rm2.waitingIntroductions())
    }

    @Test
    fun waiting_goneOnceTheContactIsCreated() {
        if (!x25519Up()) return
        val vault = introducee()
        val rm = ReferralManager(vault, noTransport)
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_OFFER, rpaOffer("wt3", "Running Fox"))
        rm.registerAccepted("wt3", rm.pendingOffers().single(), x25519GenerateKeypair(), rpaMint())
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_ACCEPT, rpaAccept("wt3", x25519GenerateKeypair().publicKey))
        assertEquals(2, vault.getAllContacts().size, "the referred contact is committed")
        assertTrue(rm.waitingIntroductions().isEmpty(), "no waiting row after the contact exists")
    }

    @Test
    fun waiting_unsentAcceptKeepsTheOfferRow_notAWaitingRow() = runTest {
        if (!aeadUp() || !x25519Up()) return@runTest
        val vault = introducee()
        val mints = mutableListOf(
            "rqm" + "M".repeat(29) to RPA_CAP, "rqc" + "N".repeat(29) to RPA_CAP_C,
            "rqm" + "P".repeat(29) to RPA_CAP, "rqc" + "Q".repeat(29) to RPA_CAP_C,
        )
        val relay = MintingRelay(
            mintReply = {
                val (id, read) = mints.removeAt(0)
                HttpResult(201, """{"inboxId":"$id","readCapability":"$read","writeCapability":"$RPA_CAP_B","expiresAt":12345}""", true)
            },
            deleteReply = HttpResult(200, "", true),
            onSend = { HttpResult(500, "nope", false) },
        )
        val mgr = MessageManager(vault, "http://relay.test", relay as RelayHttp)
        vault.insertInboxId(InboxIdRecord(RPA_B_CTL, "alice", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, RPA_CAP_B))
        val rm = ReferralManager(vault) { mgr }
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_OFFER, rpaOffer("wt4", "Running Fox"))

        assertFalse(rm.acceptOffer("wt4"), "the accept's send is refused")
        assertEquals(listOf("wt4"), rm.pendingOffers().map { it.introId }, "the unsent accept keeps its offer (Retry)")
        assertTrue(rm.waitingIntroductions().isEmpty(), "and no waiting row beside it")
        rm.scrubInMemory()
        val rm2 = ReferralManager(vault) { null }
        assertEquals(listOf("wt4"), rm2.pendingOffers().map { it.introId })
        assertTrue(rm2.waitingIntroductions().isEmpty(), "same after a lock")

        // The offer ages out while the accept never left: nothing is waiting on the other side,
        // so no row may say "Waiting for them to approve".
        vault.deleteMeta(ReferralMetaKeys.OFFER_PREFIX + "wt4")
        val rm3 = ReferralManager(vault) { null }
        assertTrue(rm3.pendingOffers().isEmpty(), "precondition: the offer is gone")
        assertTrue(rm3.waitingIntroductions().isEmpty(), "an accept that never left is not a waiting row")
    }

    @Test
    fun waiting_readsChangeNothing() {
        if (!x25519Up()) return
        val vault = introducee()
        val rm = ReferralManager(vault, noTransport)
        rm.handleControl("alice", MessageManager.CONTROL_KIND_REFERRAL_OFFER, rpaOffer("wt5", "Running Fox"))
        rm.registerAccepted("wt5", rm.pendingOffers().single(), x25519GenerateKeypair(), rpaMint())
        val before = vault.meta.toMap()
        repeat(3) { rm.waitingIntroductions() }
        assertEquals(before, vault.meta.toMap(), "a read writes nothing")
    }
}
