package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// 1:1 send and receive guards that outlived the fan-out groups (ported from the
// removed GroupManagerTest / GroupIngestGuardsTest, 2026-12-23).
// ---------------------------------------------------------------------------

private fun dsSeedContactWithCaps(vault: InMemoryVault, contactId: String, secret: ByteArray) {
    vault.insertContact(
        ContactRecord(
            contactId = contactId, sharedSecret = secret,
            trustLevel = 1, alias = "A-$contactId", aliasLastRotated = 0L,
        )
    )
    Rat2Births.makeReady(vault, contactId)
    // Unique well-formed inbox ids per contact (32 chars of base64url alphabet).
    val base = contactId.hashCode().toUInt().toString(16).padStart(8, '0')
    vault.insertInboxId(InboxIdRecord(
        inboxId = ("in$base".padEnd(32, 'A')).take(32), contactId = contactId,
        createdAt = 1L, expiresAt = Long.MAX_VALUE, direction = "inbound",
        cap = "A".repeat(43),
    ))
    vault.insertInboxId(InboxIdRecord(
        inboxId = ("ou$base".padEnd(32, 'B')).take(32), contactId = contactId,
        createdAt = 1L, expiresAt = Long.MAX_VALUE, direction = "outbound",
        cap = "B".repeat(43),
    ))
}

class DirectSendSessionTest {

    // K-03: a 1:1 send that got no answer is tried again only while its session is open.
    @Test
    fun aDirectSendThatGotNoAnswer_isNotRepeatedAfterTheSessionEnded() {
        if (!aeadUp()) return
        fun attempts(endSessionDuringFirst: Boolean): Int {
            val vault = InMemoryVault()
            dsSeedContactWithCaps(vault, "c-bob", generateSecureRandom(32))
            val session = SendSession()
            val http = FakeRelayHttp()
            http.onPost = { _ -> if (endSessionDuringFirst) session.endSession(); RELAY_DEAD }
            val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)
            mgr.sendSession = session
            mgr.sendRetrySleep = { }
            assertEquals(false, mgr.sendMessage("c-bob", "hello"))
            return http.requests.count { it.method == "POST" }
        }
        assertEquals(1, attempts(endSessionDuringFirst = true), "no second attempt in an ended session")
        assertTrue(attempts(endSessionDuringFirst = false) > 1, "an open session keeps its retries")
    }
}

/** The block-set backstop at the top of [GroupManager.ingest], for 1:1 traffic. */
class DirectIngestBlockBackstopTest {

    private fun gm(): GroupManager {
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord("bob-contact", generateSecureRandom(32), 1, "Bob", 0L))
        Rat2Births.makeReady(vault, "bob-contact")
        return GroupManager(vault) { null }
    }

    private fun text(s: String, counter: Long) = listOf(ReceivedMessage(s, 0L, counter = counter))

    @Test
    fun unblocked_directText_isReturned_baseline() {
        val g = gm()
        assertEquals(listOf("hi"), g.ingest("bob-contact", text("hi", 1)).map { it.text })
    }

    @Test
    fun blockedSender_directText_isNeitherReturnedNorBuffered() {
        val g = gm()
        g.blockedContacts = { setOf("bob-contact") }
        assertEquals(0, g.ingest("bob-contact", text("psst", 1)).size, "a blocked contact's text must not surface")
        assertEquals(0, g.ingest("bob-contact", text("psst", 2), bufferAll = true).size)
        assertEquals(0, g.ingest("bob-contact", text("psst", 3), background = true).size)
        assertEquals(0, g.takeDirectScreenItems("bob-contact").size, "a blocked contact's direct text must not park")
    }

    @Test
    fun blockedSender_directReferralControl_isNotHandedOn() {
        val g = gm()
        var handed = 0
        g.onReferralControl = { _, _, _ -> handed++ }
        g.blockedContacts = { setOf("bob-contact") }
        val kind = MessageManager.DIRECT_REFERRAL_KINDS.first()
        g.ingest("bob-contact", listOf(ReceivedMessage("", 0L, counter = 1, controlKind = kind, controlBody = "{}")))
        assertEquals(0, handed, "a blocked contact's referral control must not reach the referral sink")
    }

    @Test
    fun throwingBlockProvider_failsTowardDelivery() {
        // A transient Keychain failure means "nothing blocked": traffic still flows,
        // nothing crashes, nothing is mass-blocked.
        val g = gm()
        g.blockedContacts = { throw IllegalStateException("keychain hiccup") }
        assertEquals(listOf("still delivered"), g.ingest("bob-contact", text("still delivered", 1)).map { it.text })
    }
}
