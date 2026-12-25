package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// RÚN-05 — what burns on conversation close, and when.
//
// The rules pinned here (docs/vault-relay-internals.md, "What a conversation
// buffer holds and when it burns"):
//  1. After the session scrub (lock / background / wipe) the buffers REFUSE every
//     write, so a poll or callback that finishes late can never park plaintext in
//     the ended session's GroupManager (the iOS detached poll holds the old one).
//  2. A parked text stays until a screen shows AND commits it, across any number
//     of close / reopen; a lock discards it.
// (Since 3.0 only 1:1 texts and relay-group items reach the buffers; the old
// groups' unresolved-sender and awaiting-invite buffers are gone.)
// ---------------------------------------------------------------------------

private fun clFixture(): GroupManager {
    val vault = InMemoryVault()
    vault.insertContact(ContactRecord("bob", generateSecureRandom(32), 1, "Bob", 0L))
    return GroupManager(vault) { null }
}

/** What a background route does with a 1:1 text: it parks in the 1:1 screen buffer. */
private fun GroupManager.parkText(text: String, counter: Long) =
    ingest("bob", listOf(ReceivedMessage(text, 0L, counter = counter)), bufferAll = true, background = true)

class ConversationBufferLifetimeTest {

    // --- 1. no write after the session scrub --------------------------------

    @Test
    fun aLatePollAfterTheScrub_parksNothing() {
        val gm = clFixture()
        gm.scrubInMemory()
        gm.parkText("late", 1)
        assertEquals(0, gm.heldTextCountForTest(), "an ended session's buffers must refuse every write")
        assertTrue(gm.pollDirectPending("bob").messages.isEmpty(), "nothing parked after the scrub can surface later")
    }

    // --- 2. a parked text across close, reopen and lock ----------------------

    @Test
    fun aParkedText_survivesCloseAndReopen_isShownOnce_andCannotReappear() {
        val gm = clFixture()
        gm.parkText("wait", 1)
        // First open: shown, but the screen closes before it commits (abandon).
        val first = gm.pollDirectPending("bob")
        assertEquals(listOf("wait"), first.messages.map { it.text })
        first.abandon()
        // Reopen: still there.
        val second = gm.pollDirectPending("bob")
        assertEquals(listOf("wait"), second.messages.map { it.text })
        second.commit()
        // Shown and committed: it can never come back from any buffer.
        assertTrue(gm.pollDirectPending("bob").messages.isEmpty(), "a shown text must not reappear")
        assertEquals(0, gm.heldTextCountForTest())
    }

    @Test
    fun aParkedText_isDiscardedByTheLock_andNothingReappearsAfterIt() {
        val gm = clFixture()
        gm.parkText("wait", 1)
        assertEquals(listOf("wait"), gm.pollDirectPending("bob").messages.map { it.text })   // shown, never committed
        gm.scrubInMemory()
        assertTrue(gm.pollDirectPending("bob").messages.isEmpty(), "the lock discards every parked text")
        assertEquals(0, gm.heldTextCountForTest())
    }
}

/** The blob identity of a received text survives a re-decrypt of the same blob. */
class ReceivedBlobKeyTest {

    @Test
    fun ratchet_theSameBlobDecryptedTwice_keepsItsKey_whileTheUiIdChanges() {
        if (!aeadUp()) return
        val h = LaHarness()
        assertTrue(h.bobMgr.sendMessage(LA, "r"))
        val first = h.aliceMgr.pollMessagesPending(LA)
        val a = first.messages.single()
        first.abandon()
        val second = h.aliceMgr.pollMessagesPending(LA)
        val b = second.messages.single()
        assertTrue(a.dedupeId.startsWith("dr-"), "precondition: a ratchet receive")
        assertNotEquals(a.dedupeId, b.dedupeId, "precondition: the UI id is fresh on every decrypt")
        assertTrue(a.blobKey.isNotEmpty(), "a decrypted text carries its blob identity")
        assertEquals(a.blobKey, b.blobKey, "the same blob keeps its identity across a re-delivery")
        second.commit()
        assertTrue(h.bobMgr.sendMessage(LA, "r"))
        val third = h.aliceMgr.pollMessagesPending(LA)
        val c = third.messages.single()
        third.commit()
        assertNotEquals(a.blobKey, c.blobKey, "another blob (same text) has another identity")
    }

    @Test
    fun legacy_theSameBlobDecryptedTwice_keepsItsKey() {
        if (!aeadUp()) return
        val h = LaHarness()
        assertTrue(h.bobMgr.sendMessage(LA, "l"))
        val first = h.aliceMgr.pollMessagesPending(LA)
        val a = first.messages.single()
        first.abandon()
        val second = h.aliceMgr.pollMessagesPending(LA)
        val b = second.messages.single()
        // Settle it: an uncommitted legacy part lives in a PROCESS-wide registry.
        second.commit()
        assertTrue(a.blobKey.isNotEmpty())
        assertEquals(a.blobKey, b.blobKey)
    }
}
