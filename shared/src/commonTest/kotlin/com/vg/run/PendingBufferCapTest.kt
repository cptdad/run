package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The screen-buffer RAM caps
// (groupScreenItems/directScreenItems — the cross-conversation parking buffers
// pendingGroup/pendingDirect these caps were written for are gone since the
// 2026-10-06 NO-PARK decision; the bounds still hold for what remains).
//
// Fed via GroupManager.ingest (internal, same module — no crypto needed: these
// tests inject already-"decrypted" ReceivedMessage content directly): 1:1 texts
// take a 1:1 screen's `bufferAll = true` hand-off. The group screen buffer shares
// the same eviction ([ConversationBuffers.evictForCapacityLocked]); since 3.0 only
// the relay-group code feeds it.
// ---------------------------------------------------------------------------

private fun capTestGm(vault: InMemoryVault) = GroupManager(vault) { null }

class PendingDirectBufferCapTest {

    @Test
    fun perKeyCap_evictsOldest_keepsNewest() {
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord("c-bob", ByteArray(32), 1, "Bob", 0L))
        val gm = capTestGm(vault)

        val sent = GroupManager.MAX_PENDING_CONTENT_PER_KEY + 5
        for (i in 1..sent) {
            gm.ingest(
                "c-bob",
                listOf(ReceivedMessage(text = "msg-$i", timestamp = 0L, counter = i.toLong())),
                bufferAll = true,
            )
        }

        val drained = gm.takeDirectScreenItems("c-bob")
        assertEquals(GroupManager.MAX_PENDING_CONTENT_PER_KEY, drained.size)
        assertEquals("msg-6", drained.first().text, "the oldest 5 arrivals must have been evicted")
        assertEquals("msg-$sent", drained.last().text, "the newest arrival must always survive")
    }

    @Test
    fun globalCap_boundsTotalAcrossContacts() {
        val vault = InMemoryVault()
        val contactIds = (1..5).map { "c-member$it" }
        contactIds.forEach { vault.insertContact(ContactRecord(it, ByteArray(32), 1, it, 0L)) }
        val gm = capTestGm(vault)

        val perContact = 250
        for (cid in contactIds) {
            for (i in 1..perContact) {
                gm.ingest(
                    cid,
                    listOf(ReceivedMessage(text = "$cid-$i", timestamp = 0L, counter = i.toLong())),
                        bufferAll = true,
                )
            }
        }

        val perContactCounts = contactIds.associateWith { gm.takeDirectScreenItems(it).size }
        val total = perContactCounts.values.sum()
        assertTrue(
            total <= GroupManager.MAX_PENDING_CONTENT_TOTAL,
            "global cap must bound the TOTAL across every contact ($total > ${GroupManager.MAX_PENDING_CONTENT_TOTAL})",
        )
        assertTrue(
            total < contactIds.size * perContact,
            "eviction must actually have happened (${contactIds.size * perContact} sent, cap is ${GroupManager.MAX_PENDING_CONTENT_TOTAL})",
        )
        perContactCounts.values.forEach { count ->
            assertTrue(count <= GroupManager.MAX_PENDING_CONTENT_PER_KEY, "no single contact may exceed the per-key cap either")
        }
    }

    @Test
    fun globalCap_neverDropsTheJustArrivedMessage() {
        val vault = InMemoryVault()
        val contactIds = (1..5).map { "c-member$it" }
        contactIds.forEach { vault.insertContact(ContactRecord(it, ByteArray(32), 1, it, 0L)) }
        val gm = capTestGm(vault)
        for (cid in contactIds) {
            for (i in 1..250) {
                gm.ingest(
                    cid,
                    listOf(ReceivedMessage(text = "$cid-$i", timestamp = 0L, counter = i.toLong())),
                    bufferAll = true,
                )
            }
        }
        // Only OLDER parked entries are ever dropped: the last contact's last text is
        // the most recent arrival across the whole buffer.
        val last = contactIds.last()
        assertTrue(
            gm.takeDirectScreenItems(last).any { it.text == "$last-250" },
            "the most recently arrived message must never be the one evicted",
        )
    }
}
