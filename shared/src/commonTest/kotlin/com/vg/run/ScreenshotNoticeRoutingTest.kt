package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals

// ---------------------------------------------------------------------------
// RÚN-07 — the 1:1 planning half of a screenshot notice for every conversation
// whose text is on the captured screen ([planScreenshotNotices]). Since 3.0 a
// screen's rows are only its own conversation's, and a group origin is sent by
// the relay-group path (one post), so the planner only picks the 1:1 contacts.
// The group half and the relay are covered by GroupV2HookupTest.
// ---------------------------------------------------------------------------

class ScreenshotNoticeRoutingTest {

    private fun direct(id: String) = ScreenshotOrigin(id, isGroup = false)
    private fun group(id: String) = ScreenshotOrigin(id, isGroup = true)
    private val everyone: (String) -> Boolean = { true }

    @Test
    fun oneNoticePerDistinctContact_inFirstSeenOrder() {
        val plan = planScreenshotNotices(
            listOf(direct("b"), direct("a"), direct("b"), direct("a")), emptySet(), everyone,
        )
        assertEquals(listOf("b", "a"), plan)
    }

    @Test
    fun groupOrigins_areLeftToTheRelayGroupPath() {
        assertEquals(listOf("a"), planScreenshotNotices(listOf(group("g1"), direct("a"), group("g1")), emptySet(), everyone))
        assertEquals(emptyList(), planScreenshotNotices(listOf(group("g1")), emptySet(), everyone))
    }

    @Test
    fun blockedContacts_areToldNothing() {
        assertEquals(listOf("a"), planScreenshotNotices(listOf(direct("a"), direct("x")), setOf("x"), everyone))
    }

    @Test
    fun aContactThisPhoneNoLongerHas_andAnEmptyId_getNothing() {
        val plan = planScreenshotNotices(listOf(direct(""), direct("gone"), direct("a")), emptySet()) { it != "gone" }
        assertEquals(listOf("a"), plan)
    }

    @Test
    fun sendScreenshotNotices_withNoTransport_countsThePlanned_reachesNone() {
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord("a", generateSecureRandom(32), 1, "A", 0L))
        val gm = GroupManager(vault) { null }
        gm.blockedContacts = { emptySet() }
        // The group id is not a relay group here: skipped, not counted.
        val out = gm.sendScreenshotNotices(listOf(direct("a"), direct("gone"), group("g1")))
        assertEquals(ScreenshotNoticeOutcome(conversations = 1, reached = 0), out)
    }
}
