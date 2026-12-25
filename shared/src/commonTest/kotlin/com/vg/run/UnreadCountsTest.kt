package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The unread-dot arithmetic ([UnreadCounts]) that replaced the old groups' tally.
 * Since 3.0 a contact dot is the contact's own text-inbox depth plus its unseen
 * screenshot notices, and nothing about a group can reach it.
 */
class UnreadCountsTest {

    @Test
    fun contactDot_isTheAnsweredDepthPlusUnseenNotices_andZeroIsNoEntry() {
        val out = UnreadCounts.contactCounts(
            raw = mapOf("a" to 2, "b" to 0, "c" to -1),
            unseen = mapOf("a" to 1, "d" to 3),
            blockedContactIds = emptySet(),
        )
        assertEquals(mapOf("a" to 3, "d" to 3), out)
    }

    @Test
    fun aBlockedContactsUnseenNotices_neverCount() {
        val out = UnreadCounts.contactCounts(raw = emptyMap(), unseen = mapOf("x" to 2, "a" to 1), blockedContactIds = setOf("x"))
        assertEquals(mapOf("a" to 1), out)
    }

    @Test
    fun groupDot_isTheBufferedItemsPlusUnseenNotices() {
        val out = UnreadCounts.groupCounts(buffered = mapOf("g1" to 2, "g2" to 0), unseen = mapOf("g1" to 1, "g3" to 1))
        assertEquals(mapOf("g1" to 3, "g3" to 1), out)
    }

    @Test
    fun primeCount_clampsANegativeDepth_andAddsTheContactsUnseenNotices() {
        assertEquals(3, UnreadCounts.primeCountFor("a", 2, mapOf("a" to 1, "b" to 5)))
        assertEquals(1, UnreadCounts.primeCountFor("a", -4, mapOf("a" to 1)))
        assertEquals(0, UnreadCounts.primeCountFor("a", 0, emptyMap()))
    }

    @Test
    fun theClock_isMonotonic() {
        val a = UnreadCounts.monotonicNowMs()
        val b = UnreadCounts.monotonicNowMs()
        assertTrue(b >= a)
    }
}
