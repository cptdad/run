package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

private class InterruptedSendReadFailingVault : InMemoryVault() {
    override fun getMeta(key: String): String? = throw IllegalStateException("vault unavailable")
}

private class InterruptedSendWriteFailingVault : InMemoryVault() {
    override fun putMeta(key: String, value: String): Unit = throw IllegalStateException("write refused")
    override fun deleteMeta(key: String): Unit = throw IllegalStateException("write refused")
}

/** The content-free "a send is in flight" mark and the once-only notice it turns into. */
class InterruptedSendTest {

    private fun count(v: VaultDatabase) = v.getMeta(InterruptedSend.IN_FLIGHT_META_KEY)

    @Test
    fun beginThenEndLeavesNothingBehind() {
        val v = InMemoryVault()
        InterruptedSend.begin(v)
        assertEquals("1", count(v))
        InterruptedSend.end(v)
        assertNull(count(v))
        InterruptedSend.settleAtUnlock(v)
        assertFalse(InterruptedSend.noticeOwed(v))
    }

    @Test
    fun twoSendsInFlightAreCountedAndEndedSeparately() {
        val v = InMemoryVault()
        InterruptedSend.begin(v)
        InterruptedSend.begin(v)
        assertEquals("2", count(v))
        InterruptedSend.end(v)
        assertEquals("1", count(v))
        InterruptedSend.end(v)
        assertNull(count(v))
    }

    @Test
    fun endBelowZeroStaysAtZero() {
        val v = InMemoryVault()
        InterruptedSend.end(v)
        InterruptedSend.end(v)
        assertNull(count(v))
        v.putMeta(InterruptedSend.IN_FLIGHT_META_KEY, "garbage")
        InterruptedSend.end(v)
        InterruptedSend.begin(v)
        assertEquals("1", count(v))
    }

    @Test
    fun settleWithALeftoverOwesTheNoticeAndResetsTheCount() {
        val v = InMemoryVault()
        InterruptedSend.begin(v)
        InterruptedSend.begin(v)
        InterruptedSend.settleAtUnlock(v)
        assertTrue(InterruptedSend.noticeOwed(v))
        assertNull(count(v))
        // A second unlock with nothing new in flight keeps the owed notice, adds nothing.
        InterruptedSend.settleAtUnlock(v)
        assertTrue(InterruptedSend.noticeOwed(v))
    }

    @Test
    fun settleWithNoneWritesNothing() {
        val v = InMemoryVault()
        InterruptedSend.settleAtUnlock(v)
        assertFalse(InterruptedSend.noticeOwed(v))
        assertNull(v.getMeta(InterruptedSend.NOTICE_META_KEY))
        assertNull(count(v))
    }

    @Test
    fun acknowledgeClearsTheNotice() {
        val v = InMemoryVault()
        InterruptedSend.begin(v)
        InterruptedSend.settleAtUnlock(v)
        assertTrue(InterruptedSend.noticeOwed(v))
        InterruptedSend.acknowledge(v)
        assertFalse(InterruptedSend.noticeOwed(v))
    }

    @Test
    fun theMarkHoldsOnlyACountAndAFlag() {
        val v = InMemoryVault()
        InterruptedSend.begin(v)
        InterruptedSend.settleAtUnlock(v)
        assertEquals("1", v.getMeta(InterruptedSend.NOTICE_META_KEY))
    }

    @Test
    fun aReadFailureNeverThrowsAndChangesNothing() {
        val v = InterruptedSendReadFailingVault()
        InterruptedSend.begin(v)
        InterruptedSend.end(v)
        InterruptedSend.settleAtUnlock(v)
        InterruptedSend.acknowledge(v)
        assertFalse(InterruptedSend.noticeOwed(v))
    }

    @Test
    fun aWriteFailureNeverThrows() {
        val v = InterruptedSendWriteFailingVault()
        InterruptedSend.begin(v)
        InterruptedSend.end(v)
        InterruptedSend.settleAtUnlock(v)
        InterruptedSend.acknowledge(v)
        assertFalse(InterruptedSend.noticeOwed(v))
    }

    @Test
    fun theKeysAreNeitherCarriedByAMoveNorPerContactResidue() {
        for (k in listOf(InterruptedSend.IN_FLIGHT_META_KEY, InterruptedSend.NOTICE_META_KEY)) {
            assertFalse(MoveMetaPolicy.isAllowedKey(k), "must not travel in a move bundle: $k")
            assertFalse(k in ratchetMetaKeysForContact("c-pin"))
            assertFalse(isGroupMetaResidueForContact(k, "c-pin"))
            assertFalse(isGroupMetaResidueForGroup(k, "g-pin"))
            assertFalse(isScreenshotNoticeResidueForContact(k, "c-pin"))
            assertFalse(isScreenshotNoticeResidueForGroup(k, "g-pin"))
        }
    }
}
