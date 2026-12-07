package com.vg.run

import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * "Back to the contact list" wakes the control loop's idle wait so the next unread
 * sweep runs now ([UnreadSweepWake], 2026-12-06): armed only inside a session,
 * coalesced to one follow-up, floored after the previous sweep, cut only an IDLE wait.
 */
class UnreadSweepWakeTest {
    private var now = 5_000_000L

    @BeforeTest
    fun setUp() {
        UnreadSweepWake.clear()
        UnreadSweepWake.clockMs = { now }
    }

    @AfterTest
    fun tearDown() {
        UnreadSweepWake.clear()
        UnreadSweepWake.clockMs = { GroupUnreadTally.monotonicNowMs() }
    }

    /** One sweep as [GroupManager.contactUnreadSweep] brackets it. */
    private fun sweep(during: () -> Unit = {}) {
        UnreadSweepWake.sweepStarted()
        during()
        UnreadSweepWake.sweepEnded()
    }

    @Test
    fun backToList_wakesTheIdleWait_afterTheFloor() {
        sweep()
        UnreadSweepWake.backToList()
        assertFalse(UnreadSweepWake.due(), "never sooner than the floor after a sweep ended")
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        assertTrue(UnreadSweepWake.due())
        sweep()
        assertFalse(UnreadSweepWake.due(), "the sweep that ran served the request")
    }

    @Test
    fun twoTriggersDuringOneSweep_giveExactlyOneFollowUp() {
        sweep {
            UnreadSweepWake.backToList()
            UnreadSweepWake.backToList()
        }
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        assertTrue(UnreadSweepWake.due(), "a sweep in flight may predate the read: one follow-up")
        sweep()
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        assertFalse(UnreadSweepWake.due(), "coalesced: no second follow-up")
    }

    @Test
    fun aTriggerBeforeTheNextSweepStarts_isServedByIt() {
        sweep()
        UnreadSweepWake.backToList()
        sweep()
        now += 10 * UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        assertFalse(UnreadSweepWake.due())
    }

    @Test
    fun noEffectBeforeTheFirstSweep_orAfterTeardown() {
        UnreadSweepWake.backToList()
        assertFalse(UnreadSweepWake.due(), "not armed before the session's first sweep")
        sweep()
        UnreadSweepWake.backToList()
        MessageManager.endProcessReceiveSession()   // lock / wipe, both platforms
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        assertFalse(UnreadSweepWake.due(), "teardown drops a pending request")
        UnreadSweepWake.backToList()
        assertFalse(UnreadSweepWake.due(), "a back press after teardown does nothing")
    }

    @Test
    fun theLoopsWaitHook_cutsAnIdleWaitOnly() {
        if (!aeadUp()) return
        val mgr = MessageManager(InMemoryVault(), "http://relay.test", InboxQueueRelay())
        sweep()
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        UnreadSweepWake.backToList()
        assertFalse(
            mgr.controlPollIdleWaitShouldEnd(MessageManager.CONTROL_POLL_IDLE_BASE_MS - 1),
            "a FAST wait is never cut",
        )
        assertTrue(mgr.controlPollIdleWaitShouldEnd(MessageManager.CONTROL_POLL_IDLE_BASE_MS))
    }

    @Test
    fun theRealSweep_armsAndConsumes() {
        if (!aeadUp()) return
        val gm = GroupManager(InMemoryVault()) { null }   // no transport: no relay request
        gm.contactUnreadSweep()
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        UnreadSweepWake.backToList()
        assertTrue(UnreadSweepWake.due())
        gm.contactUnreadSweep()
        assertFalse(UnreadSweepWake.due())
    }
}
