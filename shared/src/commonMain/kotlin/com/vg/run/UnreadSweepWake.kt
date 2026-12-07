package com.vg.run

/**
 * "Back to the contact list": run the next unread sweep NOW instead of at the end of
 * the 60–90 s idle wait (owner, 2026-12-06).
 *
 * It does not start a sweep of its own. It wakes the existing control loop on both
 * platforms through [MessageManager.controlPollIdleWaitShouldEnd] — so the cycle that
 * runs is the ordinary one: the same per-inbox peeks over EVERY non-blocked contact
 * in CSPRNG order with the usual jitter, the same publish through
 * [ContactUnreadSweep.applyTo] and the [ReadStamps] guard, the same carry rule.
 * The relay sees an ordinary sweep a little earlier and learns nothing about which
 * conversation was left. The loop's own guards apply unchanged: no transport means no
 * MessageManager to ask (Android) or no wake at all, a move freeze cancels the loop
 * and gates every peek, and session teardown cancels the loop and [clear]s this.
 *
 * - **Coalesced**: one Boolean. Any number of [backToList] calls before the next
 *   sweep starts are served by that one sweep. A call while a sweep is RUNNING stays
 *   pending and is served by the sweep after it (the running one may have peeked
 *   that inbox before the read).
 * - **Bounded**: a woken sweep never starts sooner than [MIN_GAP_AFTER_SWEEP_MS]
 *   after the previous sweep ENDED, so going in and out of chats cannot run sweeps
 *   back to back. Only an IDLE wait is ever cut (the fast convergence cadence is
 *   already a few seconds).
 * - **Armed only inside a live session**: [sweepStarted] arms it, [clear] (session
 *   end) disarms it, so a back press during or after teardown does nothing.
 *
 * RAM only, process-wide; nothing here names a contact or a group.
 */
object UnreadSweepWake {
    /** The floor between the end of one sweep and the start of a woken one. */
    const val MIN_GAP_AFTER_SWEEP_MS = 10_000L

    private const val TAG = "UnreadSweepWake"

    private val lock = SyncLock()
    private var armed = false
    private var pending = false
    private var lastSweepEndMs: Long? = null

    /** MONOTONIC milliseconds. Test seam. */
    internal var clockMs: () -> Long = { GroupUnreadTally.monotonicNowMs() }

    /** The user went back from a conversation (1:1 or group) to the contact list. */
    fun backToList() {
        lock.withLock { if (armed) pending = true }
    }

    /** Asked once a second by an IDLE wait: true = end the wait, sweep now. */
    internal fun due(): Boolean {
        val wake = lock.withLock {
            if (!armed || !pending) return@withLock false
            val end = lastSweepEndMs
            end == null || clockMs() - end >= MIN_GAP_AFTER_SWEEP_MS
        }
        if (wake) platformLog(TAG, "sweep: early (back to list)")
        return wake
    }

    /** [GroupManager.contactUnreadSweep] is starting: it serves every request so far. */
    internal fun sweepStarted() {
        lock.withLock { armed = true; pending = false }
    }

    /** [GroupManager.contactUnreadSweep] returned (or threw). */
    internal fun sweepEnded() {
        lock.withLock { lastSweepEndMs = clockMs() }
    }

    /** Session end (lock, wipe): disarmed until the next session's first sweep. */
    fun clear() {
        lock.withLock { armed = false; pending = false; lastSweepEndMs = null }
    }
}
