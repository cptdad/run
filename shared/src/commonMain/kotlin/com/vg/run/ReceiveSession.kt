package com.vg.run

/**
 * The PROCESS-wide receive-session epoch. A lock or a wipe ends the session ([end]);
 * a [MessageManager] captures the epoch it was built in and, once that session has
 * ended, makes no drain request and writes neither the uncommitted-legacy registry
 * nor any drain state — also when nobody scrubbed it (Android drops a manager
 * unscrubbed when Tor goes Failed/Idle). Process-wide, not per [MessageManager], for
 * that reason. RAM only, one counter, never logged.
 */
internal object ReceiveSession {
    private val lock = SyncLock()
    private var epoch = 0L

    /** The current session's epoch, captured by a manager at construction. */
    fun epoch(): Long = lock.withLock { epoch }

    /** True while the session [sessionEpoch] names has not ended. */
    fun isCurrent(sessionEpoch: Long): Boolean = lock.withLock { sessionEpoch == epoch }

    /** Ends the current session (lock / wipe / manager scrub). */
    fun end() = lock.withLock { epoch++ }
}
