package com.vg.run

/**
 * Was a failed read on the Tor event socket only its idle timeout?
 *
 * Android's event reader (TorControlEvents) reads a `LocalSocket` with a read
 * timeout so its loop can re-check whether Tor is still alive. A `LocalSocket`
 * reports that timeout as a plain `IOException` ("Try again"), not as an
 * `InterruptedIOException`, so until 2026-12-09 every quiet timeout was taken
 * for a broken stream: the reader reconnected once, and the second quiet
 * timeout ended it for the rest of that Tor process. Phone log 2026-12-09
 * (Samsung A20e, Tor's network access held off for 240 s, so Tor was silent):
 * "event stream ended: IOException" about every 65 s, one resubscribe, then no
 * Tor event for the rest of the session — the descriptor and circuit watchdogs,
 * the guard notes and the connection log all went blind.
 *
 * The exception type cannot tell the two apart, the time can: a timeout comes
 * back no earlier than its length, a broken socket comes back at once. A real
 * error that happens to arrive at the very end of a quiet timeout is taken for
 * the timeout once; the read that follows fails immediately and ends the stream
 * as before.
 */
internal object TorEventIdleRead {

    /** How much earlier than its nominal length a timeout may be reported. */
    const val SLACK_MS: Long = 1_000L

    /**
     * [interrupted] = the platform did report a timeout type; [waitedMs] = how
     * long this read had been waiting when it failed; [timeoutMs] = the read
     * timeout set on the socket (0 or less = none set: never a timeout).
     */
    fun isIdleTimeout(interrupted: Boolean, waitedMs: Long, timeoutMs: Long): Boolean {
        if (interrupted) return true
        if (timeoutMs <= 0) return false
        return waitedMs >= timeoutMs - minOf(SLACK_MS, timeoutMs / 2)
    }
}
