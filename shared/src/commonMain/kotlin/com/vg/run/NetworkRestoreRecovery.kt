package com.vg.run

/**
 * WHAT HAPPENS WHEN THE RELAY STILL DOES NOT ANSWER AFTER A NETWORK RESTORE
 * (2026-12-08, owner-approved). The restore itself is [NetworkRestoreKick]; this
 * object holds the two follow-ups, one per platform:
 *
 *  - ANDROID: the session is open, the embedded Tor was Connected at the restore
 *    and the relay has not answered [QUICK_RESTART_MS] after the restore →
 *    restart Tor at once (`RunViewModel.startRelayStallWatch`), skipping the
 *    stall watch's NEWNYM rungs for that pass. A Tor still bootstrapping at the
 *    restore keeps the stall watch's full first window.
 *  - iOS (no in-process Tor restart): the session is open and the relay has not
 *    answered [REOPEN_HINT_AFTER_MS] after the restore → show the EXISTING
 *    close-and-reopen text (`connect_tor_stalled_long_hint`) until the first
 *    relay answer. Nothing is latched; `relaunchRequired` is untouched.
 *
 * WHY (Samsung A20e, debug build, chat open, Wi-Fi off 84 s, five rounds each;
 * seconds from the new default network to the first relay answer): with the
 * guard-up rule 5, 100, 132, 133, 80; always toggling 134, 134, 133, 5, 133. In
 * the slow rounds the onion descriptor was fetched within seconds while every
 * relay probe timed out, the stall watch's NEWNYMs changed nothing, and a fresh
 * Tor process answered about 6 s after it started in every round. iPhone 11 the
 * same day: 56 s and 310 s with the guard-up rule.
 *
 * ANCHORING: the short window belongs to ONE restore. It counts from the restore
 * (the moment the owner handled it), it is dead as soon as the relay answered
 * after the restore, and it expires [QUICK_RESTART_MS] after the restore — an
 * unreachable pass that starts later (an unrelated outage an hour on) never sees
 * it. A newer restore replaces the anchor.
 *
 * The phrases carry numbers only. Clock: any monotonic milliseconds, the same
 * clock for every argument.
 */
object NetworkRestoreRecovery {
    /** Android: no relay answer this long after the restore → restart Tor. */
    const val QUICK_RESTART_MS: Long = 20_000L

    /** iOS: no relay answer this long after the restore → the reopen text. */
    const val REOPEN_HINT_AFTER_MS: Long = 90_000L

    /**
     * How long the stall watch's pass still has to wait before the quick
     * restart, or null when this restore's short window does not apply: no
     * restore anchored, the relay answered at or after the restore, the clock
     * ran backwards, or the window has already expired (> [QUICK_RESTART_MS]
     * after the restore). 0 = due now.
     */
    fun quickRestartWaitMs(restoreAtMs: Long?, lastAnswerAtMs: Long?, nowMs: Long): Long? {
        if (restoreAtMs == null) return null
        if (answeredSince(restoreAtMs, lastAnswerAtMs)) return null
        val elapsed = nowMs - restoreAtMs
        if (elapsed < 0 || elapsed > QUICK_RESTART_MS) return null
        return QUICK_RESTART_MS - elapsed
    }

    /** Did the relay answer at or after the restore? Checked again when the wait
     *  ends: a reachability flag that never went false (a short outage, a stale
     *  `true`) emits nothing when an answer arrives. */
    fun answeredSince(restoreAtMs: Long, lastAnswerAtMs: Long?): Boolean =
        lastAnswerAtMs != null && lastAnswerAtMs >= restoreAtMs

    // Fixed phrases. TOR_RESTART is an existing code (a real restart); the iOS
    // hint line is uncoded (nothing new on the wire).
    const val QUICK_RESTART_PHRASE = "network restore: no relay answer 20 s after it - restarting Tor"
    const val REOPEN_HINT_PHRASE = "network restore: no relay answer 90 s after it - showing the reopen hint"

    fun logQuickRestart() {
        platformLog("NetRestore", QUICK_RESTART_PHRASE)
        ConnectionLog.append(ConnectionLog.Kind.STALL, QUICK_RESTART_PHRASE, ConnectionLog.Code.TOR_RESTART)
    }

    fun logReopenHint() {
        platformLog("NetRestore", REOPEN_HINT_PHRASE)
        ConnectionLog.append(ConnectionLog.Kind.STALL, REOPEN_HINT_PHRASE)
    }
}
