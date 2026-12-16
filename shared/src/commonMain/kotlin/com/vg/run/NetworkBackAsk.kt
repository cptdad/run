package com.vg.run

/**
 * NETWORK BACK: ASK THE RELAY NOW (2026-12-09, owner order; both platforms).
 *
 * After an outage nothing sent a relay request once Tor's network access was back:
 * the session waited for its next scheduled health probe (8–12 s heartbeat) or
 * control sweep (60–90 s idle), while Tor answered within 1–3 s of a request. Samsung
 * A20e, 2026-12-09, nine rounds after a ~320 s Wi-Fi cut: the first request left
 * 1.5–11.7 s after `DisableNetwork=0`, and every first request was answered.
 *
 * The rule: when Tor's network access is back on and the SOCKS port is re-pointed —
 * our own no-network hold ended ([Trigger.TOR_NETWORK_ON]), or a restore without a
 * hold ran its action ([Trigger.RESTORE]: the toggle completed, or it was skipped
 * because Tor had already reconnected a guard) — the session's WAITING loops send
 * their next request now: the platform wakes the relay health probe's sleep, and
 * [ask] wakes the control loop's idle wait through [UnreadSweepWake.networkBack].
 * Nothing else: no request of its own, no timer, no retry. A request already in
 * flight is left alone (the port re-point's new-circuit abort already re-sends what
 * slipped into the gap), and if the woken request fails the existing schedule, the
 * Android 20 s Tor restart and the iPhone 90 s reopen text carry on unchanged.
 *
 * One ask per restore event: a restore whose action finds the hold already ended
 * ([NetworkRestoreKick.SkipReason.TOR_NETWORK_ON]) does not ask again. Never while
 * the network is down, Tor is not Connected, the SOCKS port is blocked, or no
 * session is open (vault locked, move freeze, no transport).
 *
 * Pure, so both owners (RunViewModel / AppState) use one table, unit tested in
 * NetworkBackAskTest. One fixed phrase, no code: nothing new on the wire.
 */
object NetworkBackAsk {

    enum class Trigger {
        /** Our no-network hold ended: `DisableNetwork=0` applied and the SOCKS
         *  readback ran (Android: the end of switchNetworkOn; iOS: the readback). */
        TOR_NETWORK_ON,
        /** The network-restore action ran (after its debounce) — the toggle
         *  completed, or it was skipped. */
        RESTORE,
    }

    const val PHRASE = "network back: asking the relay now"

    /**
     * @param restoreSkip for [Trigger.RESTORE]: why the action sent no toggle (null =
     *   the toggle reached Tor and its readback ran). Ignored for TOR_NETWORK_ON.
     * @param sessionOpen vault open, no move freeze, a transport wired.
     * @param torConnected the embedded Tor is Connected (bootstrap done, port handed out).
     * @param networkUp the OS reports a usable network now.
     * @param portUsable the published SOCKS port is not blocked ([portUsable]).
     */
    fun shouldAsk(
        trigger: Trigger,
        restoreSkip: NetworkRestoreKick.SkipReason?,
        sessionOpen: Boolean,
        torConnected: Boolean,
        networkUp: Boolean,
        portUsable: Boolean,
    ): Boolean {
        if (!sessionOpen || !torConnected || !networkUp || !portUsable) return false
        return when (trigger) {
            Trigger.TOR_NETWORK_ON -> true
            Trigger.RESTORE ->
                restoreSkip == null || restoreSkip == NetworkRestoreKick.SkipReason.GUARD_ALREADY_UP
        }
    }

    /** The published SOCKS port reaches a listener: set, and not blocked by a move
     *  in flight or a lost readback ([SocksPortRedirect]). */
    fun portUsable(publishedPort: Int): Boolean =
        publishedPort > 0 && SocksPortRedirect.resolve(publishedPort) != SocksPortRedirect.BLOCKED_PORT

    /** The shared half of an ask: the phrase, and the control loop's idle wait
     *  woken. The caller wakes its own health-probe sleep. */
    fun ask() {
        platformLog("NetRestore", PHRASE)
        ConnectionLog.append(ConnectionLog.Kind.STALL, PHRASE)
        UnreadSweepWake.networkBack()
    }
}
