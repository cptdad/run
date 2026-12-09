package com.vg.run

import kotlin.time.TimeSource

/**
 * NETWORK-RESTORE KICK (2026-10-25) — the shared DECISION half of "the phone's
 * network came back: tell the embedded Tor at once". The platform owners feed it
 * default-network observations (Android: `ConnectivityManager`
 * default-network callback in `RunViewModel`; iOS: `NWPathMonitor` in
 * `AppState`) and act when [due] says FIRE: one `SETCONF DisableNetwork=1` /
 * `=0` toggle on the command channel (`TorManager.kickForNetworkRestore`, both
 * platforms), the in-flight relay requests aborted, the stall watch re-armed and
 * the push opt-out ladder's backoff ended early.
 *
 * WHY (chain:push Case A, the device run of 2026-10-25, Pixel 7): the network was
 * restored at ~05:00:25 UTC but Tor reported its first guard back up only at
 * 05:10:21 (GUARD_UP), and the relay logged the opt-out's DELETE at 05:10:35 —
 * past the test's 600 s budget. While offline, every guard connection failed, so
 * Tor marked its guards unreachable and only retried them on its own ~10-minute
 * schedule. Nothing in the app told Tor the network was back; the toggle makes
 * it reopen every OR connection now (guards, consensus, descriptors and
 * identity are kept). The toggle does NOT clear a guard's failure stamp, so it
 * does not end Tor's 10-minute primary-guard retry wait; [TorNetworkHold]
 * prevents the stamps instead.
 *
 * RULES (all here, unit-tested — NetworkRestoreKickTest):
 *  - The FIRST observation is the BASELINE, never a restore — the callback a
 *    registration delivers for the network that is already up does nothing.
 *    A baseline of "no network" counts as an observed loss.
 *  - A restore is a usable network after an OBSERVED LOSS, or a switch to a
 *    DIFFERENT default network. The same network re-reported (capability
 *    churn) is not one.
 *  - DEBOUNCED: [due] fires only once the network has stayed usable for
 *    [debounceMs] since the latest restore event; a loss inside the window
 *    cancels it, a further restore restarts it.
 *  - RATE-LIMITED: never two fires within [minIntervalMs]; a restore inside that
 *    interval is DEFERRED to its end, never dropped (a flapping network's last
 *    restore is the one that matters).
 *  - A LOSS is handled by the owner through [TorNetworkHold] (2026-12-09): with no
 *    usable network left, Tor's network access is switched off until a network is
 *    back. This class only records the loss.
 *  - NO TOGGLE AFTER OUR OWN RE-ENABLE (2026-12-09): if the owner switched Tor's
 *    network access back on since the loss ([noteTorNetworkOn], called when the
 *    `DisableNetwork=0` is decided), the restore is handled WITHOUT the toggle
 *    ([Decision.torNetworkOn]) and without the guard wait: the re-enable already
 *    reopened every connection, and a second toggle would close them again.
 *  - NO TOGGLE WHEN TOR GOT THERE FIRST (2026-12-08): if Tor reported a guard
 *    UP (`650 GUARD ENTRY … UP`, fed through [noteGuardUp] by both platforms'
 *    control-event readers) since the loss was observed — or, for a switch
 *    without a loss, since the switch — the restore is handled WITHOUT the
 *    toggle ([Decision.guardAlreadyUp]; the owner still re-arms the stall watch
 *    and wakes the ladder). Without a guard up the kick waits up to
 *    [guardWaitMs] from the restore for one, then toggles as before. WHY
 *    (iPhone 11, app unlocked in the foreground, Wi-Fi off ~100 s then on): Tor
 *    reconnected its guards by itself within ~1.5 s of the restore in every run;
 *    the toggle that followed closed those fresh connections, and introduction /
 *    rendezvous / directory circuits then failed with TIMEOUT until Tor opened new
 *    guard connections ~590 s later — first relay answer 641 s and 648 s after the
 *    restore (2026-12-07), 595 s in a same-day control (2026-12-08). The same
 *    phone with the toggle skipped (DEBUG `--test-network-restore-kick-off`):
 *    56 s; with this rule (skip line logged): 310 s — Tor still held its primary
 *    guards "not reachable" from the outage, so without the toggle it is faster,
 *    not always fast. Case A above (no guard back for 10 min) still gets its
 *    kick, 3 s later than before at most. CORRECTION (same evening, iPhone 12,
 *    this rule in force, skip line logged): 574 s and 554 s. The toggle is not
 *    the cause of the ~10-minute wait. ROOT CAUSE (2026-12-08 night, A20e with
 *    Tor's info log): during the outage Tor's failed circuit attempts stamp its
 *    primary guards as failed, and Tor retries a failed primary guard only after
 *    a fixed 10 minutes; circuits through other guards wait for a better guard.
 *    The cure is [TorNetworkHold] (no network → Tor's network access off, so no
 *    failure is recorded). What follows a restore without a relay answer is in
 *    [NetworkRestoreRecovery].
 *
 * The network KEY is an opaque per-network handle (Android's network handle,
 * iOS's preferred interface) used for equality only — it never reaches a log
 * line, the connection log or the wire. Thread-safe (lock-guarded): Android's
 * callbacks arrive on the ConnectivityManager thread.
 */
class NetworkRestoreKick internal constructor(
    private val debounceMs: Long,
    private val minIntervalMs: Long,
    private val guardWaitMs: Long,
    /** When Tor last reported a guard UP, on the same clock as the *At times;
     *  null = never. Production: the process-wide [noteGuardUp] clock. */
    private val lastGuardUpAtMs: () -> Long?,
) {
    /** Production constructor (also the one Swift sees: K/N exports no defaults
     *  for the internal one). */
    constructor(
        debounceMs: Long = DEBOUNCE_MS,
        minIntervalMs: Long = MIN_INTERVAL_MS,
    ) : this(debounceMs, minIntervalMs, GUARD_WAIT_MS, { guardUpClockMs() })

    private val lock = SyncLock()
    private var baselineSeen = false
    /** The current default network's key; null = none usable. */
    private var currentKey: String? = null
    private var lossObserved = false
    /** When the latest restore event arrived; null = no restore pending. */
    private var pendingSinceMs: Long? = null
    private var lastFireAtMs: Long? = null
    /** Since when a guard UP proves Tor reconnected by itself: the observed loss,
     *  or the switch for a switch without a loss. */
    private var reconnectAnchorMs: Long? = null
    /** When the owner last switched Tor's network access back on ([noteTorNetworkOn]). */
    private var torNetworkOnAtMs: Long? = null

    /** One [due] verdict: FIRE now, or re-check after [waitMs] (>= 0), or
     *  nothing pending ([waitMs] == [NO_RECHECK]). [rateLimited] = the wait is
     *  the rate limit's, not the debounce's (the owner logs that once).
     *  [guardAlreadyUp] (only with [fire]): Tor reconnected a guard by itself —
     *  handle the restore WITHOUT the `DisableNetwork` toggle. [torNetworkOn]
     *  (only with [fire]): the owner switched Tor's network access back on since
     *  the loss ([TorNetworkHold]) — no toggle either. */
    class Decision internal constructor(
        val fire: Boolean,
        val waitMs: Long,
        val rateLimited: Boolean = false,
        val guardAlreadyUp: Boolean = false,
        val torNetworkOn: Boolean = false,
    ) {
        /** Why the restore is handled without the toggle; null = toggle. */
        val noToggleReason: SkipReason?
            get() = when {
                torNetworkOn -> SkipReason.TOR_NETWORK_ON
                guardAlreadyUp -> SkipReason.GUARD_ALREADY_UP
                else -> null
            }

        override fun toString(): String =
            "Decision(fire=$fire, waitMs=$waitMs, rateLimited=$rateLimited, guardAlreadyUp=$guardAlreadyUp, torNetworkOn=$torNetworkOn)"
    }

    /** [noteTorNetworkOnAt] on the class's own monotonic clock. */
    fun noteTorNetworkOn() = noteTorNetworkOnAt(nowMs())

    /** The owner decided to switch Tor's network access back on (its own
     *  [TorNetworkHold]): a restore after the loss needs no toggle. */
    internal fun noteTorNetworkOnAt(nowMs: Long) = lock.withLock { torNetworkOnAtMs = nowMs }

    /** [observeAt] on the class's own monotonic clock. */
    fun observe(networkKey: String?): Long = observeAt(networkKey, nowMs())

    /**
     * Feed one default-network observation: [networkKey] is the usable default
     * network's opaque key, or null when there is none (lost / unsatisfied).
     * Returns how long until [due] should be asked, or [NO_RECHECK].
     */
    internal fun observeAt(networkKey: String?, nowMs: Long): Long = lock.withLock {
        if (!baselineSeen) {
            baselineSeen = true
            currentKey = networkKey
            lossObserved = networkKey == null
            if (lossObserved) reconnectAnchorMs = nowMs
            return@withLock NO_RECHECK
        }
        if (networkKey == null) {
            if (!lossObserved) reconnectAnchorMs = nowMs
            lossObserved = true
            currentKey = null
            pendingSinceMs = null
            return@withLock NO_RECHECK
        }
        val switched = networkKey != currentKey
        currentKey = networkKey
        if (!lossObserved && !switched) return@withLock NO_RECHECK
        if (!lossObserved) reconnectAnchorMs = nowMs
        lossObserved = false
        pendingSinceMs = nowMs
        debounceMs
    }

    /** [observeLostAt] on the class's own monotonic clock. */
    fun observeLost(networkKey: String): Long = observeLostAt(networkKey, nowMs())

    /**
     * Android's `onLost(network)`: a loss only if it is the CURRENT default
     * network (a lost non-default network changes nothing). iOS reports an
     * unsatisfied path as `observe(null)` instead.
     */
    internal fun observeLostAt(networkKey: String, nowMs: Long): Long {
        val isCurrent = lock.withLock { baselineSeen && currentKey == networkKey }
        return if (isCurrent) observeAt(null, nowMs) else NO_RECHECK
    }

    /** True while a usable network is known and no loss is outstanding. */
    fun isNetworkUp(): Boolean = lock.withLock { baselineSeen && currentKey != null }

    /** [dueAt] on the class's own monotonic clock. */
    fun due(): Decision = dueAt(nowMs())

    /**
     * Is the pending restore due? A FIRE has already been booked (the rate-limit
     * clock starts) and cleared the pending restore, so a repeated call can never
     * fire twice for one restore.
     */
    internal fun dueAt(nowMs: Long): Decision = lock.withLock {
        val since = pendingSinceMs ?: return@withLock Decision(false, NO_RECHECK)
        if (currentKey == null) {
            pendingSinceMs = null
            return@withLock Decision(false, NO_RECHECK)
        }
        val settled = nowMs - since
        if (settled < debounceMs) return@withLock Decision(false, debounceMs - settled)
        val last = lastFireAtMs
        if (last != null && nowMs - last < minIntervalMs) {
            return@withLock Decision(false, minIntervalMs - (nowMs - last), rateLimited = true)
        }
        val anchor = reconnectAnchorMs ?: since
        val torOn = torNetworkOnAtMs
        val torNetworkOn = torOn != null && torOn >= anchor
        val guardUp = lastGuardUpAtMs()
        val guardAlreadyUp = guardUp != null && guardUp >= anchor
        // No guard back yet: give Tor's own reconnect until guardWaitMs (not needed
        // after our own re-enable — that already reopened every connection).
        if (!torNetworkOn && !guardAlreadyUp && settled < guardWaitMs) {
            return@withLock Decision(false, guardWaitMs - settled)
        }
        pendingSinceMs = null
        lastFireAtMs = nowMs
        Decision(true, NO_RECHECK, guardAlreadyUp = guardAlreadyUp, torNetworkOn = torNetworkOn)
    }

    /** Why a due kick did not reach Tor. Closed vocabulary — the [text] is the
     *  only thing ever logged. */
    enum class SkipReason(val text: String) {
        NOT_EMBEDDED_TOR("not embedded Tor"),
        TOR_NOT_RUNNING("Tor not running"),
        TOR_RETRYING("Tor internal retry in flight"),
        RELAUNCH_REQUIRED("Tor needs an app relaunch"),
        CONTROL_DOWN("control channel down"),
        PORT_HANDOUT("SOCKS port hand-out in progress"),
        REFUSED("Tor refused the network toggle"),
        GUARD_ALREADY_UP("Tor reconnected a guard by itself"),
        TOR_NETWORK_ON("Tor network access was switched back on"),
    }

    companion object {
        /** The network must stay up this long before the kick (a re-associating
         *  Wi-Fi often reports available → lost → available within a second). */
        const val DEBOUNCE_MS: Long = 2_000L
        /** The kick's own minimum spacing — independent of every other rung's. */
        const val MIN_INTERVAL_MS: Long = 15_000L
        /** Without a guard UP, the toggle waits this long from the restore for
         *  Tor's own reconnect (measured on an iPhone: within ~1.5 s). */
        const val GUARD_WAIT_MS: Long = 5_000L
        const val NO_RECHECK: Long = -1L

        // Fixed phrases — identical on both platforms (they call these helpers).
        // No code: the connect-telemetry vocabulary is unchanged, so these lines
        // stay in the panel / debug log and never travel.
        const val KICK_SENT_PHRASE = "network restored: tor kick sent"
        const val LOST_PHRASE = "network lost: waiting for it to return"
        /** Logged by both owners the moment a restore becomes pending, before the
         *  debounce: a restore with a loss line and without this one was never
         *  reported to the app (Samsung A20e, 2026-12-08: Wi-Fi back after 84 s, no
         *  restore line at all, recovery only through the Tor restart 137 s later). */
        const val SEEN_PHRASE = "network back: checking Tor"
        const val SKIP_PREFIX = "network restore: skipped"

        fun skipLine(reason: SkipReason): String = "$SKIP_PREFIX (${reason.text})"
        fun deferredLine(waitMs: Long): String =
            "network restore: kick deferred ${(waitMs + 999) / 1000} s (rate limit)"

        fun logKickSent() = log(KICK_SENT_PHRASE)
        fun logLost() = log(LOST_PHRASE)
        fun logSeen() = log(SEEN_PHRASE)
        fun logSkip(reason: SkipReason) = log(skipLine(reason))
        fun logDeferred(waitMs: Long) = log(deferredLine(waitMs))

        private fun log(line: String) {
            platformLog("NetRestore", line)
            ConnectionLog.append(ConnectionLog.Kind.STALL, line)
        }

        private val CLOCK_ORIGIN = TimeSource.Monotonic.markNow()
        private fun nowMs(): Long = CLOCK_ORIGIN.elapsedNow().inWholeMilliseconds

        private val guardLock = SyncLock()
        private var guardUpAtMs: Long? = null

        /** Tor reported `GUARD ENTRY … UP` (any guard; nothing about it is kept).
         *  Called from both control-event readers, on their own threads. */
        fun noteGuardUp() {
            val now = nowMs()
            guardLock.withLock { guardUpAtMs = now }
        }

        private fun guardUpClockMs(): Long? = guardLock.withLock { guardUpAtMs }
    }
}
