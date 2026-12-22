package com.vg.run

/**
 * Whether the app process may END itself once the app has left the screen
 * (owner order 2026-12-10). Pure Kotlin, no Android type, so the whole rule is
 * unit-tested on the JVM (ProcessEndPolicyTest); [ProcessEnd] is the Android glue
 * that gathers the inputs and performs the kill.
 *
 * The rule, on every tier: the process ends as soon as no Tor is kept warm for it.
 * Reached from three places, and only these (ProcessEndSourceTest):
 *  - [Trigger.SESSION_TEARDOWN] — the end of `RunViewModel.onCleared`, after the
 *    whole-session teardown (MAXIMUM, a wipe, Tor not Connected / held off /
 *    mid-retry, external proxy mode, no Tor at all: nothing is kept, so it ends);
 *  - [Trigger.KEEP_ALIVE_ENDED] — the bounded keep-alive ended without reuse
 *    (`TorKeepAlive.expire`, after it stopped the kept Tor);
 *  - [Trigger.ALARM_WORK_DONE] — the inactivity-alarm receiver's `onReceive` has
 *    done its work (boot evaluation, retry, deadline: ignore, re-arm or wipe), and
 *    (its one extra WAIT) the system no longer reports a running receiver here: the
 *    platform may defer the broadcast's finish behind pending SharedPreferences
 *    writes. It is
 *    the ONLY code the system starts in this app that may open the device key (the
 *    sealed stamp read). Push wakes, the clipboard clear and every library component
 *    never open it (ProcessEndSourceTest keeps that census), so their processes hold
 *    nothing of the vault and stay cached like any app's.
 * All three run the IDENTICAL rule below, plus that one WAIT for the third.
 *
 * Why the order of the branches:
 *  - STAY first for everything that means "this process is (or is about to be) in
 *    use or is meant to live": a kept Tor (the keep-alive owns the process until it
 *    ends — its end is the second trigger), an activity instance (the user came
 *    back: a fresh session in the same process, as before), the system bringing the
 *    app to the front (a launch already decided but not yet delivered — the iOS
 *    "re-tap inside the exit window" trap), and an instrumentation run (the test
 *    runner shares the process).
 *  - WAIT for bounded work that must finish first: a wipe on another thread, the
 *    push SDK's late delete passes, the keep-alive service's own start/stop, a Tor
 *    child not yet confirmed gone, one of our push callbacks running in this
 *    process (a banner being posted). Ending inside any of them would turn a bounded
 *    residue into a permanent one, orphan a Tor binary, or lose a banner.
 *  - STAY when a wipe's erase is UNRESOLVED (RÚN-02): that state is RAM only, and
 *    its retry runs on the next foreground of THIS process; ending it would drop
 *    the retry. Rare (a refused Keystore delete), and the safe side.
 */
internal object ProcessEndPolicy {

    enum class Verdict { END, WAIT, STAY }

    enum class Trigger { SESSION_TEARDOWN, KEEP_ALIVE_ENDED, ALARM_WORK_DONE }

    data class Inputs(
        val trigger: Trigger,
        /** The work the trigger follows has finished (the session teardown, the alarm receiver's work). */
        val teardownComplete: Boolean,
        /** The bounded keep-alive is armed or holds a Tor. */
        val keptTor: Boolean,
        /** Any Activity instance exists in this process (created, not yet destroyed). */
        val anyActivityAlive: Boolean,
        /** The system reports this process at foreground importance (a launch is on its way). */
        val systemBringingAppForward: Boolean,
        /** An instrumentation test runner shares this process. */
        val underInstrumentation: Boolean,
        /** A wipe is between WipeEraseLatch.begin and finish. */
        val wipeInFlight: Boolean,
        /** A finished wipe's erase is not proven complete (RAM-only latch). */
        val eraseUnresolved: Boolean,
        /** The push SDK's bounded late delete passes are still running. */
        val pushTeardownPending: Boolean,
        /** The keep-alive foreground service was started and is not destroyed yet. */
        val keepAliveServicePending: Boolean,
        /** A Tor child (or a start attempt that may own one) is still alive. */
        val torChildAlive: Boolean,
        /** One of our push callbacks (FCM, UnifiedPush) is running in this process right now. */
        val pushCallbackInFlight: Boolean,
        /**
         * The system does not yet report this process as cached (importance below
         * CACHED): it still counts a component running here. Read only for
         * [Trigger.ALARM_WORK_DONE], or while [alarmBroadcastOpen]: it then means our
         * alarm broadcast is not finished.
         */
        val receiverRunning: Boolean,
        /**
         * The alarm receiver's broadcast is open in this process (from its onReceive until
         * its request is decided). While set, every trigger also waits on [receiverRunning].
         */
        val alarmBroadcastOpen: Boolean,
        /**
         * The request's time is up. Read only for [Trigger.ALARM_WORK_DONE], whose time
         * is [WAIT_MAX_MS] counted from the finish of its own broadcast: by then that
         * broadcast is long reported, so a process still above cached is kept there by
         * ANOTHER component (a push binding), which must not keep the device key in memory.
         */
        val waitedOut: Boolean = false,
        /**
         * A credential was checked in this process ([ProcessEnd.noteCredentialCheck]),
         * so a screen the user opens in it afterwards closes itself (unless a Tor is
         * kept, which is STAY above) and asks for the end again, and right then the
         * system still counts the process as on screen. With this set that moment is
         * WAITED out; without it, it means the user is back.
         */
        val credentialChecked: Boolean = false,
    )

    /**
     * How long [ProcessEnd] waits on WAIT before giving up (the process then stays).
     * The alarm trigger never gives up ([givesUpAtDeadline]); for it this is how long
     * another running component may postpone the end.
     */
    const val WAIT_MAX_MS: Long = 20_000L

    /** Poll step of that wait. */
    const val WAIT_POLL_MS: Long = 100L

    /** Poll step once [WAIT_MAX_MS] has passed (the alarm trigger only). */
    const val WAIT_POLL_SLOW_MS: Long = 1_000L

    fun pollMs(waitedOut: Boolean): Long = if (waitedOut) WAIT_POLL_SLOW_MS else WAIT_POLL_MS

    /**
     * A session teardown or a keep-alive end gives up after [WAIT_MAX_MS]. The alarm
     * receiver's request does not: it is the one system-started reader of the device
     * key, and nothing else would ever end that process (a phone showed the end land
     * 19 s after a push wake's 20 s binding; a second push would have outlasted it).
     */
    fun givesUpAtDeadline(trigger: Trigger): Boolean = trigger != Trigger.ALARM_WORK_DONE

    /**
     * The final main-thread read of the system state runs at least this long after the
     * waiter's last read. getMyMemoryState is served from a process-wide cache that
     * allows 2 real reads per 10 ms window (`RateLimitingCache(10, 2)`, API 36.1
     * sources); reads 12 ms apart fall in different windows, so the final read is a
     * real one unless two other reads in this process land in its own window.
     */
    const val FRESH_READ_GAP_MS: Long = 12L

    /**
     * True when a request has ended WITHOUT the end and nothing says the end will come
     * by itself: a wait that ran out, or an erase that stays unproven. From then on the
     * process lets a new screen in again ([ProcessEnd.refusesNewScreen]): a screen that
     * closes itself only makes sense where the process then ends, and without this an
     * app whose process cannot end would close on every open. Never for the ordinary
     * reasons to stay (a live Activity, a kept Tor, a teardown still running).
     */
    fun endOutOfReach(i: Inputs, trigger: Trigger, verdict: Verdict): Boolean = when (verdict) {
        Verdict.END -> false
        Verdict.WAIT -> i.waitedOut && givesUpAtDeadline(trigger)
        Verdict.STAY -> i.teardownComplete && !i.keptTor && !i.anyActivityAlive && !i.underInstrumentation &&
            !i.systemBringingAppForward && i.eraseUnresolved
    }

    fun decide(i: Inputs): Verdict = when {
        !i.teardownComplete || i.keptTor || i.anyActivityAlive || i.underInstrumentation -> Verdict.STAY
        // On screen with no Activity: the user coming back (STAY), except where a
        // credential was checked: there it is the tail of a screen that closed itself.
        i.systemBringingAppForward -> if (i.credentialChecked) Verdict.WAIT else Verdict.STAY
        i.wipeInFlight || i.pushTeardownPending || i.keepAliveServicePending || i.torChildAlive ||
            (i.receiverRunning && receiverCounts(i)) -> Verdict.WAIT
        i.eraseUnresolved -> Verdict.STAY
        // Last, so it only ever turns an END into a WAIT: with no push callback
        // running, every verdict is exactly the phone-proven one.
        i.pushCallbackInFlight -> Verdict.WAIT
        else -> Verdict.END
    }

    /**
     * Whether "the system still counts a component running here" holds the end: for the
     * alarm's own request until it has [Inputs.waitedOut], for any other trigger while
     * the alarm broadcast is open.
     */
    private fun receiverCounts(i: Inputs): Boolean =
        if (i.trigger == Trigger.ALARM_WORK_DONE) !i.waitedOut else i.alarmBroadcastOpen

    /** How long the final main-thread step must still wait after the waiter's last read. */
    fun finalReadDelayMs(msSinceLastRead: Long?): Long =
        if (msSinceLastRead == null || msSinceLastRead < 0) FRESH_READ_GAP_MS
        else (FRESH_READ_GAP_MS - msSinceLastRead).coerceAtLeast(0L)
}
