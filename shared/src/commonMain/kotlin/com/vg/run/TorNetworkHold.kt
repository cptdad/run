package com.vg.run

/**
 * TOR NETWORK ACCESS FOLLOWS THE PHONE'S NETWORK (2026-12-09, owner order) — the
 * shared DECISION half. One instance per Tor process (Android: per `TorManager`,
 * so a Tor restart starts clean; iOS: `TorManager.shared`, tor_main runs once).
 *
 * WHY (root cause, Samsung A20e with Tor's info log, 2026-12-08): while the phone
 * has no network Tor keeps launching circuits, every guard connection fails, and
 * its three PRIMARY guards get a failure stamp seconds before the network returns.
 * Tor retries a failed primary guard on a fixed 10-minute schedule
 * (`entry_guard_consider_retry` / `get_retry_schedule`, entrynodes.c, Tor 0.4.9).
 * After the restore it reaches non-primary guards within ~2 s, but circuits through
 * them wait "for a better guard" and are almost never released, so a relay request
 * (an introduction AND a rendezvous circuit) waited ~10 minutes: 636, 26, 636, 641,
 * 622 s with the app's Tor restart switched off. NEWNYM, a `DisableNetwork` toggle
 * AFTER the restore and `NumPrimaryGuards` do not cure it; `DROPGUARDS` is refused
 * (anyone who can cut the network could then force a guard rotation).
 *
 * THE CURE: `SETCONF DisableNetwork=1` while the phone has NO usable network, `=0`
 * when one is back. With the network disabled Tor launches nothing, so it records
 * no guard failure (tested by hand 2 of 2 rounds: 7.5 s from restore to answer).
 *
 * RULES (all here, unit-tested — TorNetworkHoldTest):
 *  - OFF only when the phone has no usable network AT ALL (the owner decides that
 *    from the OS; a Wi-Fi → mobile switch with another network up is not one) and
 *    the Tor is CONNECTED (bootstrap done, SOCKS port handed out, control channel
 *    up). A Tor still bootstrapping is left to its own rungs (the bootstrap-stall
 *    re-kick toggles the same option and would undo the hold).
 *  - ON as soon as a network is up while the hold is OURS — from the restore
 *    callback, a slow re-check of the OS network state while the hold lasts
 *    ([RECHECK_MS], the fallback against a missed restore callback) and the
 *    app-foreground hook. Tor never stays off because of us while a network is up.
 *  - Only OUR OWN `=1` is ever undone: no other owner of `DisableNetwork` (start-up,
 *    the kicks) is consulted or fought, and a Tor that was never held is never
 *    switched on from here.
 *  - The state is OPTIMISTIC: [next] books the hold (or its end) when it decides,
 *    before the command is written, because both platforms send control commands
 *    in decision order on one connection (Android: the FIFO control mutex; iOS: the
 *    controller's single queue). A refused `=1` ([offNotApplied]) drops the hold; a
 *    refused or unsent `=0` ([onNotApplied]) restores it, so the re-check retries.
 *    A reply that never arrives leaves the decided state — off stays held (and is
 *    re-enabled later), on stays released (a duplicate `=0` is harmless).
 *
 * Known residual: guard failures recorded in the fraction of a second between the
 * network going and the `=1` landing; that restore then behaves as before (the
 * Android 20 s Tor restart and the iPhone reopen text still apply).
 *
 * Thread-safe (lock-guarded); every phrase is fixed text, no identifier.
 */
class TorNetworkHold {

    /** What the owner must do now. */
    enum class Step { STAY, SWITCH_OFF, SWITCH_ON }

    private val lock = SyncLock()
    private var held = false
    /** A failed `=0` of the current hold was already logged (one line per hold). */
    private var onFailureLogged = false

    /** True while OUR `DisableNetwork=1` stands (sent, and not yet undone). */
    val isHeld: Boolean get() = lock.withLock { held }

    /**
     * One decision. [networkUp] = the OS reports a usable network now;
     * [torConnected] = this Tor is Connected with its control channel up (only read
     * for switching off). Books the decided state before the command goes out.
     */
    fun next(networkUp: Boolean, torConnected: Boolean): Step = lock.withLock {
        when {
            held && networkUp -> { held = false; Step.SWITCH_ON }
            !held && !networkUp && torConnected -> {
                held = true
                onFailureLogged = false
                Step.SWITCH_OFF
            }
            else -> Step.STAY
        }
    }

    /** Tor refused our `=1` (or it was never written): nothing was switched off. */
    fun offNotApplied() = lock.withLock { held = false }

    /** Our `=0` was refused or could not be written: the hold stands, the re-check
     *  retries. True the first time for this hold (the owner logs it once). */
    fun onNotApplied(): Boolean = lock.withLock {
        held = true
        val first = !onFailureLogged
        onFailureLogged = true
        first
    }

    /** This Tor is gone (stopped, or its thread is dead): nothing is left to switch
     *  on, so the hold is forgotten. A new Tor process always starts with the network on. */
    fun clear() = lock.withLock {
        held = false
        onFailureLogged = false
    }

    companion object {
        /** While the hold lasts, the OS network state is re-read this often (the
         *  fallback against a missed restore callback; one A20e restore on
         *  2026-12-08 reached the app with no callback at all). */
        const val RECHECK_MS: Long = 10_000L

        // Fixed phrases — identical on both platforms (they call these helpers).
        // Uncoded like the other NetRestore lines: nothing new on the wire.
        const val OFF_PHRASE = "network lost: Tor network access off"
        const val ON_PHRASE = "network back: Tor network access on"
        const val CHECK_ON_PHRASE = "network check: a network is up but Tor was still off - switching it on"
        const val OFF_FAILED_PHRASE = "network lost: Tor network access could not be switched off"
        const val ON_FAILED_PHRASE = "network back: Tor network access could not be switched on - trying again"

        fun logOff() = log(OFF_PHRASE)
        /** [viaCheck] = the re-check or the foreground hook found the network, not the callback. */
        fun logOn(viaCheck: Boolean) = log(if (viaCheck) CHECK_ON_PHRASE else ON_PHRASE)
        fun logOffFailed() = log(OFF_FAILED_PHRASE)
        fun logOnFailed() = log(ON_FAILED_PHRASE)

        private fun log(line: String) {
            platformLog("NetRestore", line)
            ConnectionLog.append(ConnectionLog.Kind.STALL, line)
        }
    }
}
