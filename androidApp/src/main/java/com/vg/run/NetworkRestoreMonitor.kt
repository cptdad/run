package com.vg.run

import android.app.Application
import android.net.ConnectivityManager
import android.net.Network
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The network-restore hook (iOS sibling: AppState startNetworkRestoreMonitor):
 * the default-network callback, the one debounce timer and the rate-limit
 * deferral latch. The decision (baseline, debounce, rate limit) is the shared
 * [NetworkRestoreKick]; the ACTION stays with the owner as [onRestore]
 * (RunViewModel.performNetworkRestoreKick reads the Tor manager, the vault, the
 * move freeze and the connect phase).
 *
 * TOR'S NETWORK ACCESS FOLLOWS THE PHONE'S (2026-12-09, shared [TorNetworkHold]):
 * when the default network is lost and the system has no other one, the embedded
 * Tor ([currentTor]) is told `DisableNetwork=1` so it records no guard failures;
 * the restore callback switches it back on at once (before the debounce — the
 * restore that follows then skips its own toggle). While the hold lasts, the OS
 * network state is re-read every [TorNetworkHold.RECHECK_MS] (the fallback for a
 * restore the callback never reported): a network found that way is handled as
 * the callback would have handled it.
 *
 * PROCESS-scoped for its owner: [register] once at construction, [unregister] in
 * onCleared. A lock must NOT stop it, or the opt-out ladder's network-restore
 * wake dies with the first re-auth lock. The network handle is an equality key
 * only, never logged. Main thread for every state change ([scope] is the owner's
 * viewModelScope).
 */
internal class NetworkRestoreMonitor(
    private val app: Application,
    private val scope: CoroutineScope,
    /** The embedded Tor whose network access follows the phone's; null = none
     *  (external proxy, direct, not started). */
    private val currentTor: () -> TorManager?,
    /** Tor's network access is back on after our no-network hold and the SOCKS
     *  port re-pointed ([NetworkBackAsk.Trigger.TOR_NETWORK_ON]); runs inside the
     *  decided step, so a cancelled re-check cannot skip it. */
    private val onTorNetworkOn: () -> Unit,
    /** `noToggle` = why the restore needs no DisableNetwork toggle
     *  ([NetworkRestoreKick.Decision.noToggleReason]); null = toggle. */
    private val onRestore: suspend (noToggle: NetworkRestoreKick.SkipReason?) -> Unit,
) {
    private val networkRestoreKick = NetworkRestoreKick()
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var networkRestoreCheckJob: Job? = null
    /** Rate-limit deferral already logged for the pending restore. */
    private var networkRestoreDeferralLogged = false
    /** The slow re-check while Tor's network access is held off; null = none. */
    private var torNetworkRecheckJob: Job? = null
    /** The default network last reported lost (equality key only). `onLost` arrives
     *  BEFORE ConnectivityService clears its default (Samsung A20e, 2026-12-09: the
     *  callback 60 ms ahead of "Sending DISCONNECTED … isDefaultNetwork=true"), so
     *  `activeNetwork` may still name it: it never counts as "another network". A
     *  network that reconnects gets a new handle. */
    private var lastLostKey: String? = null

    fun register() {
        val cm = app.getSystemService(ConnectivityManager::class.java) ?: return
        // BASELINE first: the network that is up now (or none). The callback the
        // registration delivers for that same network is then a no-op, and with
        // none up the first onAvailable is a genuine restore.
        val active = try { cm.activeNetwork } catch (_: Exception) { null }
        networkRestoreKick.observe(active?.networkHandle?.toString())
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val key = network.networkHandle.toString()
                scope.launch {
                    // DEBUG phone proof of the re-check (release: always false).
                    if (TestHooks.missNetworkRestoreCallback && !networkRestoreKick.isNetworkUp()) {
                        LogBuffer.append("W", "NetRestore", "network restore callback ignored (test switch)")
                        return@launch
                    }
                    onNetworkAvailable(key, viaCheck = false)
                }
            }

            override fun onLost(network: Network) {
                val key = network.networkHandle.toString()
                scope.launch {
                    val wasUp = networkRestoreKick.isNetworkUp()
                    networkRestoreKick.observeLost(key)
                    if (wasUp && !networkRestoreKick.isNetworkUp()) {
                        lastLostKey = key
                        networkRestoreCheckJob?.cancel()
                        NetworkRestoreKick.logLost()
                        followTor(viaCheck = false)
                    }
                }
            }
        }
        try {
            cm.registerDefaultNetworkCallback(cb)
            networkCallback = cb
        } catch (e: Exception) {
            // Never fatal: without the hook Tor recovers on its own schedule, as before.
            LogBuffer.append("W", "NetRestore", "network callback unavailable (${e.javaClass.simpleName})")
        }
    }

    fun unregister() {
        networkRestoreCheckJob?.cancel()
        torNetworkRecheckJob?.cancel()
        torNetworkRecheckJob = null
        val cb = networkCallback ?: return
        networkCallback = null
        try {
            app.getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        } catch (_: Exception) {}
    }

    /**
     * Does the phone have a usable network now? The default-network view, or —
     * between a default's loss and its replacement, or after a restore the callback
     * never reported — the system's current default network. A Wi-Fi → mobile
     * switch therefore never reads as "no network".
     */
    fun isNetworkUp(): Boolean = networkRestoreKick.isNetworkUp() || activeNetworkKey() != null

    /** The system's current default network, never the one just reported lost. */
    private fun activeNetworkKey(): String? {
        val key = try {
            app.getSystemService(ConnectivityManager::class.java)?.activeNetwork?.networkHandle?.toString()
        } catch (_: Exception) {
            null
        }
        return if (key == lastLostKey) null else key
    }

    /** A usable default network (the callback, or the re-check standing in for it). */
    private suspend fun onNetworkAvailable(key: String, viaCheck: Boolean) {
        lastLostKey = null
        val wait = networkRestoreKick.observe(key)
        scheduleNetworkRestoreCheck(wait)
        // Tor back on at once, not after the debounce; the restore that becomes due
        // then sees noteTorNetworkOn and does not toggle again.
        followTor(viaCheck)
    }

    /** One [TorNetworkHold] step on the current Tor, then the re-check armed while
     *  the hold lasts (and dropped once it is over). */
    private suspend fun followTor(viaCheck: Boolean) {
        val tor = currentTor()
        if (tor != null) {
            tor.followPhoneNetwork(
                networkUp = isNetworkUp(),
                onSwitchingOn = { networkRestoreKick.noteTorNetworkOn() },
                viaCheck = viaCheck,
                onSwitchedOn = onTorNetworkOn,
            )
        }
        if (tor?.isNetworkHeldOff == true) armTorNetworkRecheck() else {
            torNetworkRecheckJob?.cancel()
            torNetworkRecheckJob = null
        }
    }

    /** While the hold lasts: re-read the OS network state every RECHECK_MS. Ends by
     *  itself once the current Tor is no longer held (switched on, restarted, gone). */
    private fun armTorNetworkRecheck() {
        if (torNetworkRecheckJob?.isActive == true) return
        torNetworkRecheckJob = scope.launch {
            while (true) {
                delay(TorNetworkHold.RECHECK_MS)
                if (currentTor()?.isNetworkHeldOff != true) break
                val key = activeNetworkKey()
                if (key != null && !networkRestoreKick.isNetworkUp()) {
                    // The callback never reported this network: handle it as it would have.
                    onNetworkAvailable(key, viaCheck = true)
                } else {
                    followTor(viaCheck = true)
                }
            }
            torNetworkRecheckJob = null
        }
    }

    /** One timer, replaced on every restore event (that IS the debounce). */
    private fun scheduleNetworkRestoreCheck(waitMs: Long) {
        if (waitMs < 0) return
        NetworkRestoreKick.logSeen()
        networkRestoreCheckJob?.cancel()
        networkRestoreCheckJob = scope.launch {
            var wait = waitMs
            while (true) {
                delay(wait)
                val d = networkRestoreKick.due()
                if (d.fire) {
                    networkRestoreDeferralLogged = false
                    // NonCancellable: a newer restore event replaces this job, and
                    // cancelling the kick between its SOCKS-port block and the
                    // readback would leave the port blocked. Bounded by the control
                    // socket's own read timeout.
                    withContext(NonCancellable) { onRestore(d.noToggleReason) }
                    return@launch
                }
                if (d.waitMs < 0) return@launch
                if (d.rateLimited && !networkRestoreDeferralLogged) {
                    networkRestoreDeferralLogged = true
                    NetworkRestoreKick.logDeferred(d.waitMs)
                }
                wait = d.waitMs
            }
        }
    }
}
