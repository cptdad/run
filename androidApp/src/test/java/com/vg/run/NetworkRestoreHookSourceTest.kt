package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Network-restore kick (2026-10-25) — the Android WIRING. The decision itself
 * (baseline, debounce, rate limit) is pinned behaviourally in commonTest
 * (NetworkRestoreKickTest); `RunViewModel` is an `AndroidViewModel`, not
 * constructible at this plain-JVM tier, so its wiring is pinned at source level
 * (comments stripped, same technique as [BackTapLatencySourceTest]):
 *
 *  - the state the callback touches is declared ABOVE `init` (Kotlin runs
 *    property initializers and init blocks in textual order — a field declared
 *    below would still be null when `init` registers the callback);
 *  - the BASELINE is seeded from `activeNetwork` before the callback is
 *    registered (the registration's own initial callback must not kick);
 *  - `onCleared` unregisters it;
 *  - the action is embedded-Tor-only and runs the kick non-cancellably;
 *  - the sweep stands down while an opt-out ladder is active.
 */
class NetworkRestoreHookSourceTest {

    private val vm: String by lazy { read(SourcePins.RUN_VIEW_MODEL) }
    /** The hook (callback, timer, deferral latch) moved here out of RunViewModel (R4). */
    private val monitor: String by lazy { read("androidApp/src/main/java/com/vg/run/NetworkRestoreMonitor.kt") }
    /** The opt-out ladder and the dereg sweep moved here out of RunViewModel. */
    private val pushCoordinator: String by lazy { read(SourcePins.PUSH_REGISTRATION_COORDINATOR) }

    @Test
    fun hookState_isDeclaredAboveInit_andInitRegistersIt() {
        val initAt = vm.indexOf("\n    init {")
        assertTrue("init block must exist", initAt >= 0)
        for (decl in listOf(
            "private val networkRestoreEpoch = MutableStateFlow(0L)",
            "private val networkRestore = NetworkRestoreMonitor(",
        )) {
            val at = vm.indexOf(decl)
            assertTrue("`$decl` must exist", at >= 0)
            assertTrue("`$decl` must be declared ABOVE init (textual init order)", at < initAt)
        }
        // The monitor's own state is constructor-time (class property initializers
        // run before register() can be called).
        for (decl in listOf(
            "private val networkRestoreKick = NetworkRestoreKick()",
            "private var networkCallback:",
            "private var networkRestoreCheckJob:",
        )) {
            assertTrue("NetworkRestoreMonitor must declare `$decl`", monitor.contains(decl))
        }
        val init = vm.functionBody("    init {")
        assertTrue("init must register the hook", init.contains("networkRestore.register()"))
        assertFalse(
            "the hook moved to NetworkRestoreMonitor — no stale copy in RunViewModel",
            vm.contains("registerDefaultNetworkCallback("),
        )
    }

    @Test
    fun baselineIsSeeded_beforeTheCallbackIsRegistered() {
        val body = monitor.functionBody("    fun register() {")
        val seed = body.indexOf("networkRestoreKick.observe(active?.networkHandle?.toString())")
        val reg = body.indexOf("cm.registerDefaultNetworkCallback(cb)")
        assertTrue("baseline seed from activeNetwork must exist. Body:\n$body", seed >= 0)
        assertTrue("registerDefaultNetworkCallback must exist", reg >= 0)
        assertTrue("the baseline must be seeded BEFORE registration", seed < reg)
        assertTrue("onLost must route through observeLost (current network only)", body.contains("networkRestoreKick.observeLost(key)"))
    }

    @Test
    fun onCleared_unregistersTheHook() {
        val body = vm.functionBody("    override fun onCleared() {")
        assertTrue("onCleared must unregister the network callback", body.contains("networkRestore.unregister()"))
        val unreg = monitor.functionBody("    fun unregister() {")
        assertTrue(unreg.contains("unregisterNetworkCallback(cb)"))
    }

    @Test
    fun action_isEmbeddedTorOnly_andTheKickIsNonCancellable() {
        val body = vm.functionBody("    private suspend fun performNetworkRestoreKick(noToggle: NetworkRestoreKick.SkipReason?) {")
        val scope = body.indexOf("if (externalProxyMode || !RelayConfig.isTorRequired)")
        val kick = body.indexOf("tor.kickForNetworkRestore()")
        assertTrue("scope gate must exist. Body:\n$body", scope >= 0)
        assertTrue("the kick must exist", kick >= 0)
        assertTrue("the scope gate must run BEFORE the kick", scope < kick)
        assertTrue("the ladder wake must be bumped", body.contains("networkRestoreEpoch.update { it + 1 }"))
        // 2026-12-08 / 2026-12-09: Tor already reconnected a guard, or the monitor
        // already switched Tor's network access back on → no toggle (it would close
        // those fresh connections), decided BEFORE the kick call.
        val noToggleSkip = body.indexOf("if (noToggle != null) noToggle")
        assertTrue("the no-toggle skip must exist", noToggleSkip >= 0)
        assertTrue("the no-toggle skip must win over the kick", noToggleSkip < kick)
        val schedule = monitor.functionBody("    private fun scheduleNetworkRestoreCheck(waitMs: Long) {")
        assertTrue(
            "the kick must run NonCancellable (a replaced timer must not cut a SOCKS-port move short)",
            schedule.contains("withContext(NonCancellable) { onRestore(d.noToggleReason) }"),
        )
        assertTrue(
            "the monitor's onRestore must be the ViewModel's performNetworkRestoreKick",
            Regex("""private val networkRestore = NetworkRestoreMonitor\((?s).*?\)\s*\{\s*noToggle\s*->\s*performNetworkRestoreKick\(noToggle\)\s*\}""")
                .containsMatchIn(vm),
        )
    }

    /** A restore that becomes pending is logged at once, before the debounce, on both
     *  platforms: without the line a silent restore cannot be told from one the system
     *  never reported (Samsung A20e, 2026-12-08). */
    @Test
    fun aPendingRestore_isLoggedBeforeTheDebounce_onBothPlatforms() {
        val schedule = monitor.functionBody("    private fun scheduleNetworkRestoreCheck(waitMs: Long) {")
        val seen = schedule.indexOf("NetworkRestoreKick.logSeen()")
        assertTrue("Android must log the pending restore", seen >= 0)
        assertTrue("... after the not-a-restore return", schedule.indexOf("if (waitMs < 0) return") in 0 until seen)
        assertTrue("... and before the timer", seen < schedule.indexOf("delay(wait)"))
        val ios = read("iosApp/iosApp/AppState.swift")
        val iosSchedule = ios.functionBody("    private func scheduleNetworkRestoreCheck(afterMs ms: Int64) {")
        val iosSeen = iosSchedule.indexOf("NetworkRestoreKick.companion.logSeen()")
        assertTrue("iOS must log the pending restore", iosSeen >= 0)
        assertTrue("... after the not-a-restore return", iosSchedule.indexOf("guard ms >= 0 else { return }") in 0 until iosSeen)
        assertTrue("... and before the timer", iosSeen < iosSchedule.indexOf("DispatchWorkItem"))
    }

    @Test
    fun sweep_standsDownWhileAnOptOutLadderIsActive() {
        val body = pushCoordinator.functionBody("    private suspend fun sweepPendingPushDeregistration() {")
        assertFalse(
            "the sweep moved to PushRegistrationCoordinator — no stale copy in RunViewModel",
            vm.contains("fun sweepPendingPushDeregistration("),
        )
        val guard = body.indexOf("if (pushDeregLaddersActive.get() > 0)")
        val pass = body.indexOf("unregisterAllParallelReturningFailures(")
        assertTrue("ladder guard must exist. Body:\n$body", guard >= 0)
        assertTrue("the sweep's pass must be the fail-fast one", pass >= 0)
        assertTrue("the guard must precede the pass", guard < pass)
    }

    // ---- 2026-12-08: what follows a restore without a relay answer -----------

    /** Android: a restore that found Tor Connected and the session open anchors the
     *  20 s window to itself; the stall watch restarts Tor when it runs out, with no
     *  NEWNYM rungs, after the isMidInternalRetry deferral, and keeps the Stalled tail. */
    @Test
    fun android_restoreAnchorsTheShortWindow_onlyForAConnectedTor() {
        val body = vm.functionBody("    private suspend fun performNetworkRestoreKick(noToggle: NetworkRestoreKick.SkipReason?) {")
        val connected = body.indexOf("tor.state.value is TorManager.ConnectionState.Connected && !tor.isMidInternalRetry")
        val kick = body.indexOf("tor.kickForNetworkRestore()")
        assertTrue("Tor's state must be read at the restore. Body:\n$body", connected >= 0)
        assertTrue("... BEFORE the toggle", connected < kick)
        val session = body.indexOf("if (vault != null && !moveQuiesced) {")
        val anchor = body.indexOf("networkRestoreQuickAtMs = if (torConnectedAtRestore) SystemClock.elapsedRealtime() else null")
        val rearm = body.indexOf("startRelayStallWatch()")
        assertTrue("the anchor must be set (or dropped) on every restore", anchor >= 0)
        assertTrue("... only for an open session", session in 0 until anchor)
        assertTrue("... before the watch is re-armed", anchor < rearm)
    }

    @Test
    fun android_stallWatch_quickRestartSkipsNewnym_andKeepsDeferralAndTail() {
        val fn = vm.functionBody("    private fun startRelayStallWatch() {")
        val decide = fn.indexOf("NetworkRestoreRecovery.quickRestartWaitMs(")
        val reachableReturn = fn.indexOf("if (quickWaitMs == null) return@collectLatest")
        val answered = fn.indexOf("NetworkRestoreRecovery.answeredSince(quickAnchor, lastRelayAnswerElapsedMs)")
        val deferral = fn.indexOf("if (torManager?.isMidInternalRetry != true) break")
        val quickBranch = fn.indexOf("if (quickAnchor != null) {")
        val quickLog = fn.indexOf("NetworkRestoreRecovery.logQuickRestart()")
        val newnym = fn.indexOf("requestNewCircuit()")
        val restart = fn.indexOf("restartTor()")
        val stalled = fn.indexOf("_relayConnectPhase.value = RelayConnectPhase.Stalled")
        assertTrue("the shared decision must be used. Body:\n$fn", decide >= 0)
        assertTrue("a stale `reachable` must not end a live short window", reachableReturn > decide)
        assertTrue("an answer inside the window must end it after the wait", answered in 0 until deferral)
        assertTrue("the isMidInternalRetry deferral stays ahead of the restart", deferral in 0 until quickBranch)
        assertTrue("the quick branch logs its own phrase", quickLog > quickBranch)
        assertTrue("the quick branch comes before the NEWNYM rung (it skips it)", quickLog < newnym)
        assertTrue("one restart, after both branches", restart > newnym && fn.indexOf("restartTor()", restart + 1) < 0)
        assertTrue("the Stalled tail stays after the restart", stalled > restart)
        // The answer clock is written BEFORE the verdict is published.
        val check = vm.functionBody("    private fun startRelayCheck() {")
        val stamp = check.indexOf("lastRelayAnswerElapsedMs = SystemClock.elapsedRealtime()")
        assertTrue("the probe answer must stamp the clock", stamp >= 0)
        assertTrue("... before publishing", stamp < check.indexOf("_isRelayReachable.value = effective"))
        // A restart or a lock ends the window.
        assertTrue(vm.functionBody("    private fun restartTor() {").contains("networkRestoreQuickAtMs = null"))
        assertTrue(vm.functionBody("    private fun lockSession(stopTor: Boolean) {").contains("networkRestoreQuickAtMs = null"))
        // The phrase is the shared one with the real-restart code.
        val shared = read("shared/src/commonMain/kotlin/com/vg/run/NetworkRestoreRecovery.kt")
        assertTrue(shared.contains("ConnectionLog.append(ConnectionLog.Kind.STALL, QUICK_RESTART_PHRASE, ConnectionLog.Code.TOR_RESTART)"))
    }

    /** iOS: no relay answer 90 s after a restore in an open session → the EXISTING
     *  close-and-reopen text through a flag next to the phase; never the latch. */
    @Test
    fun ios_reopenTextAfterARestore_isAFlag_neverTheRelaunchLatch() {
        val ios = read("iosApp/iosApp/AppState.swift")
        val kick = ios.functionBody("    private func performNetworkRestoreKick(noToggle: NetworkRestoreKick.SkipReason?) {")
        val unlocked = kick.indexOf("if isUnlocked && !isMoveFrozen {")
        val arm = kick.indexOf("armNetworkRestoreReopenHint()")
        assertTrue("the restore must arm the text for an open session. Body:\n$kick", unlocked in 0 until arm)
        assertTrue("... after the not-embedded-Tor return", kick.indexOf("logSkip(reason: .notEmbeddedTor)") in 0 until arm)
        val armBody = ios.functionBody("    private func armNetworkRestoreReopenHint() {")
        assertTrue(armBody.contains("NetworkRestoreRecovery.shared.REOPEN_HINT_AFTER_MS"))
        assertTrue(armBody.contains("self.sessionGeneration == session"))
        assertTrue("never over a real relaunch", armBody.contains("!TorManager.shared.relaunchRequired"))
        assertTrue(armBody.contains("self.networkRestoreReopenHint = true"))
        for (forbidden in listOf("relaunchRequired =", "markThreadDead", "relayConnectPhase =", "stopRelayCheck", "exit(")) {
            assertFalse("the reopen text must not trigger `$forbidden`", armBody.contains(forbidden))
        }
        assertTrue("a relay answer clears it",
            ios.functionBody("    private func noteRelayAnswered() -> Bool {").contains("clearNetworkRestoreReopenHint()"))
        assertTrue("lock / wipe clear it",
            ios.functionBody("    private func stopRelayCheck() {").contains("clearNetworkRestoreReopenHint()"))
        // The views: the existing string, in the contact list and in both plain-mode chat lines.
        val list = read("iosApp/iosApp/ContactListView.swift")
        assertEquals(2, Regex("""networkRestoreReopen: appState\.networkRestoreReopenHint""").findAll(list).count())
        val caption = list.substringAfter("private struct RelayConnectingCaption: View {")
        assertTrue(caption.contains("if networkRestoreReopen {\n                Text(L10n.connectTorStalledLongHint)"))
        for (path in listOf("iosApp/iosApp/ConversationView.swift", "iosApp/iosApp/GroupViews.swift")) {
            val line = read(path).substringAfter("private var plainRelayLine: some View {")
            assertTrue("$path: the plain-mode relay line must carry the reopen text",
                line.substringBefore("\n    }\n").contains("if appState.networkRestoreReopenHint {\n                Text(L10n.connectTorStalledLongHint)"))
        }
    }

    // ---- 2026-12-09: Tor's network access follows the phone's (TorNetworkHold) ----

    /** Android: the loss (no network left) and the restore drive the hold on the
     *  CURRENT embedded Tor; the restore switches it on before the debounce; a slow
     *  re-check re-reads the OS state while the hold lasts and stands in for a
     *  missed restore callback. */
    @Test
    fun android_monitor_drivesTheHold_fromTheLoss_theRestore_andTheRecheck() {
        val vmCtor = vm.substringAfter("private val networkRestore = NetworkRestoreMonitor(").substringBefore("performNetworkRestoreKick(noToggle)")
        assertTrue("embedded Tor only",
            vmCtor.contains("currentTor = { if (externalProxyMode || !RelayConfig.isTorRequired) null else torManager }"))
        val register = monitor.functionBody("    fun register() {")
        val lost = register.substringAfter("override fun onLost(network: Network) {")
        assertTrue("a loss with no network left drives the hold. Body:\n$lost",
            lost.indexOf("NetworkRestoreKick.logLost()") in 0 until lost.indexOf("followTor(viaCheck = false)"))
        assertTrue("onAvailable goes through the shared restore path",
            register.substringAfter("override fun onAvailable(network: Network) {").substringBefore("override fun onLost")
                .contains("onNetworkAvailable(key, viaCheck = false)"))
        val avail = monitor.functionBody("    private suspend fun onNetworkAvailable(key: String, viaCheck: Boolean) {")
        assertTrue(avail.indexOf("networkRestoreKick.observe(key)") in 0 until avail.indexOf("followTor(viaCheck)"))
        val follow = monitor.functionBody("    private suspend fun followTor(viaCheck: Boolean) {")
        assertTrue("the restore's toggle is suppressed when WE switch Tor on",
            follow.contains("onSwitchingOn = { networkRestoreKick.noteTorNetworkOn() }"))
        assertTrue("the re-check runs only while the hold lasts", follow.contains("if (tor?.isNetworkHeldOff == true) armTorNetworkRecheck()"))
        val recheck = monitor.functionBody("    private fun armTorNetworkRecheck() {")
        assertTrue(recheck.contains("delay(TorNetworkHold.RECHECK_MS)"))
        assertTrue("ends once the current Tor is no longer held", recheck.contains("if (currentTor()?.isNetworkHeldOff != true) break"))
        assertTrue("a missed restore is handled as the callback would have",
            recheck.contains("onNetworkAvailable(key, viaCheck = true)"))
        assertTrue("unregister stops the re-check", monitor.functionBody("    fun unregister() {").contains("torNetworkRecheckJob?.cancel()"))
        // "No network" = no default AND no system default network (a Wi-Fi → mobile switch is not one).
        assertTrue(monitor.contains("fun isNetworkUp(): Boolean = networkRestoreKick.isNetworkUp() || activeNetworkKey() != null"))
        // The network just reported lost never counts (onLost arrives before the system clears its default).
        assertTrue(monitor.functionBody("    private fun activeNetworkKey(): String? {").contains("return if (key == lastLostKey) null else key"))
    }

    /** Android: a held Tor is never restarted for lack of network, and never parked
     *  in the keep-alive (stopped instead, so it can never stay off behind us). */
    @Test
    fun android_heldTor_isNotRestartedWithoutNetwork_andNotKeptWarm() {
        val fn = vm.functionBody("    private fun startRelayStallWatch() {")
        val held = fn.indexOf("if (torManager?.isNetworkHeldOff == true && !networkRestore.isNetworkUp()) {")
        val deferral = fn.indexOf("if (torManager?.isMidInternalRetry != true) break")
        assertTrue("the no-network deferral must exist. Body:\n$fn", held >= 0)
        assertTrue("... inside the wait loop, ahead of the restart decision", held < deferral)
        val lock = vm.functionBody("    private fun lockSession(stopTor: Boolean) {")
        assertTrue(lock.contains("!tor.isMidInternalRetry && !tor.isNetworkHeldOff"))
        // TorManager: the watchdog's kick never undoes the hold; stop() forgets it.
        val tm = read("shared/src/androidMain/kotlin/com/vg/run/TorManager.kt")
        assertTrue(tm.contains("(!forNetworkRestore && networkHold.isHeld)"))
        assertTrue(tm.functionBody("    fun stop() {").contains("networkHold.clear()"))
        val off = tm.functionBody("    private suspend fun switchNetworkOff(): Boolean {")
        assertTrue("the port is blocked before Tor closes it", off.indexOf("SocksPortRedirect.beginMove(port)") in 0 until off.indexOf("CMD_DISABLE_NETWORK"))
        val on = tm.functionBody("    private suspend fun switchNetworkOn(): Boolean {")
        assertTrue("the moved port is read back after =0", on.indexOf("CMD_ENABLE_NETWORK") in 0 until on.indexOf("CMD_GETINFO_SOCKS_LISTENERS"))
        assertTrue(on.contains("SocksPortRedirect.completeMove(port, newPort)"))
        // A decided step is never cut short by a cancelled caller: the re-check job is
        // cancelled by the restore callback's job once the hold is over, and a switch-on
        // cut between Tor's reply and the port re-point left the port blocked (A20e, 2026-12-09).
        val followFn = tm.functionBody("    suspend fun followPhoneNetwork(networkUp: Boolean, onSwitchingOn: () -> Unit, viaCheck: Boolean, onSwitchedOn: () -> Unit = {}) {")
        val shield = followFn.indexOf("withContext(NonCancellable) {")
        assertTrue("the decided step must run NonCancellable. Body:\n$followFn", shield >= 0)
        assertTrue("... the switch-off inside it", shield < followFn.indexOf("switchNetworkOff()"))
        assertTrue("... the switch-on inside it", shield < followFn.indexOf("switchNetworkOn()"))
        assertTrue("the decision is booked before the shield (decision order = command order)",
            followFn.indexOf("networkHold.next(networkUp, connected)") in 0 until shield)
    }

    /** iOS: the same rule through NWPathMonitor, the re-check and the foreground hook. */
    @Test
    fun ios_pathMonitor_drivesTheHold_withTheRecheckAndTheForegroundHook() {
        val ios = read("iosApp/iosApp/AppState.swift")
        val path = ios.functionBody("    private func onNetworkPath(_ path: NWPath, viaCheck: Bool = false) {")
        assertTrue("a loss drives the hold. Body:\n$path",
            path.indexOf("NetworkRestoreKick.companion.logLost()") in 0 until path.indexOf("followTorNetwork(viaCheck: viaCheck, networkUp: false)"))
        val follow = ios.functionBody("    private func followTorNetwork(viaCheck: Bool, networkUp: Bool) {")
        assertTrue(follow.contains("self?.networkRestoreKick.noteTorNetworkOn()"))
        assertTrue(follow.contains("armTorNetworkRecheck()"))
        val recheck = ios.functionBody("    private func armTorNetworkRecheck() {")
        assertTrue(recheck.contains("TorNetworkHold.companion.RECHECK_MS"))
        assertTrue(ios.functionBody("    func recheckNetworkForTor() {").contains("TorManager.shared.isNetworkHeldOff"))
        assertTrue("the foreground hook calls the re-check",
            read("iosApp/iosApp/ContentView.swift").functionBody("    private func handleSceneBecameActive() {").contains("appState.recheckNetworkForTor()"))
        val kick = ios.functionBody("    private func performNetworkRestoreKick(noToggle: NetworkRestoreKick.SkipReason?) {")
        assertTrue(kick.indexOf("if let noToggle {") in 0 until kick.indexOf("TorManager.shared.kickForNetworkRestore(onConcluded:"))
        val tm = read("iosApp/iosApp/TorManager.swift")
        assertTrue("the watchdog's kick never undoes the hold",
            tm.functionBody("    private func toggleNetworkWhileConnected(forNetworkRestore: Bool, onConcluded: (() -> Void)? = nil) -> Bool {").contains("!forNetworkRestore && networkHold.isHeld"))
        assertTrue("a held Tor is not kept warm", ios.contains("!tor.isNetworkHeldOff"))
    }

    // ---- 2026-12-09: network back → ask the relay now (NetworkBackAsk) ----------

    /** Android: the hold's end (inside the decided, non-cancellable step) and the
     *  restore action both go through the shared rule; the ask wakes the relay
     *  check's sleep, never sends a request of its own. */
    @Test
    fun android_networkBack_asksTheRelayNow_throughTheSharedRule() {
        val tm = read("shared/src/androidMain/kotlin/com/vg/run/TorManager.kt")
        val followFn = tm.functionBody("    suspend fun followPhoneNetwork(networkUp: Boolean, onSwitchingOn: () -> Unit, viaCheck: Boolean, onSwitchedOn: () -> Unit = {}) {")
        val shield = followFn.indexOf("withContext(NonCancellable) {")
        val logOn = followFn.indexOf("TorNetworkHold.logOn(viaCheck)")
        val switched = followFn.indexOf("onSwitchedOn()")
        assertTrue("the hold's end must call back. Body:\n$followFn", switched >= 0)
        assertTrue("... inside the shield, after the applied =0 and its readback", shield < logOn && logOn < switched)
        val follow = monitor.functionBody("    private suspend fun followTor(viaCheck: Boolean) {")
        assertTrue(follow.contains("onSwitchedOn = onTorNetworkOn,"))
        assertTrue("the ViewModel's hook is the TOR_NETWORK_ON ask",
            vm.contains("onTorNetworkOn = { askRelayNowIfDue(NetworkBackAsk.Trigger.TOR_NETWORK_ON, null) },"))
        val kick = vm.functionBody("    private suspend fun performNetworkRestoreKick(noToggle: NetworkRestoreKick.SkipReason?) {")
        val ask = kick.indexOf("askRelayNowIfDue(NetworkBackAsk.Trigger.RESTORE, skip)")
        assertTrue("the restore action asks with its skip reason. Body:\n$kick", ask > kick.indexOf("tor.kickForNetworkRestore()"))
        val fn = vm.functionBody("    private fun askRelayNowIfDue(trigger: NetworkBackAsk.Trigger, restoreSkip: NetworkRestoreKick.SkipReason?) {")
        for (needle in listOf(
            "NetworkBackAsk.shouldAsk(",
            "sessionOpen = vault != null && !moveQuiesced && messageManager != null",
            "networkUp = networkRestore.isNetworkUp()",
            "portUsable = NetworkBackAsk.portUsable(port)",
        )) assertTrue("askRelayNowIfDue must use `$needle`. Body:\n$fn", fn.contains(needle))
        assertTrue("the shared ask, then the sleep woken",
            fn.indexOf("NetworkBackAsk.ask()") in 0 until fn.indexOf("relayCheckWake?.complete(Unit)"))
        for (forbidden in listOf("checkRelayHealth", "pollMessages", "launch", "delay(")) {
            assertFalse("the ask must not send or schedule anything itself (`$forbidden`)", fn.contains(forbidden))
        }
        val check = vm.functionBody("    private fun startRelayCheck() {")
        assertTrue("the relay check's sleep is the wakeable one",
            check.contains("withTimeoutOrNull(nextDelayMs) { wake.await() }") && !check.contains("delay(nextDelayMs)"))
    }

    /** iOS: the same rule — the hold's end and the restore's toggle conclude at the
     *  SOCKS readback; a guard-already-up skip asks at once; the sleep is cancelled. */
    @Test
    fun ios_networkBack_asksTheRelayNow_throughTheSharedRule() {
        val ios = read("iosApp/iosApp/AppState.swift")
        val follow = ios.functionBody("    private func followTorNetwork(viaCheck: Bool, networkUp: Bool) {")
        assertTrue(follow.contains("onSwitchedOn: { [weak self] in self?.askRelayNowIfDue(trigger: .torNetworkOn, restoreSkip: nil) }"))
        val kick = ios.functionBody("    private func performNetworkRestoreKick(noToggle: NetworkRestoreKick.SkipReason?) {")
        assertTrue("a skipped toggle asks with its reason. Body:\n$kick",
            kick.indexOf("askRelayNowIfDue(trigger: .restore, restoreSkip: noToggle)") in kick.indexOf("if let noToggle {") until kick.indexOf("kickForNetworkRestore(onConcluded:"))
        assertTrue("a sent toggle asks when its readback concluded",
            kick.contains("self?.askRelayNowIfDue(trigger: .restore, restoreSkip: nil)"))
        val fn = ios.functionBody("    private func askRelayNowIfDue(trigger: NetworkBackAsk.Trigger, restoreSkip: NetworkRestoreKick.SkipReason?) {")
        for (needle in listOf(
            "NetworkBackAsk.shared.shouldAsk(",
            "sessionOpen: isUnlocked && !isMoveFrozen && controller.messageManager != nil",
            "networkUp: pathMonitor?.currentPath.status == .satisfied",
            "NetworkBackAsk.shared.portUsable(publishedPort:",
        )) assertTrue("askRelayNowIfDue must use `$needle`. Body:\n$fn", fn.contains(needle))
        assertTrue(fn.indexOf("NetworkBackAsk.shared.ask()") in 0 until fn.indexOf("relayCheckSleeper?.cancel()"))
        for (forbidden in listOf("checkRelayReachability", "Task {", "asyncAfter")) {
            assertFalse("the ask must not send or schedule anything itself (`$forbidden`)", fn.contains(forbidden))
        }
        val check = ios.functionBody("    private func startRelayCheck() {")
        assertTrue(check.contains("relayCheckSleeper = sleeper"))
        val tm = read("iosApp/iosApp/TorManager.swift")
        val conclude = tm.functionBody("    private func concludeChannelKick(oldPort: Int32, newPort: Int32?, onConcluded: (() -> Void)? = nil) {")
        assertTrue("the completion runs after the port re-point and the abort hook",
            conclude.indexOf("SocksPortRedirect.shared.completeMove(") in 0 until conclude.indexOf("onConcluded?()") &&
                conclude.indexOf("onNewCircuitAccepted?()") < conclude.indexOf("onConcluded?()"))
        val on = tm.functionBody("    private func switchNetworkOn(viaCheck: Bool, onSwitchedOn: (() -> Void)?) {")
        assertTrue(on.contains("self.readBackMovedSocksPort(oldPort: port, attempt: 1, onConcluded: onSwitchedOn)"))
    }

    // -----------------------------------------------------------------------

    private fun read(relativePath: String): String =
        stripComments(File(repoRoot(), relativePath).readText())

    private fun String.functionBody(signature: String): String {
        val start = indexOf(signature)
        assertTrue("precondition: `$signature` must exist", start >= 0)
        val indent = signature.takeWhile { it == ' ' }
        val closer = "\n$indent}"
        val end = indexOf(closer, start)
        assertTrue("precondition: `$signature` must be closed", end > start)
        return substring(start, end)
    }
}
