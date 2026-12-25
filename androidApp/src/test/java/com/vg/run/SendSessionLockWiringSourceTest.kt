package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The SEND-SESSION epoch ([SendSession]) at every lock / wipe / unlock seam, on both
 * platforms, plus the removal of the automatic re-send of failed 1:1 texts
 * (2026-12-09, owner decision: nothing may keep a failed text's plaintext for a
 * later attempt once the user has left the conversation).
 *
 * `SendSession.shared` (commonMain) is a process-wide epoch. Every send captures it
 * when it STARTS and checks it before it acts, so a send that outlives its session
 * (the POST is a blocking call; cancelling its coroutine does not stop it) does
 * nothing after the lock. The epoch must end whether or not a MessageManager exists:
 * Android nulls the manager on Tor Failed / Idle / restart WITHOUT scrubbing.
 *
 * What this pins:
 *  - `RunViewModel.lockSession` and `performEmergencyWipe` call
 *    `SendSession.shared.endSession()` UNCONDITIONALLY (bare statements at the
 *    function's own brace depth) TWICE: once right after the manager is dropped, and
 *    once as the LAST statement, AFTER the Tor stop (stopping Tor is what fails an
 *    in-flight POST);
 *  - `onVaultOpened` begins a new session epoch before anything else;
 *  - `onCleared` still routes through `lockSession`;
 *  - `IosAppController.lock()` and `emergencyWipe()` end it too (parity), through
 *    their shared tail `endSessionRam()`, and the iOS vault open
 *    (`adoptOpenedVault`, both `unlock` and `recoverWithCode`) begins one;
 *  - the Tor `Failed` / `Idle` branches and `restartTor()` null the manager but do
 *    NOT end the session (a transport outage is not a lock);
 *  - K-02 / K-03: a deleted undelivered bubble stops its send (the job is
 *    cancelled and the loop checks before each attempt); the group send is bound to
 *    its session;
 *  - a no-manager send fails at once on both platforms, and NEITHER platform's
 *    sources still hold an automatic re-send of a failed text.
 *
 * SOURCE-LEVEL, same technique and reason as [PushWakeFreshnessWiringSourceTest]:
 * `RunViewModel` is an `AndroidViewModel` and `IosAppController` is iosMain,
 * neither constructible at this module's plain-JVM tier. Bodies are scanned with
 * comments STRIPPED so prose that merely names a call can neither satisfy nor
 * trip a guard.
 */
class SendSessionLockWiringSourceTest {

    private val viewModel: String by lazy { stripComments(read(SourcePins.RUN_VIEW_MODEL)) }
    private val iosController: String by lazy { stripComments(read("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")) }
    private val appState: String by lazy { stripComments(iosAppStateSources()) }

    private companion object {
        const val END = "SendSession.shared.endSession()"
        const val BEGIN = "SendSession.shared.beginSession()"
        const val IOS_END_RAM = "endSessionRam()"
        const val CANCEL_SENDS = "cancelInFlightSends()"
    }

    // -----------------------------------------------------------------------
    // 1. Android: lockSession + performEmergencyWipe end the session
    //    unconditionally, the last time after the Tor stop.
    // -----------------------------------------------------------------------

    @Test
    fun lockSession_endsTheSession_unconditionally_andLastAfterTheTorStop() {
        val body = viewModel.functionBody("private fun lockSession(stopTor: Boolean) {")
        body.assertUnconditionalTopLevelCalls(END, "lockSession", expected = 2)
        // The first one sits AFTER the manager is dropped: it must not depend on it.
        val nullAt = body.indexOf("messageManager = null")
        assertTrue("lockSession must still null the manager", nullAt >= 0)
        assertTrue("the first endSession must come after `messageManager = null`", nullAt < body.indexOf(END))
        // The in-flight send jobs are cancelled with it.
        val cancelAt = body.indexOf(CANCEL_SENDS)
        assertTrue("lockSession must cancel the in-flight sends", cancelAt >= 0)
        assertTrue("…before the first endSession", cancelAt < body.indexOf(END))
        // The last one comes after the Tor stop (or keep-alive hand-off).
        val torStopAt = body.lastIndexOf("tor.stop()")
        assertTrue("lockSession must still stop Tor", torStopAt >= 0)
        assertTrue("the final endSession must come AFTER the Tor stop", torStopAt < body.lastIndexOf(END))
        assertEquals(
            "endSession must be the function's last statement",
            END, body.trimEnd().removeSuffix("}").trimEnd().lines().last().trim(),
        )
    }

    @Test
    fun performEmergencyWipe_endsTheSession_unconditionally_andLastAfterTheTorStop() {
        val body = viewModel.functionBody("fun performEmergencyWipe(deniable: Boolean = true) {")
        body.assertUnconditionalTopLevelCalls(END, "performEmergencyWipe", expected = 2)
        // Crypto-erase-first: the clear is RAM-only and must come AFTER the
        // persistent wipe (never delay the erase), and after the manager is gone.
        val wipeAt = body.indexOf("WipeRoutine.wipePersistentState(app)")
        assertTrue("performEmergencyWipe must still crypto-erase through WipeRoutine", wipeAt >= 0)
        assertTrue("the session end comes after the crypto-erase", wipeAt < body.indexOf(END))
        assertTrue(body.indexOf("messageManager = null") < body.indexOf(END))
        val cancelAt = body.indexOf(CANCEL_SENDS)
        assertTrue("performEmergencyWipe must cancel the in-flight sends", cancelAt in 0 until body.indexOf(END))
        val torStopAt = body.indexOf("torManager?.stopAndDiscardState()")
        assertTrue("performEmergencyWipe must still stop + discard Tor", torStopAt >= 0)
        assertTrue("the final endSession must come AFTER the Tor stop", torStopAt < body.lastIndexOf(END))
        assertEquals(
            "endSession must be the function's last statement",
            END, body.trimEnd().removeSuffix("}").trimEnd().lines().last().trim(),
        )
    }

    @Test
    fun onVaultOpened_beginsANewSessionFirst() {
        val body = viewModel.functionBody("fun onVaultOpened(openedVault: VaultDatabase) {")
        val beginAt = body.indexOf(BEGIN)
        assertTrue("onVaultOpened must begin a new session epoch", beginAt >= 0)
        assertTrue("…before the vault is published", beginAt < body.indexOf("vault = openedVault"))
        assertEquals("exactly one beginSession in RunViewModel", 1, viewModel.occurrences(BEGIN))
    }

    @Test
    fun onCleared_stillRoutesThroughLockSession() {
        val body = viewModel.functionBody("override fun onCleared() {")
        assertTrue("onCleared must call lockSession(stopTor = true)", body.contains("lockSession(stopTor = true)"))
    }

    @Test
    fun theAndroidEndSites_areTheOnlyOnes() {
        assertEquals(
            "RunViewModel must end the session at exactly the two session-ending seams (lock + wipe), twice each",
            4, viewModel.occurrences(END),
        )
        val lock = viewModel.functionBody("private fun lockSession(stopTor: Boolean) {")
        val wipe = viewModel.functionBody("fun performEmergencyWipe(deniable: Boolean = true) {")
        assertEquals(2, lock.occurrences(END))
        assertEquals(2, wipe.occurrences(END))
    }

    // -----------------------------------------------------------------------
    // 2. Android: the transport-outage branches must NOT clear it.
    // -----------------------------------------------------------------------

    @Test
    fun torFailedAndIdleBranches_nullTheManager_butDoNotEndTheSession() {
        val monitor = viewModel.functionBody("private fun startTorMonitor(openedVault: VaultDatabase, tor: TorManager) {")
        // The monitor has an earlier, logging-only `when` over the same states; the
        // outage branches are the block-bodied ones that null the manager.
        val failedAt = monitor.indexOf("is TorManager.ConnectionState.Failed -> {")
        val bootstrappingAt = monitor.indexOf("is TorManager.ConnectionState.Bootstrapping ->", failedAt)
        assertTrue("the Tor monitor must still have the Failed branch", failedAt >= 0)
        assertTrue("…and the Bootstrapping branch after Failed/Idle", bootstrappingAt > failedAt)
        val outage = monitor.substring(failedAt, bootstrappingAt)
        assertTrue("precondition: the Failed branch nulls the manager", outage.contains("messageManager = null"))
        assertTrue("precondition: the Idle branch exists in the same span", outage.contains("is TorManager.ConnectionState.Idle ->"))
        assertEquals("Failed AND Idle both null the manager", 2, outage.occurrences("messageManager = null"))
        assertFalse(
            "a transport outage inside the unlocked session is not a lock: it must NOT end the send session. Span was:\n$outage",
            outage.contains("SendSession"),
        )
    }

    @Test
    fun restartTor_nullsTheManager_butDoesNotEndTheSession() {
        val body = viewModel.functionBody("private fun restartTor() {")
        assertTrue("precondition: restartTor nulls the manager", body.contains("messageManager = null"))
        assertFalse("a self-heal restart must not end the send session. Body was:\n$body", body.contains("SendSession"))
    }

    // -----------------------------------------------------------------------
    // 3. iOS parity: IosAppController.lock() + emergencyWipe().
    // -----------------------------------------------------------------------

    // The common tail of lock() and emergencyWipe() is endSessionRam(): each
    // calls it exactly once, unconditionally, and it ends the session (bump +
    // clear) unconditionally after dropping the manager — same property as the
    // Android pins above.

    @Test
    fun iosLock_endsTheSession_unconditionally() {
        val body = iosController.functionBody("fun lock() {")
        body.assertUnconditionalTopLevelCalls(IOS_END_RAM, "IosAppController.lock", expected = 1)
        assertTrue("lock must close the vault before ending the session RAM",
            body.indexOf("vault = null") in 0 until body.indexOf(IOS_END_RAM))
    }

    // The ACK FENCE (LockAckFenceTest): a closed iOS vault reads as "no rows", so the
    // MessageManager's acks must be closed BEFORE the close. The pin above (the full
    // endSessionRam() scrub stays AFTER `vault = null`) is unchanged.
    @Test
    fun iosLock_fencesAcksBeforeTheVaultCloses() {
        val body = iosController.functionBody("fun lock() {")
        val fence = body.indexOf("messageManager?.scrubInMemory()")
        assertTrue("lock must fence the MessageManager's acks BEFORE closing the vault",
            fence in 0 until body.indexOf("vault?.close()"))
    }

    @Test
    fun iosEmergencyWipe_endsTheSession_unconditionally() {
        val body = iosController.functionBody("fun emergencyWipe() {")
        body.assertUnconditionalTopLevelCalls(IOS_END_RAM, "IosAppController.emergencyWipe", expected = 1)
        assertTrue("the wipe ends the session RAM after the crypto-erase",
            // RÚN-02: the crypto-erase is the checked key erase now.
            body.indexOf("WipeEraser.run(eraseStore, WipeEraser.KEY_ITEMS)") in 0 until body.indexOf(IOS_END_RAM))
    }

    @Test
    fun iosEndSessionRam_endsTheSendSession_afterDroppingTheManager() {
        val body = iosController.functionBody("private fun endSessionRam() {")
        body.assertUnconditionalTopLevelCalls(END, "IosAppController.endSessionRam", expected = 1)
        assertTrue(body.indexOf("messageManager = null") in 0 until body.indexOf(END))
    }

    @Test
    fun theIosEndSites_areTheOnlyOnes() {
        assertEquals("IosAppController ends the session in endSessionRam only", 1, iosController.occurrences(END))
        assertEquals(
            "endSessionRam is called from lock + emergencyWipe only",
            2, Regex("""(?m)^\s*endSessionRam\(\)\s*$""").findAll(iosController).count(),
        )
    }

    @Test
    fun iosVaultOpen_beginsANewSessionFirst() {
        val body = iosController.functionBody("private fun adoptOpenedVault(opened: VaultDatabase): Boolean {")
        val beginAt = body.indexOf(BEGIN)
        assertTrue("adoptOpenedVault must begin a new session epoch", beginAt >= 0)
        assertTrue("…before the vault is published", beginAt < body.indexOf("vault = opened"))
        assertTrue("…before the session managers are built", beginAt < body.indexOf("createSessionManagers("))
        assertEquals("exactly one beginSession in IosAppController", 1, iosController.occurrences(BEGIN))
        for (open in listOf("fun unlock(credential: String): Int {", "fun recoverWithCode(recoveryCode: String, credential: String): Int {")) {
            assertTrue("$open must wire the opened vault through adoptOpenedVault",
                iosController.functionBody(open).contains("adoptOpenedVault(result.vault)"))
        }
    }

    // -----------------------------------------------------------------------
    // 4. Sends: bound to their session; a failed send is a failed bubble, nothing more.
    // -----------------------------------------------------------------------

    private val sendSignature = "fun sendMessageInBackground(contactId: String, text: String, sendToken: String? = null, onDelivered: () -> Unit) {"

    @Test
    fun androidSend_isBoundToItsSession_andFailsAtOnceWithoutAManager() {
        val body = viewModel.functionBody(sendSignature)
        val captureAt = body.indexOf("val sendEpoch = SendSession.shared.sessionEpoch")
        assertTrue("sendEpoch must be captured before the send job is launched", captureAt in 0 until body.indexOf("viewModelScope.launch("))
        assertTrue("the send job must be tracked for lock/wipe cancellation", body.contains("inFlightSendJobs.add(job)"))
        val nullCheckAt = body.indexOf("if (mm == null) {")
        assertTrue("the null-manager branch must exist", nullCheckAt >= 0)
        val branch = body.substring(nullCheckAt).let { it.substring(0, it.balancedBlockEnd()) }
        assertTrue("a send without a manager fails at once (no further attempt):\n$branch", branch.contains("break"))
        assertTrue("…the session is re-checked before the epilogue writes", body.contains("if (sessionStillCurrent(sendEpoch)) {"))
    }

    // K-03: the group send is bound to the unlocked session that queued it.
    @Test
    fun androidGroupSend_isBoundToItsSession() {
        val body = viewModel.functionBody("fun sendGroupMessageInBackground(groupId: String, text: String, onResult: (GroupSendResult) -> Unit) {")
        val captureAt = body.indexOf("val sendEpoch = SendSession.shared.sessionEpoch")
        assertTrue("the epoch must be captured before the job is launched", captureAt in 0 until body.indexOf("viewModelScope.launch("))
        assertTrue("the job must be tracked for lock/wipe cancellation", body.contains("inFlightSendJobs.add(job)"))
        val check = "sessionStillCurrent(sendEpoch)"
        val sendAt = body.indexOf("groupManager?.sendGroupMessage(")
        val resultAt = body.indexOf("onResult(")
        assertTrue("send call must exist", sendAt >= 0 && resultAt > sendAt)
        assertTrue("the session is checked before the send", body.indexOf(check) in 0 until sendAt)
        assertTrue("the session is checked again before onResult", body.indexOf(check, sendAt) in sendAt until resultAt)
    }

    // Stage 1 of the hardening order (2026-12-16): every job a tap starts in the background is
    // bound to the session it was tapped in. The ViewModel outlives the periodic re-auth lock.
    @Test
    fun androidBackgroundJobs_areBoundToTheirSession() {
        val helper = viewModel.functionBody("private fun launchInSession(")
        val capture = helper.indexOf("val epoch = SendSession.shared.sessionEpoch")
        val launch = helper.indexOf("viewModelScope.launch(Dispatchers.IO) {")
        val gate = helper.indexOf("if (!sessionStillCurrent(epoch)) return@launch")
        val work = helper.indexOf("work { ui ->")
        assertTrue("captured at the tap, checked before the work starts", capture in 0 until launch && gate in launch until work)
        assertTrue("the result is checked on Main", helper.contains("viewModelScope.launch(Dispatchers.Main) { if (sessionStillCurrent(epoch)) ui() }"))

        for (name in listOf(
            "declineReferralOfferInBackground(", "saveContactMnemonicInBackground(", "leaveGroupInBackground(",
            "transferAdminThenLeaveInBackground(", "<T> runGroupOpInBackground(", "startReferralsInBackground(",
            "deleteContactInBackground(", "resetRelayAccessInBackground(", "sendBugReportInBackground(",
            "acceptReferralOfferInBackground(",
        )) {
            // Cut by indentation: a default argument `= {}` would end a brace match early.
            val body = viewModel.substringAfter("fun $name").substringBefore("\n    }\n")
            val start = body.indexOf("launchInSession { report ->")
            assertTrue("$name must run through launchInSession", start >= 0)
            assertFalse("$name must not start work of its own outside it", body.contains("viewModelScope.launch"))
            // The session's own handles are read before the launch: inside it, after a lock and a
            // new unlock, the fields hold the next session's.
            val inside = body.substring(start)
            for (field in listOf("messageManager", "groupManager", "referralManager", "vault?")) {
                assertFalse("$name reads `$field` inside the job", Regex("(?<![.\\w])" + Regex.escape(field)).containsMatchIn(inside))
            }
        }
        assertTrue("the managers' own background work too",
            viewModel.contains("backgroundLauncher = { work -> launchInSession { work() } }"))
    }

    // iOS: a control sweep blocks for seconds. The loop uses its own session's manager only.
    @Test
    fun iosControlPoll_usesItsOwnSessionsManagerOnly() {
        val poll = functionBody(appState, "private func startControlPoll()")
        assertFalse("never the controller's current manager", poll.contains("controller.groupManager"))
        assertTrue(poll.contains("guard let gm = await self.sessionGroupManager(pollSession) else { return }"))
        val sweep = poll.indexOf("gm.pollAllControls()")
        assertTrue("checked again after the blocking sweep",
            poll.indexOf("guard await self.sessionGroupManager(pollSession) != nil else { return }") in sweep until poll.indexOf("relayLostContacts()"))
        assertTrue(appState.contains("isPollSessionCurrent(token) ? controller.groupManager : nil"))
        // The connect-time unread prime publishes its dots under the same check.
        val prime = functionBody(appState, "private func startUnreadPrime()")
        assertEquals(2, prime.split("self.isPollSessionCurrent(session)").size - 1)
    }

    // K-02: deleting an undelivered bubble stops its send before the next attempt.
    @Test
    fun androidDeletedBubble_cancelsItsSend_andTheLoopChecksBeforeEachAttempt() {
        val cancel = viewModel.functionBody("fun cancelUndeliveredSend(sendToken: String) {")
        assertTrue("cancelUndeliveredSend must take the bubble's send", cancel.contains("sendJobsByToken.remove(sendToken) ?: return"))
        assertTrue("cancelUndeliveredSend must cancel the bubble's job", cancel.contains("running.job.cancel()"))
        val send = viewModel.functionBody(sendSignature)
        assertTrue("the send job must be registered under its token", send.contains("sendJobsByToken.put(sendToken, running)"))
        val activeAt = send.indexOf("if (!isActive || !sessionStillCurrent(sendEpoch)) return@launch")
        assertTrue("the attempt loop must stop for a cancelled job and for an ended session (K-03)", activeAt in 0 until send.indexOf("mm.sendMessageWithOutcome("))
    }

    @Test
    fun iosKnownOffline_stopsTheLoopBeforeAnAttempt() {
        val loop = functionBody(appState, "func runDirectSendLoop(")
        val offlineAt = loop.indexOf("if phoneKnownOffline {")
        assertTrue("the loop must read the no-network fact", offlineAt >= 0)
        assertTrue("before the attempt it would waste", offlineAt < loop.indexOf("await sendMessage("))
        assertTrue("after the session check", offlineAt > loop.indexOf("return .sessionEnded"))
        // Positive knowledge only: unknown is not offline.
        val fact = appState.substringAfter("var phoneKnownOffline: Bool {").substringBefore("\n    }")
        assertTrue(fact.contains("guard let path = pathMonitor?.currentPath else { return false }"))
        assertTrue(fact.contains("path.status == .unsatisfied"))
    }

    @Test
    fun iosNilManager_failsAtOnce() {
        assertTrue(
            "AppState.sendMessage must fail at once when there is no manager",
            appState.contains("guard let msgManager else { return SendOutcome.transportFailed }"),
        )
    }

    // The automatic re-send of failed 1:1 texts is gone (2026-12-09): no platform
    // source may bring back the ledger, its re-drive or its UI plumbing.
    @Test
    fun neitherPlatformKeepsAFailedTextForAnAutomaticResend() {
        val roots = listOf(
            "shared/src/commonMain", "shared/src/androidMain", "shared/src/iosMain",
            "androidApp/src/main", "iosApp/iosApp",
        )
        val banned = listOf(
            "redriveTransportFailures", "TransportFailedSends", "takeEligible", "onRedriven",
            "cancelParkedSend", "armTransportRedrive", "redrivenMessageIds", "purgeExpiredFailedSends",
        )
        for (root in roots) {
            File(repoRoot(), root).walkTopDown()
                .filter { it.isFile && (it.extension == "kt" || it.extension == "swift") }
                .forEach { f ->
                    val text = stripComments(f.readText())
                    for (b in banned) {
                        assertFalse("${f.path} must not contain `$b` (failed texts are not re-sent automatically)", text.contains(b))
                    }
                }
        }
    }

    // -----------------------------------------------------------------------

    /**
     * The call must appear exactly [expected] times, each as a bare statement at the
     * function's own brace depth (depth 1 inside the body's outer braces) — i.e. not
     * behind a `?.` receiver, not inside an `if`, `try`, lambda or `when` branch.
     */
    private fun String.assertUnconditionalTopLevelCalls(call: String, where: String, expected: Int) {
        assertTrue("$where must call `$call`. Body was:\n$this", indexOf(call) >= 0)
        assertEquals("$where must call `$call` exactly $expected time(s)", expected, occurrences(call))
        var at = indexOf(call)
        while (at >= 0) {
            // Bare statement: the line is nothing but the call.
            val lineStart = lastIndexOf('\n', at) + 1
            val lineEnd = indexOf('\n', at).let { if (it < 0) length else it }
            assertEquals("$where: `$call` must be a bare statement, not a guarded/receiver call", call, substring(lineStart, lineEnd).trim())
            // Depth: count braces from the body's opening brace up to the call.
            var depth = 0
            for (i in 0 until at) {
                when (this[i]) {
                    '{' -> depth++
                    '}' -> depth--
                }
            }
            assertEquals("$where: `$call` must sit at the function's own brace depth (unconditional), was depth $depth", 1, depth)
            at = indexOf(call, at + call.length)
        }
    }

    private fun read(relativePath: String): String = File(repoRoot(), relativePath).readText()

    /** Brace-matched body of a function, same technique as [PushWakeFreshnessWiringSourceTest]. */
    private fun String.functionBody(signature: String): String {
        val fnStart = indexOf(signature)
        assertTrue("source must declare `$signature`", fnStart >= 0)
        val open = indexOf('{', fnStart)
        assertTrue("`$signature` must have a body", open >= 0)
        val end = substring(open).balancedBlockEnd()
        return substring(open, open + end)
    }

    /** Length of the `{`-balanced block that starts at this string's first `{`. */
    private fun String.balancedBlockEnd(): Int {
        val open = indexOf('{')
        assertTrue("block must open", open >= 0)
        var depth = 0
        var i = open
        while (i < length) {
            when (this[i]) {
                '{' -> depth++
                '}' -> { depth--; if (depth == 0) return i + 1 }
            }
            i++
        }
        throw AssertionError("block must be brace-balanced")
    }

    private fun String.occurrences(needle: String): Int {
        var n = 0
        var from = 0
        while (true) {
            val at = indexOf(needle, from)
            if (at < 0) return n
            n++
            from = at + needle.length
        }
    }
}
