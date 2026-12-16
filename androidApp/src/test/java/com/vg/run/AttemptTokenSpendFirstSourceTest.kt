package com.vg.run

import org.junit.Assert
import org.junit.Test
import java.io.File

private fun assertTrue(condition: Boolean, message: String = "") = Assert.assertTrue(message, condition)
private fun <T> assertEquals(expected: T, actual: T, message: String) = Assert.assertEquals(message, expected, actual)

/**
 * Source pins for the key-store attempt tokens (AttemptTokens, owner order
 * 2026-12-10): every PRE-UNLOCK credential check on Android spends a token
 * BEFORE the credential is evaluated, refills on a successful open, gives the
 * token back only on the non-counting outcomes, and the launch-time re-trigger
 * reads the token floor. A sink without the spend is a bypass: restored app
 * files would buy guesses there.
 *
 * The census below fails when a new file starts calling `vaultSelector.unlock(`
 * or `recoverWithCode(` — decide for it (spend first, or a just-set credential
 * like the setup screen) and add it here.
 */
class AttemptTokenSpendFirstSourceTest {

    private val main = File(repoRoot(), "androidApp/src/main/java/com/vg/run")

    private fun src(name: String): String = stripComments(File(main, name).readText())

    private fun assertBefore(body: String, first: String, then: String, label: String) {
        val a = body.indexOf(first)
        val b = body.indexOf(then)
        assertTrue(a >= 0, "$label: `$first` missing")
        assertTrue(b >= 0, "$label: `$then` missing")
        assertTrue(a < b, "$label: `$first` must come before `$then`")
    }

    @Test
    fun census_everyFileThatChecksACredentialBeforeUnlock_isKnown() {
        val sinkCall = Regex("""vaultSelector\.(unlock|recoverWithCode)\(""")
        val callers = main.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { sinkCall.containsMatchIn(stripComments(it.readText())) }
            .map { it.name }
            .toSortedSet()
        assertEquals(
            sortedSetOf("PinEntryScreen.kt", "PinSetupScreen.kt", "RecoveryEntryScreen.kt"),
            callers,
            "a new pre-unlock credential sink must spend an attempt token first (or be the setup's just-set credential)",
        )
    }

    @Test
    fun lockScreen_spendsBeforeTheCheck_andStopsOnARefusedSpend() {
        val s = src("PinEntryScreen.kt")
        val effect = s.substring(s.indexOf("LaunchedEffect(pendingCredential)"))
        assertBefore(effect, "attemptTokens.spend()", "vaultSelector.unlock(credential)", "PinEntryScreen")
        assertBefore(effect, "attemptTokens.spend()", "pinAttempts.write(attempt)", "PinEntryScreen")
        val refused = effect.indexOf("Spend.Refused")
        assertTrue(refused in 0 until effect.indexOf("vaultSelector.unlock(credential)"))
        assertTrue(
            braceBody(effect, effect.indexOf('{', refused)).contains("return@LaunchedEffect"),
            "a refused spend must leave before the check",
        )
        assertTrue(effect.contains("AttemptTokens.attemptNumber(failedAttempts, spend)"))
    }

    @Test
    fun recoveryScreen_spendsBeforeTheCheck_andStopsOnARefusedSpend() {
        val s = src("RecoveryEntryScreen.kt")
        val fn = functionBody(s, "fun attempt()", "RecoveryEntryScreen.kt")
        assertBefore(fn, "attemptTokens.spend()", "recoverWithCode(", "RecoveryEntryScreen")
        assertBefore(fn, "attemptTokens.spend()", "pinAttempts.tryWrite(attempt)", "RecoveryEntryScreen")
        val refused = fn.indexOf("Spend.Refused")
        assertTrue(refused in 0 until fn.indexOf("recoverWithCode("))
        assertTrue(braceBody(fn, fn.indexOf('{', refused)).contains("return@launch"))
        assertTrue(fn.contains("AttemptTokens.attemptNumber(failedAttempts, spend)"))
    }

    @Test
    fun bothScreens_establishBeforeTheFirstSpend_fromTheCounterTheyRead() {
        // The set is established BEFORE the spend (and so before the check), from
        // the screen's own count, never while the counter is deferred, with the
        // pair proven and no wipe in this process.
        val bodies = listOf(
            "PinEntryScreen" to src("PinEntryScreen.kt").let { it.substring(it.indexOf("LaunchedEffect(pendingCredential)")) },
            "RecoveryEntryScreen" to functionBody(src("RecoveryEntryScreen.kt"), "fun attempt()", "RecoveryEntryScreen.kt"),
        )
        for ((label, body) in bodies) {
            assertBefore(body, "attemptTokens.establishBeforeCheck(", "attemptTokens.spend()", label)
            val call = body.substring(body.indexOf("attemptTokens.establishBeforeCheck("), body.indexOf("attemptTokens.spend()"))
            assertTrue(call.contains("fileCount = countSoFar"), "$label: establish from the screen's count")
            assertTrue(call.contains("counterRead = counterRead"), "$label: never from a deferred counter")
            assertTrue(call.contains("vaultSelector.credentialPairPresence()"), "$label: pair proven")
            assertTrue(call.contains("ProcessWipeLatch.wipedThisProcess"), "$label: no key-store write after a wipe")
            assertTrue(call.contains("WipeEraseLatch.unresolved"), "$label: no key-store write while an erase is unresolved")
            assertTrue(body.contains("val countSoFar = failedAttempts"), label)
            assertTrue(body.contains("val counterRead = !counterDeferred"), label)
        }
    }

    @Test
    fun bothScreens_refillOnOpen_refundOnlyOnTheNonCountingOutcomes() {
        for (name in listOf("PinEntryScreen.kt", "RecoveryEntryScreen.kt")) {
            val s = src(name)
            val opened = s.indexOf("UnlockResult.Opened ->")
            val denied = s.indexOf("UnlockResult.Denied ->")
            assertTrue(opened >= 0 && denied >= 0, name)
            val openedBody = braceBody(s, s.indexOf('{', opened))
            assertBefore(openedBody, "attemptTokens.refill()", "onVaultOpened(", "$name Opened")
            val deniedBody = braceBody(s, s.indexOf('{', denied))
            assertTrue(!deniedBody.contains("refund()"), "$name: a Denied must never give the token back")
            assertTrue(s.contains("attemptTokens.refund()"), "$name: Error / RecoveryRequired give the token back")
        }
    }

    @Test
    fun bothScreens_launchCheckReadsTheTokenFloor_withThePairProven() {
        for (name in listOf("PinEntryScreen.kt", "RecoveryEntryScreen.kt")) {
            val s = src(name)
            assertTrue(s.contains("AttemptTokens.tokensProveBudgetSpent("), name)
            assertTrue(s.contains("vaultSelector.credentialPairPresence()"), name)
            assertTrue(s.contains("AttemptTokens.launchSpent(persisted, tokens)"), name)
            // The token wipe sits in the same condition as the file-counter re-trigger.
            assertBefore(s, "persisted >= interruptedWipeAttempts ||", "AttemptTokens.tokensProveBudgetSpent(", name)
            assertBefore(s, "AttemptTokens.tokensProveBudgetSpent(", "viewModel.performEmergencyWipe()", name)
        }
    }

    @Test
    fun setupEstablishes_wipeErases_provisionClearsLeftovers() {
        val setup = src("PinSetupScreen.kt")
        assertBefore(setup, "attemptTokens.refill()", "onVaultOpened(opened.vault)", "PinSetupScreen")
        val wipe = functionBody(src("WipeRoutine.kt"), "fun wipePersistentState(", "WipeRoutine.kt")
        assertBefore(wipe, "WipeEraser.run(store, WipeEraser.KEY_ITEMS)", "AttemptTokens(AndroidAttemptTokenKeys()).eraseAll()", "WipeRoutine")
        val prep = functionBody(src("RunViewModel.kt"), "fun prepareFreshProvision(", "RunViewModel.kt")
        assertTrue(prep.contains("credentialPairPresence() == false"))
        assertTrue(prep.contains("attemptTokens.eraseAll()"))
    }
}
