package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Debug mode does not exist on the Maximum level (owner 2026-12-20). The rule and what it
 * does to the stored consent are unit-tested in shared (DebugModeLevelTest); these pins
 * hold the wiring on both platforms: the consent is held to the level when a session
 * starts, at every vault open (before it is re-applied) and after every level write, it
 * cannot be switched on there, and the settings row is not shown. Comments are stripped
 * first so prose cannot satisfy a check.
 */
class DebugModeLevelSourceTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val ios = "iosApp/iosApp/"

    /** Comments stripped and every run of white space made one blank, so line breaks do not matter. */
    private fun flat(rel: String): String = SourcePins.stripped(rel).replace(Regex("\\s+"), " ")

    private val viewModel = flat(main + "RunViewModel.kt")
    private val androidList = flat(main + "ContactListScreen.kt")
    private val controller = flat("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")
    private val appState = flat(ios + "AppState.swift")
    private val iosList = flat(ios + "ContactListView.swift")

    private fun count(text: String, piece: String): Int = text.split(piece).size - 1

    @Test
    fun android_holdsTheConsentToTheLevel_atStartAtOpenAndAfterALevelWrite() {
        assertTrue(
            viewModel.contains(
                "fun holdDebugModeToLevel(): Boolean { val owed = DebugMode.isRevocationOwed " +
                    "val allowed = DebugMode.enforceLevel( debugModeStore, cryptoProvider, " +
                    "vaultSelector.protectionLevelForEnforcement(), ) == DebugModeLevelRule.ALLOWED " +
                    // Off too when a switch-off the store had refused was written at this check.
                    "if (!allowed || (owed && !DebugMode.isRevocationOwed)) { _debugMode.value = false } " +
                    // A consent that a failed read had switched off comes back where allowed.
                    "else if (DebugMode.reapplyPersisted(debugModeStore, cryptoProvider)) " +
                    "{ _debugMode.value = true } return allowed }",
            ),
        )
        assertTrue("when the session starts", viewModel.contains("init { holdDebugModeToLevel() "))
        assertTrue(
            "at vault open, where the level is asked before the consent is re-applied",
            SourcePins.stripped(main + "RunViewModel.kt").lines().count { it.trim() == "holdDebugModeToLevel()" } >= 2,
        )
        assertEquals("no re-apply that skips the level", 1, count(viewModel, "DebugMode.reapplyPersisted("))
        assertTrue(
            "after every level write (the one seam)",
            viewModel.substringAfter("fun rearmInactivityAlarm(atLeast: ProtectionLevel? = null) {").substringBefore(" fun ")
                .contains("if (atLeast == null) holdDebugModeToLevel()"),
        )
    }

    @Test
    fun android_cannotBeSwitchedOnThere_andTheRowIsNotShown() {
        assertTrue(
            viewModel.contains(
                "fun setDebugMode(on: Boolean) { if (on && !debugModeAvailableNow()) return " +
                    "_debugMode.value = DebugMode.setEnabled(debugModeStore, cryptoProvider, on) }",
            ),
        )
        assertEquals("the one place that switches it", 1, count(viewModel, "DebugMode.setEnabled("))
        assertTrue(
            viewModel.contains(
                // The settings read goes through the enforcement, so logging and the
                // upload loop get the same answer as the row.
                "fun debugModeAvailableNow(): Boolean = holdDebugModeToLevel()",
            ),
        )
        assertTrue(
            "read each time the menu opens",
            androidList.contains("val debugModeOffered = remember(settingsMenuExpanded) { viewModel.debugModeAvailableNow() }"),
        )
        // The menu item that carries the row's id is the one behind the condition.
        val item = androidList.substringBefore("modifier = Modifier.testTag(\"settings_debug_mode\")").substringAfterLast("DropdownMenuItem(")
        val upTo = androidList.substringBefore("modifier = Modifier.testTag(\"settings_debug_mode\")")
        assertTrue(upTo.removeSuffix(item).endsWith("if (debugModeOffered) DropdownMenuItem("))
    }

    @Test
    fun iPhone_everyControllerCallAsksTheLevel() {
        assertTrue(controller.contains("fun isDebugModeEnabled(): Boolean = debugModeAvailable() && DebugMode.isEnabled(store, crypto)"))
        assertTrue(controller.contains("DebugModePolicy.available(vaultSelector.protectionLevelForEnforcement())"))
        assertTrue(controller.contains("DebugMode.enforceLevel(store, crypto, vaultSelector.protectionLevelForEnforcement())"))
        assertTrue(controller.contains("enforceDebugModeLevel() && DebugMode.reapplyPersisted(store, crypto)"))
        assertTrue(controller.contains("DebugModeLevelRule.ALLOWED -> DebugMode.reapplyPersistedTriState(store, crypto)"))
        assertTrue(controller.contains("DebugModeLevelRule.FORBIDDEN -> DebugMode.PERSISTED_OFF"))
        assertTrue(controller.contains("DebugModeLevelRule.UNKNOWN -> DebugMode.PERSISTED_UNREADABLE"))
        assertTrue(controller.contains("if (on && !debugModeAvailable()) isDebugModeEnabled() else DebugMode.setEnabled(store, crypto, on)"))
        // No call of the shared object that skips the level.
        assertEquals(1, count(controller, "DebugMode.reapplyPersisted("))
        assertEquals(1, count(controller, "DebugMode.reapplyPersistedTriState("))
        assertEquals(1, count(controller, "DebugMode.setEnabled("))
        assertEquals(1, count(controller, "DebugMode.isEnabled("))
    }

    @Test
    fun iPhone_holdsTheConsentToTheLevel_atStartAtOpenAndAfterALevelWrite_andHidesTheRow() {
        assertTrue(
            appState.contains(
                "func holdDebugModeToLevel() { let owed = controller.debugModeRevocationOwed() " +
                    "let allowed = controller.enforceDebugModeLevel() debugModeOffered = allowed " +
                    "if !allowed || (owed && !controller.debugModeRevocationOwed()) { if debugMode { debugMode = false } } " +
                    "else if !debugMode && isUnlocked && controller.reapplyDebugModeAfterUnlock() " +
                    "{ debugMode = true startDebugLogLoop() } }",
            ),
        )
        assertTrue("at start", appState.contains("debugMode = controller.isDebugModeEnabled() holdDebugModeToLevel()"))
        // The loop's own late read is published by the hold on the main actor, which asks
        // the level again there (it may have been raised while the task waited its turn).
        val loop = flat(ios + "AppState+DebugLog.swift")
        assertTrue(loop.contains("case 1: await MainActor.run { self.holdDebugModeToLevel() }"))
        assertFalse("the loop never sets the flag from its own read", loop.contains("self.debugMode = true"))
        // A new consent gets a new task: one kept from before may have stopped retrying.
        assertTrue(loop.contains("if on && persisted { stopDebugLogLoop() startDebugLogLoop() } else {"))
        // At vault open itself, both ways in, whether or not a transport ever comes up.
        assertTrue(appState.contains("private func didOpenVault() { self.isUnlocked = true holdDebugModeToLevel()"))
        assertTrue(appState.contains("if outcome == .opened { self.isUnlocked = true self.holdDebugModeToLevel()"))
        // And each time the settings sheet opens, so a read that failed earlier is not kept.
        assertTrue(
            iosList.contains(".presentationDetents([.medium, .large], selection: \$settingsSheetDetent) .onAppear { appState.holdDebugModeToLevel() }"),
        )
        assertTrue(
            "at vault open, before the re-apply",
            appState.contains("holdDebugModeToLevel() if reapplyDebugModeAfterUnlockPublishingASwitchOff() {"),
        )
        // The controller's re-apply asks the level again, and asking retries a switch-off the
        // store had refused. Written there, no later check sees it as owed: so every caller
        // outside the hold goes through the one call that takes the row and the gate off.
        assertTrue(
            appState.contains(
                "func reapplyDebugModeAfterUnlockPublishingASwitchOff() -> Bool { let owed = controller.debugModeRevocationOwed() " +
                    "let on = controller.reapplyDebugModeAfterUnlock() " +
                    "if owed && !controller.debugModeRevocationOwed() && debugMode { debugMode = false } return on }",
            ),
        )
        assertEquals("the hold and the publishing call only", 2, count(appState, "controller.reapplyDebugModeAfterUnlock()"))
        // The log loop goes through it ON THE MAIN ACTOR, read and result as one step: the
        // toggle and the level writes run there, so a read from before a switch-off can
        // never be applied after it. On the loop's own task it could.
        assertEquals(0, count(loop, "controller.reapplyDebugModeAfterUnlock()"))
        assertEquals(0, count(loop, "controller.debugModeRevocationOwed()"))
        assertTrue(
            loop.contains(
                "if !LoggingState.shared.enabled { if await MainActor.run(body: { self.reapplyDebugModeAfterUnlockPublishingASwitchOff() }) {",
            ),
        )
        for (file in java.io.File(repoRoot(), ios).listFiles { f -> f.name.endsWith(".swift") }!!) {
            if (file.name == "AppState.swift") continue
            assertEquals(file.name, 0, count(file.readText(), "controller.reapplyDebugModeAfterUnlock()"))
        }
        assertTrue(
            "after a level write",
            appState.substringAfter("func setProtectionLevel(_ level: String) -> Bool { let written = controller.setProtectionLevel(level: level)")
                .substringBefore("return written").contains("holdDebugModeToLevel()"),
        )
        assertTrue(
            iosList.contains("if appState.debugModeOffered { settingsRow(appState.debugMode ? L10n.settingsDebugModeOn : L10n.settingsDebugMode,"),
        )
        assertEquals("the row is built in that one place", 1, count(iosList, "L10n.settingsDebugModeOn"))
    }
}
