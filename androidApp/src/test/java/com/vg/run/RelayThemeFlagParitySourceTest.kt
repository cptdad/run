package com.vg.run

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Test runs ignore the relay's runestone theme (debug builds only): Android intent extra
 * `TEST_IGNORE_RELAY_THEME`, iOS launch argument `--test-ignore-relay-theme`. Without it a theme
 * the dev relay publishes turns every screenshot check red. These pins hold the two platforms
 * and the e2e harness together: both names, both debug gates, load AND apply gated, the flag
 * kept for the install, and a release build that never reads it. Comments are stripped first.
 *
 * SOURCE-LEVEL: the stores need a real Android / iOS runtime this JVM tier does not have.
 */
class RelayThemeFlagParitySourceTest {

    private val debugHooks = SourcePins.stripped("androidApp/src/debug/java/com/vg/run/TestHooks.kt")
    private val releaseHooks = SourcePins.stripped("androidApp/src/release/java/com/vg/run/TestHooks.kt")
    private val androidStore = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunestoneThemeStore.kt")
    private val iosEffects = SourcePins.stripped("iosApp/iosApp/RunestoneEffects.swift")
    private val iosStore = iosEffects.substringAfter("final class RunestoneThemeStore").substringBefore("final class PlainModeStore")
    private val iosApp = SourcePins.stripped("iosApp/iosApp/RunApp.swift")

    @Test
    fun androidFlagIsKeptForTheInstall_andClearedByAnExplicitFalse() {
        val fn = debugHooks.substringAfter("fun handleTestIgnoreRelayTheme(")
        assertTrue(fn.contains("intent?.hasExtra(\"TEST_IGNORE_RELAY_THEME\") == true"))
        assertTrue(fn.contains("putBoolean(KEY_IGNORE_RELAY_THEME, intent.getBooleanExtra(\"TEST_IGNORE_RELAY_THEME\", false))"))
        assertTrue(fn.contains("ignoreRelayTheme = prefs.getBoolean(KEY_IGNORE_RELAY_THEME, false)"))
        // The same debug-only prefs file the other hooks use; a wipe does not clear it.
        assertTrue(debugHooks.contains("private const val E2E_PREFS = \"e2e_test_hooks\""))
        assertFalse(fn.substringBefore("\n    }\n").contains("TEST_WIPE"))
    }

    @Test
    fun androidReadsTheFlagBeforeTheThemeIsLoaded() {
        val create = SourcePins.stripped(SourcePins.MAIN_ACTIVITY).substringAfter("override fun onCreate(")
        val hook = create.indexOf("TestHooks.handleTestIgnoreRelayTheme(this, intent)")
        assertTrue(hook in 0 until create.indexOf("RunestoneThemeStore.load(this)"))
    }

    @Test
    fun androidLoadAndApplyAreBothGated_inDebugBuildsOnly() {
        assertTrue(androidStore.contains("private fun ignoreRelay(): Boolean = BuildConfig.DEBUG && TestHooks.ignoreRelayTheme"))
        val load = androidStore.substringAfter("fun load(").substringBefore("private fun ignoreRelay")
        assertTrue(load.contains("if (ignoreRelay()) null else prefs(app).getString(KEY_RELAY, null)"))
        val apply = androidStore.substringAfter("fun apply(").substringBefore("fun forget")
        assertTrue(apply.contains("if (!answer.changed || ignoreRelay()) return"))
        // Release: the stub never reads the extra and reports false.
        assertTrue(releaseHooks.contains("val ignoreRelayTheme: Boolean = false"))
        assertTrue(releaseHooks.contains("fun handleTestIgnoreRelayTheme("))
        assertFalse(releaseHooks.contains("TEST_IGNORE_RELAY_THEME"))
        assertFalse(releaseHooks.contains("getSharedPreferences"))
    }

    @Test
    fun iosArgumentsAreReadInDebugOnly_andKeptInUserDefaults() {
        // The launch-argument reads sit inside the active debug branch (verify-release-clean.sh walks this too).
        val debugBranch = iosApp.substringAfter("#if DEBUG\n        // The e2e wipe flag")
        val at = debugBranch.indexOf("\"--test-ignore-relay-theme\"")
        assertTrue(at >= 0)
        assertTrue(debugBranch.indexOf("\"--test-use-relay-theme\"") > at)
        assertTrue(debugBranch.contains("UserDefaults.standard.set(true, forKey: RunestoneThemeStore.ignoreRelayKey)"))
        assertTrue(debugBranch.contains("UserDefaults.standard.removeObject(forKey: RunestoneThemeStore.ignoreRelayKey)"))
        assertEquals(1, Regex("""--test-ignore-relay-theme""").findAll(iosApp).count())
    }

    @Test
    fun iosLoadAndApplyAreBothGated_inDebugBuildsOnly() {
        val stored = iosStore.substringAfter("private static func storedRelay()").substringBefore("private init()")
        assertTrue(stored.contains("#if DEBUG\n        if UserDefaults.standard.bool(forKey: ignoreRelayKey) { return nil }\n        #endif"))
        // Both the first read and the read at every return to the front go through it.
        assertEquals(2, Regex("""stored: Self\.storedRelay\(\)""").findAll(iosStore).count())
        val apply = iosStore.substringAfter("func apply(").substringBefore("func forget")
        assertTrue(apply.contains("#if DEBUG\n        if UserDefaults.standard.bool(forKey: Self.ignoreRelayKey) { return }\n        #endif"))
        // A wipe leaves the flag alone, like the Android prefs file.
        assertFalse(SourcePins.stripped("iosApp/iosApp/AppState.swift").contains("ignoreRelayKey"))
    }

    @Test
    fun theHarnessSendsBothNames_withOneOptOut() {
        val harness = File(repoRoot(), "e2e-tests/helpers/RelayTheme.ts").readText()
        assertTrue(harness.contains("'--test-ignore-relay-theme'"))
        assertTrue(harness.contains("'--test-use-relay-theme'"))
        assertTrue(harness.contains("'TEST_IGNORE_RELAY_THEME'"))
        assertTrue(harness.contains("RUN_E2E_RELAY_THEME"))
        val locale = File(repoRoot(), "e2e-tests/helpers/AppLocale.ts").readText()
        assertTrue(locale.contains("...iosRelayThemeArgs()"))
        assertTrue(locale.contains("...androidRelayThemeIntentArgs()"))
    }
}
