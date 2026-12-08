package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Parity of the relay-chosen runestone theme: both platforms keep the relay's theme under the same
 * storage key outside the vault, apply an answer only when it changed (removing the key when it
 * is null), forget it in the wipe path, and fetch it once per session next to the notice but
 * without needing the vault. Comments are stripped first so prose cannot satisfy a check.
 *
 * SOURCE-LEVEL: the stores need a real Android / iOS runtime this JVM tier does not have.
 */
class RunestoneThemeWiringParitySourceTest {

    private val androidStore = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunestoneThemeStore.kt")
    private val iosStore = SourcePins.stripped("iosApp/iosApp/RunestoneEffects.swift")
    private val androidVm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
    private val iosState = SourcePins.stripped("iosApp/iosApp/AppState.swift")
    private val iosController = SourcePins.stripped("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")

    @Test
    fun bothKeepTheThemeInPlainStorageUnderTheirKey() {
        assertTrue(androidStore.contains("getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)"))
        assertTrue(androidStore.contains("const val PREFS_NAME = \"runestone_theme\""))
        assertTrue(androidStore.contains("private const val KEY_RELAY = \"relay\""))
        assertTrue(iosStore.contains("private static let storageKey = \"runestone_theme_relay\""))
        assertTrue(iosStore.contains("UserDefaults.standard"))
        // Never in the vault, never logged.
        for (src in listOf(androidStore, iosStore)) {
            assertFalse(src.contains("platformLog"))
            assertFalse(src.contains("Log."))
            assertFalse(src.contains("print("))
        }
    }

    @Test
    fun bothApplyOnlyAChangedAnswer_andRemoveTheKeyWhenItIsNull() {
        assertTrue(androidStore.contains("fun apply(answer: RelayTheme.Answer)"))
        assertTrue(androidStore.contains("if (!answer.changed || ignoreRelay()) return"))
        assertTrue(androidStore.contains("if (answer.stored == null) edit.remove(KEY_RELAY) else edit.putString(KEY_RELAY, answer.stored)"))
        assertTrue(androidStore.contains("RunestoneThemes.current(answer.stored, builtIn)"))
        assertTrue(iosStore.contains("func apply(_ answer: RelayTheme.Answer)"))
        assertTrue(iosStore.contains("guard answer.changed else { return }"))
        assertTrue(iosStore.contains("if let stored = answer.stored {"))
        assertTrue(iosStore.contains("UserDefaults.standard.removeObject(forKey: Self.storageKey)"))
        assertTrue(iosStore.contains("RunestoneThemes.shared.current(stored: answer.stored, builtIn: builtIn)"))
    }

    @Test
    fun bothForgetBackToTheBuiltInChoice_inTheWipePath() {
        // In memory only: the wipe has deleted the file, and a prefs write would put an empty one back.
        val forget = androidStore.substringAfter("fun forget()").substringBefore("private fun prefs(")
        assertTrue(forget.contains("_choice.value = builtIn"))
        assertFalse(forget.contains("prefs(") || forget.contains("edit()") || forget.contains("commit()"))
        assertTrue(iosStore.contains("func forget()"))
        assertTrue(iosStore.contains("choice = builtIn"))
        val wipe = SourcePins.stripped(SourcePins.WIPE_ROUTINE)
        assertTrue(wipe.contains("RunestoneThemeStore.forget()"))
        assertTrue(wipe.contains("RunestoneThemeStore.PREFS_NAME,"))
        assertTrue(iosState.substringAfter("private func clearWipeResidue()").contains("RunestoneThemeStore.shared.forget()"))
    }

    @Test
    fun bothLoadTheStoredChoiceBeforeAnyScreenDraws() {
        val main = SourcePins.stripped(SourcePins.MAIN_ACTIVITY)
        val create = main.substringAfter("override fun onCreate(")
        assertTrue(create.indexOf("RunestoneThemeStore.load(this)") in 0 until create.indexOf("setContent {"))
        assertTrue(iosStore.contains("builtIn: builtIn)"))
        assertTrue(iosStore.contains("Runestone/THEME"))
        assertTrue(androidStore.contains("runestone/THEME"))
    }

    @Test
    fun bothApplyOncePerSession_atTheNoticeTrigger_withoutTheVault_andAfterThePreUnlockWarmup() {
        // Android
        val once = androidVm.substringAfter("private fun applyRelayThemeOnce()").substringBefore("\n    }\n")
        assertTrue(once.contains("if (relayThemeEvaluated) return"))
        assertTrue(once.contains("applyRelayTheme()"))
        val apply = androidVm.substringAfter("private fun applyRelayTheme()").substringBefore("\n    }\n")
        assertTrue(apply.contains("RunestoneThemeStore.apply(RelayTheme.answer())"))
        assertTrue(apply.contains("Dispatchers.IO"))
        assertFalse("the theme needs no vault", once.contains("vault") || apply.contains("vault"))
        assertFalse("no request of its own", androidVm.contains("RelayTheme.fetch"))
        assertTrue(androidVm.contains("if (effective && handshook) applyRelayThemeOnce()"))
        val warm = androidVm.substringAfter("private fun armPreUnlockRelayWarmup(").substringBefore("\n    /**")
        assertTrue(warm.contains("if (attempt.answered) applyRelayTheme()"))
        assertTrue(warm.contains("RelayConfig.BASE_URL).answered) applyRelayTheme()"))
        assertEquals(androidVm.split("relayNoticeEvaluated = false").size, androidVm.split("relayThemeEvaluated = false").size)
        // iOS
        val evaluate = iosState.substringAfter("private func evaluateRelayThemeOnce(").substringBefore("\n    }\n")
        assertTrue(evaluate.contains("guard !relayThemeEvaluated, mgr?.hasCompletedRelayRoundTrip() == true else { return }"))
        assertTrue(evaluate.contains("RunestoneThemeStore.shared.apply(controller.relayThemeAnswer())"))
        assertFalse("the theme needs no vault", evaluate.contains("vault"))
        assertFalse(iosState.contains("fetchRelayTheme"))
        val fromWarmup = iosState.substringAfter("private func applyRelayThemeFromWarmup()").substringBefore("\n    }\n")
        assertTrue(fromWarmup.contains("hopToMain"))
        assertTrue(fromWarmup.contains("RunestoneThemeStore.shared.apply(controller.relayThemeAnswer())"))
        assertEquals(3, iosState.split("applyRelayThemeFromWarmup()").size - 1 - 1)
        assertTrue(iosController.contains("fun relayThemeAnswer(): RelayTheme.Answer = RelayTheme.answer()"))
        assertTrue(iosController.contains("if (attempt.answered) onAnswered?.invoke()"))
        val noticeAt = iosState.indexOf("        evaluateRelayNoticeOnce(mgr)\n")
        assertTrue(iosState.indexOf("        evaluateRelayThemeOnce(mgr)\n") in 0 until noticeAt)
        assertEquals(iosState.split("relayNoticeEvaluated = false").size, iosState.split("relayThemeEvaluated = false").size)
    }

    @Test
    fun theThemeTravelsAsAnAllowlistedResponseHeader_onBothTransports() {
        val swift = SourcePins.stripped("iosApp/iosApp/SwiftTorHttp.swift")
        assertTrue(swift.contains("private static let maxThemeHeaderChars = 4096"))
        assertTrue(swift.contains("headers[\"theme\"].flatMap { $0.count <= SwiftTorHttp.maxThemeHeaderChars ? $0 : nil }"))
        assertTrue(swift.contains("themeHeader: themeHeader,"))
        assertTrue(swift.contains("appVersionHeader: nil, themeHeader: nil, firstByteTimeout: firstByteTimeout"))
        val androidHttp = SourcePins.stripped("shared/src/androidMain/kotlin/com/vg/run/PlatformHttpClient.android.kt")
        assertTrue(androidHttp.contains("relayResponseHeaderMap(response.header(\"android-version\"), response.header(RELAY_THEME_HEADER_KEY))"))
        val iosHttp = SourcePins.stripped("shared/src/iosMain/kotlin/com/vg/run/PlatformHttpClient.ios.kt")
        assertTrue(iosHttp.contains("relayResponseHeaderMap(appVersionHeader, themeHeader)"))
        assertTrue(iosHttp.contains("relayResponseHeaderMap(versionHeader, themeHeader)"))
    }

    @Test
    fun bothEffectsReadTheStoresChoice() {
        val android = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunestoneEffects.kt")
        assertTrue(android.contains("RunestoneThemeStore.choice.collectAsState().value"))
        assertTrue(android.contains("val snowfall = choice.snowfall"))
        assertTrue(android.contains("val flame = choice.flame"))
        assertTrue(iosStore.contains("theme.choice.snowfall"))
        assertTrue(iosStore.contains("theme.choice.flame"))
        assertFalse(iosStore.contains("RunestoneTheme."))
    }
}
