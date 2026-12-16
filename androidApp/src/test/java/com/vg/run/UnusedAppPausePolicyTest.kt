package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The "The phone may pause Rún" ask (UnusedAppPausePolicy), pure decision plus source pins.
 * The settings screens and the system state need a device (checked by build and on a phone).
 */
class UnusedAppPausePolicyTest {

    private val affected = listOf(ProtectionLevel.CASUAL, ProtectionLevel.PRIVATE)
    private val pausesStates = listOf(true, false, null)

    @Test
    fun asksOnlyOnAffectedTiers_whenPausing_andNotDismissed() {
        for (level in ProtectionLevel.values()) for (pauses in pausesStates) for (dismissed in listOf(false, true)) {
            val expected = level in affected && pauses == true && !dismissed
            assertEquals("$level/$pauses/$dismissed", expected,
                UnusedAppPausePolicy.shouldAsk(level, pauses, dismissed))
        }
    }

    @Test
    fun rowIgnoresTheDismissedFlag_andFollowsTierAndState() {
        for (level in ProtectionLevel.values()) for (pauses in pausesStates) {
            assertEquals("$level/$pauses", level in affected && pauses == true,
                UnusedAppPausePolicy.shouldShowRow(level, pauses))
        }
    }

    @Test
    fun onlyAndroid12AndUp_hibernates() {
        assertFalse("API 30 (Android 11) only revokes permissions", UnusedAppPausePolicy.platformHibernates(30))
        assertTrue(UnusedAppPausePolicy.platformHibernates(31))
        assertTrue(UnusedAppPausePolicy.platformHibernates(36))
    }

    @Test
    fun unknownStateAndUnprovenLevelNeverAsk() {
        for (level in affected) {
            assertFalse(UnusedAppPausePolicy.shouldAsk(level, null, false))
            assertFalse(UnusedAppPausePolicy.shouldShowRow(level, null))
        }
        assertFalse(UnusedAppPausePolicy.shouldAsk(null, true, false))
        assertFalse(UnusedAppPausePolicy.shouldShowRow(null, true))
    }

    @Test
    fun effectiveLevel_countsOnlyAProvenStoredLevel() {
        assertEquals(ProtectionLevel.PRIVATE, UnusedAppPausePolicy.effectiveLevel(ProtectionLevelRead.Present(ProtectionLevel.PRIVATE)))
        assertNull(UnusedAppPausePolicy.effectiveLevel(ProtectionLevelRead.Absent))
        assertNull(UnusedAppPausePolicy.effectiveLevel(ProtectionLevelRead.Damaged))
        assertNull(UnusedAppPausePolicy.effectiveLevel(ProtectionLevelRead.Unreadable))
    }

    // ---- source pins (comments stripped first) ----

    private val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
    private val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
    private val settings = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ProtectionLevelSettingsScreen.kt")
    private val platform = SourcePins.stripped("androidApp/src/main/java/com/vg/run/UnusedAppPause.kt")

    @Test
    fun modalAndRowGoThroughTheDecision_andTheOneIntentBuilder() {
        assertTrue(vm.contains("UnusedAppPausePolicy.shouldAsk("))
        assertTrue(vm.contains("UnusedAppPause.pausesWhenUnused(app)"))
        assertTrue(settings.contains("UnusedAppPausePolicy.shouldShowRow("))
        // The row sits inside the chooser's scroll, not above it.
        assertTrue(settings.contains("topContent = if (showUnusedAppPauseRow) ({ UnusedAppPauseRow() }) else null"))
        assertFalse(settings.contains("if (showUnusedAppPauseRow) {"))
        assertTrue(SourcePins.stripped("androidApp/src/main/java/com/vg/run/ProtectionLevelScreen.kt").contains("topContent?.invoke()"))
        // The API gate runs before the flag is read; the intent is the API 31+ form only.
        assertTrue(platform.indexOf("platformHibernates(Build.VERSION.SDK_INT)") in 0 until platform.indexOf("isAutoRevokeWhitelisted"))
        val modal = list.substringAfter("testTag = \"unused_app_pause_dialog\"").substringBefore("if (updateRequired)")
        assertTrue(modal.contains("UnusedAppPause.openSettings(pauseContext)"))
        assertTrue(modal.contains("viewModel.dismissUnusedAppPause()"))
        assertTrue(modal.contains("testTag = \"unused_app_pause_not_now\""))
        assertTrue(modal.contains("testTag = \"unused_app_pause_open_settings\""))
        // The gate: no contactsReady (a local warning, also offline); waits for the notices that need the relay.
        val gate = list.substringAfter("val startupDialogsClear =").substringBefore("if (noticeToShow != null")
        assertFalse(gate.contains("contactsReady &&") || gate.startsWith(" contactsReady"))
        assertTrue(list.contains("if (noticeToShow != null && contactsReady && startupDialogsClear) {"))
        assertTrue(list.contains("val otherNoticePending = contactsReady && (noticeToShow != null || sendInterruptedOwed || olderRemovedCount > 0)"))
        assertTrue(list.contains("if (unusedAppPauseAsk && startupDialogsClear && !otherNoticePending) {"))
        assertFalse(list.contains("startupPromptsClear"))
        val row = settings.substringAfter("private fun UnusedAppPauseRow()")
        assertTrue(row.contains("UnusedAppPause.openSettings(context)"))
        assertTrue(row.contains("testTag(\"unused_app_pause_row\")"))
        assertTrue(row.contains("testTag(\"unused_app_pause_row_button\")"))
        // The intent is built in exactly one place, and nobody else starts it.
        assertTrue(platform.contains("fun settingsIntent("))
        for (src in listOf(vm, list, settings)) assertFalse(src.contains("ACTION_AUTO_REVOKE_PERMISSIONS"))
        // "Open settings" must not set the dismissed flag.
        assertTrue(modal.contains("onClick = { UnusedAppPause.openSettings(pauseContext) }"))
        assertFalse(modal.substringAfter("testTag = \"unused_app_pause_open_settings\"").contains("dismiss"))
    }

    @Test
    fun everyTierWriteReevaluatesThroughTheOneSeam() {
        val seam = vm.substringAfter("fun rearmInactivityAlarm(").substringBefore("\n    }\n")
        assertTrue(seam.contains("if (atLeast == null) evaluateUnusedAppPause()"))
        // The seam is the after-step of every tier write.
        for (f in listOf("ProtectionLevelSettingsScreen.kt", "ProtectionLevelMigrationScreen.kt", "PinSetupScreen.kt")) {
            val src = SourcePins.stripped("androidApp/src/main/java/com/vg/run/$f")
            assertTrue(f, src.contains("viewModel.rearmInactivityAlarm()"))
        }
    }

    @Test
    fun theTextQuotesTheNameOfThePhonesOwnAndroidVersion() {
        // A Pixel on Android 17 shows "Manage app if unused"; quoting the Android 13 name there
        // sent the user looking for a switch that does not exist.
        assertEquals(UnusedAppPausePolicy.SettingName.A12 to UnusedAppPausePolicy.SettingName.A13, UnusedAppPausePolicy.settingNames(31))
        assertEquals(UnusedAppPausePolicy.SettingName.A12 to UnusedAppPausePolicy.SettingName.A13, UnusedAppPausePolicy.settingNames(32))
        assertEquals(UnusedAppPausePolicy.SettingName.A13 to UnusedAppPausePolicy.SettingName.A12, UnusedAppPausePolicy.settingNames(33))
        assertEquals(UnusedAppPausePolicy.SettingName.A13 to UnusedAppPausePolicy.SettingName.A12, UnusedAppPausePolicy.settingNames(34))
        assertEquals(UnusedAppPausePolicy.SettingName.A15 to UnusedAppPausePolicy.SettingName.A13, UnusedAppPausePolicy.settingNames(35))
        assertEquals(UnusedAppPausePolicy.SettingName.A15 to UnusedAppPausePolicy.SettingName.A13, UnusedAppPausePolicy.settingNames(37))
        // Quoted in the PHONE'S language (the system page's), not the app's; and never the same
        // name twice (Russian has one label for two versions).
        assertTrue(list.contains("rememberUnusedAppSettingNames().let { (shown, other) ->"))
        assertTrue(settings.contains("rememberUnusedAppSettingNames().first"))
        // Resolved once per context and configuration, not on every redraw.
        assertTrue(platform.contains("remember(context, configuration) { UnusedAppPause.settingNameTexts(context) }"))
        // A phone language the app does not ship: the app's language, not the English default.
        assertTrue(platform.contains("val labels = UnusedAppPausePolicy.labelLanguageFor(locales.get(0).language, AppLocale.SUPPORTED)"))
        // The lookup uses the shipped folder's language, not the phone's tag ("no" must read "nb").
        assertTrue(platform.contains("setLocale(Locale.forLanguageTag(labels))"))
        val shipped = AppLocale.SUPPORTED
        for (language in listOf("en", "sv", "ru", "nb", "so")) assertEquals(language, UnusedAppPausePolicy.labelLanguageFor(language, shipped))
        assertEquals("nb", UnusedAppPausePolicy.labelLanguageFor("no", shipped))
        for (language in listOf("it", "nn", "pl", "")) assertEquals(null, UnusedAppPausePolicy.labelLanguageFor(language, shipped))
        assertTrue(platform.contains("context.getSystemService(LocaleManager::class.java)?.systemLocales"))
        assertTrue(platform.contains("if (otherText != shownText) return shownText to otherText"))
        assertTrue(platform.contains("UnusedAppPausePolicy.SettingName.values().first { it != shown && it != other }"))
        // The names are the system's own labels: English values pinned here.
        val en = SourcePins.stripped("androidApp/src/main/res/values/strings_protection.xml")
        assertTrue(en.contains("<string name=\"unused_app_setting_name_a15\">Manage app if unused</string>"))
        assertTrue(en.contains("<string name=\"unused_app_setting_name_a13\">Pause app activity if unused</string>"))
        assertTrue(en.contains("<string name=\"unused_app_setting_name_a12\">Remove permissions and free up space</string>"))
    }

    @Test
    fun onlyTheLatestEvaluationPublishes() {
        // The unlock read and the read after a tier write overlap; the older one must not
        // publish after the newer one (a legacy user who picks Decent would lose the ask).
        val fn = vm.substringAfter("private fun evaluateUnusedAppPause()").substringBefore("\n    }\n")
        val taken = fn.indexOf("val mine = synchronized(unusedAppPauseLock) { ++unusedAppPauseEvaluation }")
        assertTrue("taken before the coroutine starts", taken in 0 until fn.indexOf("viewModelScope.launch(Dispatchers.IO)"))
        assertTrue(
            "check and publish under the same lock as the numbering",
            Regex("""synchronized\(unusedAppPauseLock\) \{\s+if \(sessionStillCurrent\(epoch\) && mine == unusedAppPauseEvaluation\) _unusedAppPauseAsk\.value = ask\s+\}""")
                .containsMatchIn(fn),
        )
    }

    @Test
    fun theFlagIsOneBooleanInPlainStorage_andAWipeDeletesIt() {
        assertTrue(platform.contains("const val PREFS_NAME = \"unused_app_pause\""))
        assertTrue(platform.contains("putBoolean(KEY_DISMISSED, true)"))
        assertFalse(platform.contains("putString") || platform.contains("putLong") || platform.contains("KeyValueStore"))
        assertTrue(SourcePins.stripped(SourcePins.WIPE_ROUTINE).contains("UnusedAppPause.PREFS_NAME,"))
        // Locking drops the pending ask.
        assertTrue(vm.contains("_unusedAppPauseAsk.value = false"))
    }

    @Test
    fun theLogLineCarriesNoIdentifier() {
        assertTrue(vm.contains("\"pauses=\${pauses ?: \"unknown\"}, asked=\$ask\""))
        assertFalse(platform.contains("LogBuffer") || platform.contains("Log."))
    }
}
