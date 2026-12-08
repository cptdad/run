package com.vg.run

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Which runestone theme the screens show (RunestoneThemes.kt in commonMain has the rules).
 *
 * The relay's theme, kept from the last session that got one, lives in plain app storage OUTSIDE
 * the vault: the passphrase screen shows the runestone before anything is unlocked, and the
 * value is one short line that is the same on every phone. It is never logged.
 * iOS sibling: RunestoneThemeStore in iosApp/iosApp/RunestoneEffects.swift.
 */
object RunestoneThemeStore {
    /** Prefs file name; listed in WipeRoutine.PREFS_FILES. */
    const val PREFS_NAME = "runestone_theme"
    private const val KEY_RELAY = "relay"
    private const val BUILT_IN_FILE = "runestone/THEME"

    private val _choice = MutableStateFlow(RunestoneThemes.builtIn(null))
    val choice: StateFlow<RunestoneChoice> = _choice.asStateFlow()

    @Volatile private var appContext: Context? = null
    @Volatile private var builtIn: RunestoneChoice = RunestoneThemes.builtIn(null)

    /**
     * Reads the built-in theme and the kept relay theme. Call early in onCreate; safe to call again.
     * Every activity start calls it, which is also what brings a new day's choice (a layer of one
     * day, a theme past its end date): the activity is finished whenever the app leaves the screen.
     */
    fun load(context: Context) {
        val app = context.applicationContext
        appContext = app
        val text = try { app.assets.open(BUILT_IN_FILE).use { it.readBytes().decodeToString() } } catch (_: Exception) { null }
        builtIn = RunestoneThemes.builtIn(text)
        _choice.value = RunestoneThemes.current(if (ignoreRelay()) null else prefs(app).getString(KEY_RELAY, null), builtIn)
    }

    /** Debug builds only: an e2e run that ignores the relay theme (TestHooks); always false in release. */
    private fun ignoreRelay(): Boolean = BuildConfig.DEBUG && TestHooks.ignoreRelayTheme

    /** Keeps what the relay answered, if it changed anything, and shows it. Writes with commit(): call off the main thread. */
    fun apply(answer: RelayTheme.Answer) {
        if (!answer.changed || ignoreRelay()) return
        val app = appContext ?: return
        if (prefs(app).getString(KEY_RELAY, null) == answer.stored) return
        val edit = prefs(app).edit()
        if (answer.stored == null) edit.remove(KEY_RELAY) else edit.putString(KEY_RELAY, answer.stored)
        edit.commit()
        _choice.value = RunestoneThemes.current(answer.stored, builtIn)
    }

    /**
     * A wipe: back to the built-in theme in this process. The wipe has already deleted the file
     * (WipeRoutine.PREFS_FILES); nothing is written here, because a write would put an empty
     * file back and a wiped phone must not differ from a fresh install.
     */
    fun forget() {
        _choice.value = builtIn
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
