package com.vg.run

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Plain mode: one switch, default off. On = the system font instead of Metamorphous and no
 * runestone picture or picture effect anywhere (only the connection text tells the state).
 *
 * Kept in plain app storage OUTSIDE the vault, like the relay theme: the passphrase screen is
 * drawn before anything is unlocked. It is not vault state, never travels with a device move
 * and is never sent anywhere; the relay's theme is still read and kept as before, plain mode
 * only stops the drawing. Never logged.
 * iOS sibling: PlainModeStore in iosApp/iosApp/RunestoneEffects.swift.
 */
object PlainModeStore {
    /** Prefs file name; listed in WipeRoutine.PREFS_FILES. */
    const val PREFS_NAME = "plain_mode"
    private const val KEY_ON = "on"

    private val _enabled = MutableStateFlow(false)
    val enabled: StateFlow<Boolean> = _enabled.asStateFlow()

    /** Reads the kept choice. Call early in onCreate (before anything draws); safe to call again. */
    fun load(context: Context) {
        _enabled.value = prefs(context.applicationContext).getBoolean(KEY_ON, false)
    }

    /** Applies the choice at once and keeps it. Writes with commit() (never apply(): PrefsApplySourceGuardTest): call off the main thread. */
    fun set(context: Context, on: Boolean) {
        _enabled.value = on
        prefs(context.applicationContext).edit().putBoolean(KEY_ON, on).commit()
    }

    /**
     * A wipe: plain mode is off again in this process. The wipe has already deleted the file
     * (WipeRoutine.PREFS_FILES); nothing is written here, because a write would put an empty
     * file back and a wiped phone must not differ from a fresh install.
     */
    fun forget() {
        _enabled.value = false
    }

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}
