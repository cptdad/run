package com.vg.run

import android.content.ActivityNotFoundException
import android.app.LocaleManager
import android.content.Context
import android.content.Intent
import android.content.res.Configuration
import android.content.res.Resources
import android.net.Uri
import android.os.Build
import android.provider.Settings
import java.util.Locale
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext

/**
 * The Android side of the "Pause app activity if unused" ask (decision: [UnusedAppPausePolicy]).
 * Reads the system state, builds the one settings intent and keeps the one "Not now" flag.
 * Never logs an identifier.
 */
internal object UnusedAppPause {
    /** Prefs file name; listed in WipeRoutine.PREFS_FILES. Holds nothing but [KEY_DISMISSED]. */
    const val PREFS_NAME = "unused_app_pause"
    private const val KEY_DISMISSED = "dismissed"

    /**
     * True = the phone may pause Rún when unused (not exempt), false = not affected (exempt, or a
     * phone below API 31, where only permissions are revoked and the app is never stopped; the
     * flag is not even read there), null = unknown (any failure). PackageManager
     * .isAutoRevokeWhitelisted() exists since API 30.
     */
    /** The string of one of Android's own names of the switch. */
    fun nameRes(name: UnusedAppPausePolicy.SettingName): Int = when (name) {
        UnusedAppPausePolicy.SettingName.A15 -> R.string.unused_app_setting_name_a15
        UnusedAppPausePolicy.SettingName.A13 -> R.string.unused_app_setting_name_a13
        UnusedAppPausePolicy.SettingName.A12 -> R.string.unused_app_setting_name_a12
    }

    /**
     * (the switch's name on this phone, another name it may carry), both in the PHONE'S
     * language, not the app's: the text sends the person to a system page, and Rún's own
     * language can differ from it. A phone language Rún does not ship gets the app's language. When the two names coincide in that language (Russian
     * has one label for two versions) the third name is the example.
     */
    fun settingNameTexts(context: Context, sdkInt: Int = Build.VERSION.SDK_INT): Pair<String, String> {
        val system = systemLanguageContext(context)
        val (shown, other) = UnusedAppPausePolicy.settingNames(sdkInt)
        val shownText = system.getString(nameRes(shown))
        val otherText = system.getString(nameRes(other))
        if (otherText != shownText) return shownText to otherText
        val third = UnusedAppPausePolicy.SettingName.values().first { it != shown && it != other }
        return shownText to system.getString(nameRes(third))
    }

    private fun systemLanguageContext(context: Context): Context = try {
        val fromManager = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.getSystemService(LocaleManager::class.java)?.systemLocales
        } else {
            null
        }
        val locales = fromManager?.takeIf { !it.isEmpty } ?: Resources.getSystem().configuration.locales
        val labels = UnusedAppPausePolicy.labelLanguageFor(locales.get(0).language, AppLocale.SUPPORTED)
        if (labels == null) {
            context   // a system language Rún does not ship: the name in the app's language, never English by default
        } else {
            // The shipped folder's own language ("no" reads "nb"); the labels have no regional variants.
            context.createConfigurationContext(
                Configuration(context.resources.configuration).apply { setLocale(Locale.forLanguageTag(labels)) },
            )
        }
    } catch (_: Exception) {
        context
    }

    fun pausesWhenUnused(context: Context): Boolean? {
        if (!UnusedAppPausePolicy.platformHibernates(Build.VERSION.SDK_INT)) return false
        return try {
            !context.packageManager.isAutoRevokeWhitelisted
        } catch (_: Exception) {
            null
        }
    }

    /**
     * The app details page (where the toggle lives), with the package in a `package:` URI. Only
     * reached on API 31+: below that nothing asks (see [pausesWhenUnused]).
     */
    fun settingsIntent(context: Context): Intent {
        return Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }

    /** Opens the settings page; falls back to the app details page, never throws. */
    fun openSettings(context: Context) {
        try {
            context.startActivity(settingsIntent(context))
        } catch (_: ActivityNotFoundException) {
            try {
                context.startActivity(
                    Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", context.packageName, null))
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
                )
            } catch (_: Exception) { /* nothing left to try */ }
        } catch (_: Exception) { /* never crash the screen */ }
    }

    fun dismissed(context: Context): Boolean = try {
        prefs(context).getBoolean(KEY_DISMISSED, false)
    } catch (_: Exception) {
        false
    }

    /** "Not now". commit() (never apply(): PrefsApplySourceGuardTest): call off the main thread. */
    fun setDismissed(context: Context) {
        prefs(context).edit().putBoolean(KEY_DISMISSED, true).commit()
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}

/**
 * [UnusedAppPause.settingNameTexts], resolved once per context and configuration: a screen that
 * redraws on every animation frame must not ask the system for its language each time.
 */
@Composable
internal fun rememberUnusedAppSettingNames(): Pair<String, String> {
    val context = LocalContext.current
    val configuration = LocalConfiguration.current
    return remember(context, configuration) { UnusedAppPause.settingNameTexts(context) }
}
