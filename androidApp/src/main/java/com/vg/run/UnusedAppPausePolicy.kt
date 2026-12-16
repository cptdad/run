package com.vg.run

/**
 * Whether Rún asks the person to turn off the phone's "Pause app activity if unused" for it
 * (Android 12+; "Remove permissions if app is unused" on some phones). A paused app is stopped
 * and its AlarmManager alarm cancelled, so the locked-phone inactivity wipe (InactivityAlarm)
 * could not fire inside the 90 d (PRIVATE) / 180 d (CASUAL) windows. MAXIMUM (7 d) is not
 * affected, so it never asks. Android only: iOS has no background inactivity alarm and no such
 * system setting.
 *
 * Pure decision, no Android types. [pauses] is null when the system could not tell: unknown
 * never asks and never shows the row. [level] is the EFFECTIVE tier the app runs at; null (not
 * proven) never asks either.
 */
internal object UnusedAppPausePolicy {
    /** Android 12 (API 31) added the hibernation that stops the app; Android 11 only revokes permissions. */
    const val HIBERNATION_MIN_SDK = 31

    fun platformHibernates(sdkInt: Int): Boolean = sdkInt >= HIBERNATION_MIN_SDK

    /**
     * Android renamed the switch twice: "Remove permissions and free up space" (12),
     * "Pause app activity if unused" (13 and 14), "Manage app if unused" (15+; a Pixel on
     * Android 17 showed that one). The text quotes the name of the phone's own version
     * and, as "another name", its neighbour's.
     */
    enum class SettingName { A12, A13, A15 }

    /**
     * The language folder that carries Android's own labels for [systemLanguage], or null when
     * the app ships none (it has them only for its own languages; "no" is read from "nb"). On
     * null the text names the switch in the APP'S language: an English label quoted inside, say,
     * a French text on an Italian phone is the name in neither.
     */
    fun labelLanguageFor(systemLanguage: String, shipped: List<String>): String? =
        (if (systemLanguage == "no") "nb" else systemLanguage).takeIf { it in shipped }

    /** (the name this Android version shows, the other name the text mentions). */
    fun settingNames(sdkInt: Int): Pair<SettingName, SettingName> = when {
        sdkInt >= 35 -> SettingName.A15 to SettingName.A13
        sdkInt >= 33 -> SettingName.A13 to SettingName.A12
        else -> SettingName.A12 to SettingName.A13
    }

    /** The modal after unlock: affected tier, the phone pauses the app, and "Not now" was not tapped. */
    fun shouldAsk(level: ProtectionLevel?, pauses: Boolean?, dismissed: Boolean): Boolean =
        shouldShowRow(level, pauses) && !dismissed

    /** The persistent row on the protection screen: the dismissed flag does not hide it. */
    fun shouldShowRow(level: ProtectionLevel?, pauses: Boolean?): Boolean =
        level != null && level != ProtectionLevel.MAXIMUM && pauses == true

    /**
     * The tier the app enforces right now, as the inactivity alarm reads it: only a proven
     * stored level counts. Absent (legacy install), damaged or unreadable give null, which
     * never asks (damaged and unreadable already run at MAXIMUM's window anyway).
     */
    fun effectiveLevel(read: ProtectionLevelRead): ProtectionLevel? =
        (read as? ProtectionLevelRead.Present)?.level
}
