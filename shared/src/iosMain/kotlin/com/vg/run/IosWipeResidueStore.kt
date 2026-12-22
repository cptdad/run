@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.vg.run

import platform.Foundation.NSCachesDirectory
import platform.Foundation.NSDocumentDirectory
import platform.Foundation.NSSearchPathForDirectoriesInDomains
import platform.Foundation.NSUserDefaults
import platform.Foundation.NSUserDomainMask

// ---------------------------------------------------------------------------
// IosWipeResidueStore — the iOS [WipeResidueStore] (stage 2, G2): the UserDefaults
// sweep, the Tor working directory and `Documents/wipediag.txt`, each deleted and
// READ BACK. None holds a live key (see WipeResidue.kt for why they are not
// WipeItems). Every path is resolved here, never logged.
// ---------------------------------------------------------------------------

/**
 * `<Caches>/tor` — `TorManager.workingDirPath()` on a device. Null = unresolvable.
 * The pid-suffixed simulator dir is the Swift side's to remove (`TorManager.stop`
 * + its atexit hook). History: the old `split("/").take(2)` math produced
 * "/var/tor" on a real device, so the Tor working set (onion-client-auth keys,
 * guard state) survived the wipe. This is the only Tor cleanup on the launch-time
 * wipe paths, none of which stop a daemon.
 */
internal fun iosTorDirPath(): String? =
    (NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, true).firstOrNull() as? String)
        ?.let { "$it/tor" }

/** `Documents/wipediag.txt` — the DEBUG breadcrumb (`wipeDiag` in RunApp.swift). Null = unresolvable. */
internal fun iosWipeDiagPath(): String? =
    (NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, true).firstOrNull() as? String)
        ?.let { "$it/wipediag.txt" }

/**
 * Deletes [path] (a file or a whole directory) and proves it gone. DELETED when it
 * was there (or unknowable) and now reads ENOENT; ALREADY_ABSENT when it was
 * confirmed absent before; UNRESOLVED otherwise (status: the NSError code, or
 * [EraseResult.STATUS_STILL_PRESENT]). A null path is UNRESOLVED
 * ([EraseResult.STATUS_DIR_UNRESOLVED]) — it proves nothing about what lies there.
 */
internal fun iosDeletePathChecked(path: String?): EraseResult {
    if (path == null) return EraseResult.unresolved(EraseResult.STATUS_DIR_UNRESOLVED)
    val before = iosPathPresence(path)
    val removeStatus = if (before != false) removePath(path) else null
    return when (iosPathPresence(path)) {
        false -> if (before != false) EraseResult(EraseOutcome.DELETED, 0) else EraseResult(EraseOutcome.ALREADY_ABSENT, 0)
        else -> EraseResult.unresolved(removeStatus ?: EraseResult.STATUS_STILL_PRESENT)
    }
}

/**
 * Removes every one of [keys] from the standard UserDefaults domain and reads each
 * back. A key still readable afterwards is UNRESOLVED (STATUS_STILL_PRESENT); a
 * removal the domain could not save is UNRESOLVED ([WipeResidueStatus.NOT_PERSISTED]).
 * Writes nothing when no key was present (no `synchronize`), so a clean install's
 * launch pass leaves the plist untouched. The read-back sees the process's domain,
 * which is why [WipeResidueEraser] never trusts this item while protected data is
 * unavailable (the plist is lock-gated).
 */
internal fun iosSweepUserDefaultsChecked(keys: List<String>): EraseResult {
    val defaults = NSUserDefaults.standardUserDefaults
    var removed = false
    for (key in keys) {
        if (defaults.objectForKey(key) != null) {
            defaults.removeObjectForKey(key)
            removed = true
        }
    }
    val saved = if (removed) defaults.synchronize() else true
    if (keys.any { defaults.objectForKey(it) != null }) {
        return EraseResult.unresolved(EraseResult.STATUS_STILL_PRESENT)
    }
    if (!saved) return EraseResult.unresolved(WipeResidueStatus.NOT_PERSISTED)
    return if (removed) EraseResult(EraseOutcome.DELETED, 0) else EraseResult(EraseOutcome.ALREADY_ABSENT, 0)
}

internal class IosWipeResidueStore(
    /** The wipe passes [WipeResidueKeys.WIPE_SWEEP]; the launch pass [WipeResidueKeys.LAUNCH_SWEEP]. */
    private val userDefaultsKeys: List<String>,
    private val protectedData: () -> Boolean = { IosProtectedData.available },
    private val torDir: () -> String? = { iosTorDirPath() },
    private val diagFile: () -> String? = { iosWipeDiagPath() },
) : WipeResidueStore {

    override fun protectedDataAvailable(): Boolean = protectedData()

    override fun erase(item: WipeResidueItem): EraseResult = when (item) {
        WipeResidueItem.USER_DEFAULTS -> iosSweepUserDefaultsChecked(userDefaultsKeys)
        WipeResidueItem.TOR_DIR -> iosDeletePathChecked(torDir())
        WipeResidueItem.DIAG_FILE -> iosDeletePathChecked(diagFile())
    }
}
