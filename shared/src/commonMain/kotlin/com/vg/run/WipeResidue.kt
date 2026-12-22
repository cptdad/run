package com.vg.run

import kotlin.concurrent.Volatile

// ---------------------------------------------------------------------------
// WipeResidue — the CHECKED non-key residue of an iOS wipe (stage 2, G2): the
// UserDefaults keys of [IosUserDefaultsKeys.all], the Tor working directory and the
// debug breadcrumb `Documents/wipediag.txt`. None holds a live key, so these are NOT
// [WipeItem]s and never block a key mint, an unlock or a set-up; but a wipe counts
// as done only when both reports are complete (`IosAppController.wipeFullyConfirmed`).
//
// Each item is deleted and read back, up to [WipeEraser.IMMEDIATE_PASSES] passes at
// wipe time; the outcome is kept in RAM only (owner decision D4). There is no
// in-process retry: the wiped process stays on its cover, so the next app start is
// the retry — [WipeResidueEraser.launchPass], on a provably empty install only.
// Nothing in this file writes anything anywhere.
// ---------------------------------------------------------------------------

/** The non-key residue items of an iOS wipe, in the order the wipe removes them. */
enum class WipeResidueItem { USER_DEFAULTS, TOR_DIR, DIAG_FILE }

/** The injected adapter (iOS: NSUserDefaults + NSFileManager): delete, then read back. May throw. */
interface WipeResidueStore {
    fun protectedDataAvailable(): Boolean
    fun erase(item: WipeResidueItem): EraseResult
}

object WipeResidueStatus {
    /** UserDefaults: the keys read back absent but the domain could not be saved. */
    const val NOT_PERSISTED = -5
}

/** The outcome of the residue items attempted. Immutable. */
class WipeResidueReport(val results: Map<WipeResidueItem, EraseResult>) {

    val unresolved: Set<WipeResidueItem> =
        results.filterValues { it.outcome == EraseOutcome.UNRESOLVED }.keys

    /** Something was attempted and nothing is unresolved. An empty report proves nothing. */
    val complete: Boolean = results.isNotEmpty() && unresolved.isEmpty()

    fun merge(other: WipeResidueReport): WipeResidueReport = WipeResidueReport(results + other.results)

    /** `ITEM=OUTCOME(status)` — class names and numbers only, never a path. */
    fun summary(): String = WipeResidueItem.entries.mapNotNull { item ->
        results[item]?.let { "${item.name}=${it.outcome.name}(${it.status})" }
    }.joinToString(" ")
}

/** What the app can ask about the residue in this process. */
enum class WipeResidueState(val code: Int) { NONE(0), CONFIRMED(1), NOT_CONFIRMED(2) }

/** The residue outcome of this process, RAM only. Never a gate on anything. */
object WipeResidueLatch {
    @Volatile private var report: WipeResidueReport? = null

    fun record(r: WipeResidueReport) { report = r }

    /** No outcome on file, or the one on file is complete. */
    val complete: Boolean get() = report?.complete != false

    fun state(): WipeResidueState = when (report?.complete) {
        null -> WipeResidueState.NONE
        true -> WipeResidueState.CONFIRMED
        false -> WipeResidueState.NOT_CONFIRMED
    }

    fun lastReport(): WipeResidueReport? = report

    /** Tests only: a fresh process. */
    internal fun resetForTest() { report = null }
}

object WipeResidueEraser {

    val ALL: List<WipeResidueItem> = WipeResidueItem.entries.toList()

    /**
     * Attempts every one of [items] once, in order, then only the still-unresolved
     * ones, up to [passes] passes. One failure never skips another. Never throws.
     */
    fun run(
        store: WipeResidueStore,
        items: List<WipeResidueItem>,
        passes: Int = WipeEraser.IMMEDIATE_PASSES,
    ): WipeResidueReport {
        val results = LinkedHashMap<WipeResidueItem, EraseResult>()
        var pending = items
        repeat(maxOf(1, passes)) {
            if (pending.isEmpty()) return@repeat
            for (item in pending) results[item] = attempt(store, item)
            pending = pending.filter { results[it]?.outcome == EraseOutcome.UNRESOLVED }
        }
        return WipeResidueReport(results)
    }

    /**
     * The next-start retry (`AppState.runLaunchSecurityChecks`, before Tor can start).
     * Runs only when no wipe ran in this process (none in flight, no residue outcome
     * on file), protected data is available and [provablyEmpty] — no vault file in any
     * directory, credential pair confirmed absent, no write journal — so it can never
     * reach a vault. A clean install finds nothing and writes nothing. Returns true
     * when it ran.
     */
    fun launchPass(store: WipeResidueStore, items: List<WipeResidueItem>, provablyEmpty: () -> Boolean): Boolean {
        if (items.isEmpty() || WipeEraseLatch.wipeInFlight || WipeResidueLatch.lastReport() != null) return false
        if (!protectedData(store)) return false
        if (!(try { provablyEmpty() } catch (_: Exception) { false })) return false
        val r = run(store, items)
        WipeResidueLatch.record(r)
        if (r.results.values.any { it.outcome != EraseOutcome.ALREADY_ABSENT }) {
            wipeEraseDebugLog("WipeResidue", "launch pass: ${r.summary()}")
        }
        return true
    }

    private fun attempt(store: WipeResidueStore, item: WipeResidueItem): EraseResult {
        val before = protectedData(store)
        val r = try {
            store.erase(item)
        } catch (_: Exception) {
            return EraseResult.unresolved(EraseResult.STATUS_EXCEPTION)
        }
        if (r.outcome == EraseOutcome.UNRESOLVED) return r
        if (before && protectedData(store)) return r
        // Locked phone at either end: the UserDefaults plist is lock-gated, so its
        // read-back proves nothing; a file reported "absent" may be a lie. Only a file
        // delete that positively succeeded is kept (the WipeEraser rule).
        val trusted = r.outcome == EraseOutcome.DELETED && item != WipeResidueItem.USER_DEFAULTS
        return if (trusted) r else EraseResult.unresolved(r.status)
    }

    private fun protectedData(store: WipeResidueStore): Boolean =
        try { store.protectedDataAvailable() } catch (_: Exception) { false }
}

/** The UserDefaults key sets of the residue sweep. */
object WipeResidueKeys {

    /** Keys a never-configured install may write BEFORE set-up: the launch pass leaves them. */
    val WRITTEN_BEFORE_SETUP: Set<String> = setOf(
        IosUserDefaultsKeys.EULA_ACCEPTED,
        IosUserDefaultsKeys.RUNESTONE_THEME,
        IosUserDefaultsKeys.PLAIN_MODE,
    )

    /** The wipe sweeps every key. */
    val WIPE_SWEEP: List<String> get() = IosUserDefaultsKeys.all

    /** The launch pass sweeps only keys that exist solely after a set-up. */
    val LAUNCH_SWEEP: List<String> get() = IosUserDefaultsKeys.all.filterNot { it in WRITTEN_BEFORE_SETUP }
}
