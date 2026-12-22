package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Stage 2 (2026-12-16) — the Android wipe never reports done over a part it could not
 * prove gone: the residue item (WipeRoutine.deleteResidue → [AndroidWipeResiduePolicy]) is
 * DELETED only when every part read back gone, and the wiring puts it where a retry
 * can always finish it. The verdict is pinned here; the wiring by source.
 */
class AndroidWipeResiduePolicyTest {

    @Test
    fun onlyEveryPartProvenGone_resolvesTheItem() {
        val flags = listOf(true, false)
        for (prefs in flags) for (tokens in flags) for (push in flags) for (tor in flags) {
            val r = AndroidWipeResiduePolicy.verdict(prefs, tokens, push, tor)
            if (prefs && tokens && push && tor) {
                assertEquals(EraseOutcome.DELETED, r.outcome)
            } else {
                assertEquals("prefs=$prefs tokens=$tokens push=$push tor=$tor", EraseOutcome.UNRESOLVED, r.outcome)
                assertEquals(EraseResult.STATUS_STILL_PRESENT, r.status)
            }
        }
    }

    private val wipe: String get() = SourcePins.stripped(SourcePins.WIPE_ROUTINE)

    @Test
    fun secureprefs_isInTheCheckedPrefsList() {
        val list = wipe.substring(wipe.indexOf("private val PREFS_FILES = listOf("), wipe.indexOf("private val torResidueProven"))
        assertTrue("secure_prefs must be proven gone, not only cleared", list.contains("SecurePrefs.PREFS_NAME,"))
        val secure = stripComments(SourcePins.text("androidApp/src/main/java/com/vg/run/SecurePrefs.kt"))
        assertTrue(secure.contains("internal const val PREFS_NAME = \"secure_prefs\""))
    }

    @Test
    fun theResidueItem_consumesEveryReadBack() {
        assertTrue(wipe.contains("WipeItem.KV_SWEEP -> deleteResidue(context)"))
        val body = functionBody(wipe, "private fun deleteResidue(context: Context): EraseResult", "WipeRoutine")
        for (part in listOf(
            "val prefsGone = deletePrefsFiles(context)",
            "val tokensGone = try { AttemptTokens(AndroidAttemptTokenKeys()).eraseAll() }",
            "UnifiedPushSupport.keySurfaceGone()",
            "val torGone = deleteTorResidue(context)",
            "AndroidWipeResiduePolicy.verdict(prefsGone, tokensGone, pushKeysGone, torGone)",
        )) {
            assertTrue("deleteResidue must consume `$part`. Body:\n$body", body.contains(part))
        }
        val tor = functionBody(wipe, "private fun deleteTorResidue(context: Context): Boolean", "WipeRoutine")
        assertTrue("proven at most once per wipe", tor.indexOf("if (torResidueProven.get()) return true") in 0 until tor.indexOf("deleteRecursively()"))
        assertTrue(tor.contains("LegacyTorWarmCache.legacyBlobGone(context)"))
        assertTrue(tor.contains("if (gone) torResidueProven.set(true)"))
    }

    @Test
    fun theCheckedResiduePass_runsLast_afterTheTorChildIsGone_andDecidesTheReport() {
        val body = functionBody(wipe, "fun wipePersistentState(context: Context) {", "WipeRoutine")
        val resetAt = body.indexOf("torResidueProven.set(false)")
        val keysAt = body.indexOf("WipeEraser.run(store, WipeEraser.KEY_ITEMS)")
        val discardAt = body.indexOf("TorKeepAliveHolder.discardForWipe()")
        val torDeleteAt = body.indexOf("""java.io.File(context.filesDir, "tor_direct").deleteRecursively()""")
        val residueAt = body.indexOf("val residue = WipeEraser.run(store, listOf(WipeItem.KV_SWEEP))")
        val finishAt = body.indexOf("WipeEraseLatch.finish(wipeToken, report)")
        assertTrue("the Tor proof resets when a wipe begins, before any delete", resetAt in 0 until keysAt)
        assertTrue("the kept Tor dies first", discardAt in 0 until residueAt)
        assertTrue("…and the first Tor delete runs before the check", torDeleteAt in 0 until residueAt)
        assertTrue("the report is recorded after the checked residue pass", residueAt < finishAt)
        assertTrue(body.contains("val report = keys.merge(files).merge(residue)"))
        assertFalse("the unchecked first prefs pass must not decide the report", body.contains(".merge(prefs)"))
        assertTrue("the first prefs delete stays in its place", body.indexOf("deletePrefsFiles(context)") in 0 until discardAt)
    }

    @Test
    fun thePanicWipe_retriesOnceAfterItsTorIsConfirmedDead() {
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        val body = functionBody(vm, "fun performEmergencyWipe(deniable: Boolean = true) {", "RunViewModel")
        val stopAt = body.indexOf("torManager?.stopAndDiscardState()")
        val retryAt = body.indexOf("if (WipeEraseLatch.unresolved) retryPendingErase()")
        assertTrue("a retry must follow the Tor stop", stopAt in 0 until retryAt)
    }

    @Test
    fun theReadBackHelpersCreateNothing() {
        val up = functionBody(SourcePins.stripped(SourcePins.UNIFIED_PUSH_SUPPORT), "fun keySurfaceGone(): Boolean", "UnifiedPushSupport")
        assertTrue(up.contains("containsAlias(") && !up.contains("deleteEntry(") && !up.contains("generate"))
        val legacy = stripComments(SourcePins.text("shared/src/androidMain/kotlin/com/vg/run/LegacyTorWarmCache.kt"))
        val gone = functionBody(legacy, "fun legacyBlobGone(context: Context): Boolean", "LegacyTorWarmCache")
        assertTrue(gone.contains(".exists()") && !gone.contains("delete") && !gone.contains("write"))
    }

    @Test
    fun theLegacyVacuumFailures_areLogged_classNameOnly() {
        val db = stripComments(SourcePins.text("shared/src/androidMain/kotlin/com/vg/run/DatabaseManager.kt"))
        val at = db.indexOf("if (legacyVacuumPending) {")
        assertTrue(at >= 0)
        val block = braceBody(db, db.indexOf('{', at))
        for (line in listOf(
            "legacy vacuum marker write failed: \${t::class.simpleName}",
            "legacy vacuum failed, retried at the next open: \${t::class.simpleName}",
            "legacy vacuum marker removal failed: \${t::class.simpleName}",
        )) {
            assertTrue("missing log line `$line`. Block:\n$block", block.contains(line))
        }
        assertFalse("no swallowed failure left in the block", block.contains("catch (_: Throwable) { }"))
        assertTrue("the marker is removed only after a VACUUM succeeded", block.indexOf("if (vacuumed)") < block.indexOf("deleteMeta("))
    }
}
