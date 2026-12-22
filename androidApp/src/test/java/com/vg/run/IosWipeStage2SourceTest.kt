package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Stage 2 of the hardening order, iOS wipe (G1 / G2 / G3) — the WIRING.
 *
 * The behaviour is pinned by commonTest (`WipeResidueTest`,
 * `VaultFileProtectionRetryTest`). This guard pins what those cannot see:
 *  - G1: `IosAppController.emergencyWipe` CLOSES the vault after the table wipe and
 *    BEFORE the vault files are unlinked (a write between unlink and close made
 *    SQLite create `run.db-journal` again), and neither a failing table wipe nor a
 *    failing close can skip the file erase (both are caught);
 *  - G2: the UserDefaults sweep, the Tor dir and wipediag.txt are checked residue
 *    items, recorded in RAM before the key latch finishes, never feeding the
 *    set-up-blocking `eraseUnresolved`, with no in-process retry; the next start's
 *    launch pass (provably empty install, before Tor) is their retry;
 *  - G3: every vault-file protection pass goes through the re-applying read-back
 *    and records its outcome where the app can ask for it.
 */
class IosWipeStage2SourceTest {

    private val controller: String by lazy {
        stripComments(File(repoRoot(), "shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt").readText())
    }
    private val appState: String by lazy { stripComments(iosAppStateSources()) }
    private val wipe: String by lazy { functionBody(controller, "    fun emergencyWipe() {", "IosAppController") }

    // -- G1 ------------------------------------------------------------------

    @Test
    fun g1_wipeOrder_keys_tables_close_files() {
        val keysAt = wipe.indexOf("WipeEraser.run(eraseStore, WipeEraser.KEY_ITEMS)")
        val credentialsAt = wipe.indexOf("WipeEraser.run(eraseStore, listOf(WipeItem.KV_SWEEP, WipeItem.BLOCK_LIST))")
        val tablesAt = wipe.indexOf("vault?.wipeAllTables()")
        val closeAt = wipe.indexOf("vault?.close()")
        val nullAt = wipe.indexOf("vault          = null")
        val filesAt = wipe.indexOf("WipeEraser.run(eraseStore, listOf(WipeItem.VAULT_FILES))")
        assertTrue("precondition: every step is present", listOf(keysAt, credentialsAt, tablesAt, closeAt, nullAt, filesAt).all { it >= 0 })
        assertTrue("crypto-erase first", keysAt < credentialsAt && credentialsAt < tablesAt)
        assertTrue("the table wipe uses the open handle, so it precedes the close", tablesAt < closeAt)
        assertTrue("G1: the close precedes the unlink of the vault files", closeAt < filesAt)
        assertTrue("the handle is dropped before the unlink too", nullAt < filesAt)
        assertEquals("exactly one close in the wipe", 1, Regex("""vault\?\.close\(\)""").findAll(wipe).count())
    }

    @Test
    fun g1_aFailingTableWipeOrCloseNeverSkipsTheFileErase() {
        for (call in listOf("vault?.wipeAllTables()", "vault?.close()")) {
            val at = wipe.indexOf(call)
            val lineStart = wipe.lastIndexOf('\n', at) + 1
            val line = wipe.substring(lineStart, wipe.indexOf('\n', at)).trim()
            assertTrue(
                "`$call` must sit in its own try that catches Throwable: $line",
                line.startsWith("try { $call }") && line.contains("catch (_: Throwable)"),
            )
        }
        // The ACK fence (parity with lock()) precedes the close and cannot throw out either.
        val fenceAt = wipe.indexOf("try { messageManager?.scrubInMemory() } catch (_: Throwable)")
        assertTrue("the ACK fence runs before the close, caught", fenceAt in 0 until wipe.indexOf("vault?.close()"))
        // VAULT_FILES runs at the wipe's own brace depth (unconditional).
        val filesAt = wipe.indexOf("val files = WipeEraser.run(eraseStore, listOf(WipeItem.VAULT_FILES))")
        assertTrue(filesAt >= 0)
        var depth = 0
        for (i in 0 until filesAt) when (wipe[i]) { '{' -> depth++; '}' -> depth-- }
        assertEquals("the file erase is unconditional (function body depth)", 1, depth)
    }

    @Test
    fun g1_nothingAfterTheUnlinkTouchesTheVault() {
        val tail = wipe.substring(wipe.indexOf("WipeEraser.run(eraseStore, listOf(WipeItem.VAULT_FILES))"))
        for (forbidden in listOf("vault?.", "vault!!", "IosVaultDatabase(", "putMeta", "deleteMeta")) {
            assertFalse("no vault access after the file erase (`$forbidden`)", tail.contains(forbidden))
        }
    }

    // -- G2 ------------------------------------------------------------------

    @Test
    fun g2_residueIsCheckedAndRecordedBeforeTheKeyLatchFinishes() {
        assertFalse("the unchecked UserDefaults loop is gone", wipe.contains("IosUserDefaultsKeys.all.forEach"))
        assertFalse("the unchecked Tor delete is gone", wipe.contains("deleteTorData()"))
        val sweepAt = wipe.indexOf("WipeResidueEraser.run(residueStore, listOf(WipeResidueItem.USER_DEFAULTS))")
        val restAt = wipe.indexOf("listOf(WipeResidueItem.TOR_DIR, WipeResidueItem.DIAG_FILE)")
        val filesAt = wipe.indexOf("WipeEraser.run(eraseStore, listOf(WipeItem.VAULT_FILES))")
        assertTrue("the wipe sweeps the FULL list", wipe.contains("IosWipeResidueStore(WipeResidueKeys.WIPE_SWEEP)"))
        assertTrue("the UserDefaults sweep stays right after the credential sweep", sweepAt in 0 until wipe.indexOf("vault?.wipeAllTables()"))
        assertTrue("the Tor dir + wipediag.txt follow the vault files", restAt > filesAt)
        val recordAt = wipe.indexOf("WipeResidueLatch.record(residue)")
        val finishAt = wipe.indexOf("WipeEraseLatch.finish(wipeToken, report)")
        assertTrue("residue recorded, then the key latch finishes", recordAt in 0 until finishAt)
    }

    @Test
    fun g2_theKeyPolicyIgnoresTheResidue() {
        // An unresolved residue never blocks a mint / unlock / set-up: WipeErase.kt
        // knows nothing of it, and the report the key latch gets has no residue in it.
        val wipeErase = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/WipeErase.kt").readText())
        assertFalse(Regex("""\bWipeResidue""").containsMatchIn(wipeErase))   // whole word: postWipeResidue is older and unrelated
        assertTrue(wipe.contains("val report = keys.merge(credentials).merge(files)"))
        assertTrue(controller.contains("fun wipeEraseComplete(): Boolean = !WipeEraseLatch.unresolved"))
        assertTrue(
            controller.contains("fun wipeFullyConfirmed(): Boolean = !WipeEraseLatch.unresolved && WipeResidueLatch.complete"),
        )
        // eraseUnresolved (the set-up block) is still fed by the key erase alone.
        for (line in appState.lines().filter { it.contains("eraseUnresolved = ") }) {
            assertFalse("eraseUnresolved must not read the residue: $line", line.contains("Residue") || line.contains("FullyConfirmed"))
        }
    }

    @Test
    fun g2_noInProcessRetry_setUpAndTorUntouched() {
        val retry = functionBody(appState, "    func retryPendingErase(trigger: String) {", "AppState")
        assertFalse("the key retry triggers do not touch the residue", retry.contains("Residue"))
        for (gone in listOf("retryPendingResidue", "noteTorStarting", "WipeResidueLatch.retire")) {
            assertFalse("`$gone` must not exist (no in-process residue retry)", controller.contains(gone) || appState.contains(gone))
        }
        val gate = functionBody(controller, "    private fun prepareFreshProvision(): Boolean", "IosAppController")
        assertFalse("the set-up gate knows nothing of the residue", gate.contains("Residue"))
    }

    @Test
    fun g2_launchPass_afterTheLaunchWipes_beforeTor() {
        val fn = functionBody(appState, "    private func runLaunchSecurityChecks() {", "AppState")
        val passAt = fn.indexOf("controller.sweepWipeResidueAtLaunch(")
        assertTrue(passAt >= 0)
        assertTrue("after the inactivity wipe decision", fn.indexOf("InactivityWipe.isExpired(") in 0 until passAt)
        assertTrue("before Tor may start", passAt < fn.indexOf("launchSecurityChecksDone = true"))
        assertTrue(passAt < fn.indexOf("startSpeculativeTorIfReady()"))
        val pass = functionBody(controller, "    fun sweepWipeResidueAtLaunch(protectedDataAvailable: Boolean)", "IosAppController")
        assertFalse("the launch pass never deletes the Tor dir (legitimate on an unconfigured install)", pass.contains("TOR_DIR"))
        assertTrue("the launch pass skips keys a new install may write before set-up", pass.contains("WipeResidueKeys.LAUNCH_SWEEP"))
        assertFalse(pass.contains("WIPE_SWEEP"))
        assertTrue("provably empty: the vault-file witness first", pass.indexOf("iosVaultFilesPresence() == false") in 0 until pass.indexOf("credentialPairPresence() == false"))
    }

    @Test
    fun g2_residueFilesWriteNothing() {
        val common = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/WipeResidue.kt").readText())
        for (forbidden in listOf("KeyValueStore", "putString", "NSUserDefaults", "java.io", "writeText", "VaultDatabase")) {
            assertFalse("WipeResidue.kt must not persist anything (`$forbidden`)", common.contains(forbidden))
        }
        val store = stripComments(File(repoRoot(), "shared/src/iosMain/kotlin/com/vg/run/IosWipeResidueStore.kt").readText())
        for (forbidden in listOf("setObject", "setBool", "setValue", "createFileAtPath", "writeToFile", "platformLog")) {
            assertFalse("IosWipeResidueStore must only delete and read back (`$forbidden`)", store.contains(forbidden))
        }
    }

    // -- G3 ------------------------------------------------------------------

    @Test
    fun g3_everyProtectionPassReappliesAndRecords() {
        val db = stripComments(File(repoRoot(), "shared/src/iosMain/kotlin/com/vg/run/IosVaultDatabase.kt").readText())
        val fn = functionBody(db, "internal fun iosProtectVaultDbFiles(dbPath: String): VaultFileProtectionReport", "IosVaultDatabase")
        assertTrue("the checked, re-applying pass", fn.contains("protectFilesChecked(VaultFiles.SIDECAR_SUFFIXES.map"))
        assertTrue("its outcome is queryable", fn.contains("VaultFileProtectionStatus.record(report)"))
        assertFalse("never a throw out of a protection pass", fn.contains("throw ") || fn.contains("error("))
        val suffixes = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/VaultStoreKeys.kt").readText())
        assertTrue(
            "main file + journal + WAL/SHM are all covered",
            suffixes.contains("""val SIDECAR_SUFFIXES: List<String> = listOf("", "-wal", "-shm", "-journal")"""),
        )
        assertTrue(controller.contains("fun vaultFileProtectionState(): Int = VaultFileProtectionStatus.state().code"))
        assertTrue("the wipe forgets the state of the files it deleted", wipe.contains("VaultFileProtectionStatus.reset()"))
    }
}
