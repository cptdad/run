package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * V-03 — WHERE the legacy master-key migration may run and what the erase and the
 * loads do with the two slots. The step order is pinned by MasterKeyMigrationPolicyTest
 * (shared androidUnitTest); this guard pins what a unit test cannot see.
 */
class MasterKeyMigrationWiringSourceTest {

    private val crypto: String by lazy {
        stripComments(File(repoRoot(), "shared/src/androidMain/kotlin/com/vg/run/CryptoManager.kt").readText())
    }

    private fun appSources(): List<File> = listOf(
        "androidApp/src/main", "androidApp/src/google", "androidApp/src/foss",
        "androidApp/src/debug", "androidApp/src/release",
    ).map { File(repoRoot(), it) }.filter { it.isDirectory }
        .flatMap { root -> root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList() }

    @Test
    fun theMigration_hasOneCaller_aRealUnlockInTheForegroundSession() {
        val callers = appSources().filter { stripComments(it.readText()).contains("CryptoManager.migrateLegacyMasterKey(") }
            .map { it.name }
        assertEquals("never from a receiver, a service or any system-started component", listOf("RunViewModel.kt"), callers)
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        assertEquals(1, Regex("""CryptoManager\.migrateLegacyMasterKey\(""").findAll(vm).count())
        val body = functionBody(vm, "private fun recordUnlockBookkeeping(openedVault: VaultDatabase)", "RunViewModel")
        val call = body.indexOf("CryptoManager.migrateLegacyMasterKey(getApplication()) { sessionStillCurrent(keyMigrationEpoch) }")
        assertTrue("called from the unlock bookkeeping, gated on this session", call >= 0)
        assertTrue("off Main, bound to the session", body.lastIndexOf("launchInSession {", call) >= 0)
    }

    @Test
    fun theGate_isReAskedBeforeEveryStep_andCoversLockAndWipe() {
        // Expression body: from the declaration to the next blank line.
        val gateAt = crypto.indexOf("private fun migrationGate(")
        assertTrue(gateAt >= 0)
        val gate = crypto.substring(gateAt, crypto.indexOf("\n\n", gateAt))
        for (term in listOf(
            "stillInForeground()",
            "!ProcessWipeLatch.wipedThisProcess",
            "WipeErasePolicy.mayMintDeviceKey()",
            "isDeviceLocked == false",
        )) {
            assertTrue("the migration gate must check `$term`", gate.contains(term))
        }
        val entry = functionBody(crypto, "fun migrateLegacyMasterKey(context: Context, stillInForeground: () -> Boolean)", "CryptoManager")
        assertTrue("the whole run holds the key lock (no load or erase interleaves)", entry.contains("synchronized(keyLock)"))
        val policy = stripComments(File(repoRoot(), "shared/src/androidMain/kotlin/com/vg/run/MasterKeyMigration.kt").readText())
        val run = functionBody(policy, "fun run(steps: Steps): MasterKeyMigrationOutcome", "MasterKeyMigrationPolicy")
        for (step in listOf("loadLegacyKeyset()", "mintCurrentAlias()", "writeCurrentKeyset()", "verifyCurrentKeyset()", "removeLegacyKeyset()")) {
            assertTrue("`$step` must be preceded by the gate", run.contains("if (!gate(steps) || attempt { steps.$step }"))
        }
    }

    @Test
    fun theErase_coversBothAliasesAndBothEntries_firstWithoutTheLock_thenUnderIt() {
        val eraseAt = crypto.indexOf("private fun eraseMasterKeyBothHalves(context: Context)")
        assertTrue(eraseAt >= 0)
        val erase = crypto.substring(eraseAt, crypto.indexOf("private fun deleteAliasChecked(", eraseAt))
        val unlocked = erase.indexOf("val (firstAlias, _) = eraseStrike(context)")
        val locked = erase.indexOf("synchronized(keyLock) { eraseStrike(context) }")
        assertTrue("an emergency erase never waits for a migration step before its first strike", unlocked in 0 until locked)
        assertTrue(erase.contains("deleteAliasChecked(LEGACY_MASTER_KEY_ALIAS)"))
        assertTrue(erase.contains("deleteAliasChecked(CURRENT_MASTER_KEY_ALIAS)"))
        assertTrue(erase.contains("MasterKeyMigrationPolicy.combineAliasOutcomes(legacyAlias, currentAlias)"))
        assertTrue(erase.contains("listOf(LEGACY_KEYSET_ENTRY, CURRENT_KEYSET_ENTRY)"))
        assertTrue("both halves still feed the checked DEVICE_KEY item", crypto.contains("EraseResult(eraseMasterKeyBothHalves(context).first, EraseResult.STATUS_NONE)"))
    }

    @Test
    fun aFailedRemovalOfTheLegacyEntry_putsItBackInTheProcessWideMap() {
        val remove = functionBody(crypto, "override fun removeLegacyKeyset(): Boolean", "CryptoManager")
        val failed = remove.indexOf("if (!prefs.edit().remove(LEGACY_KEYSET_ENTRY).commit()) {")
        val back = remove.indexOf("prefs.edit().putString(LEGACY_KEYSET_ENTRY, wrapped).commit()")
        assertTrue(failed >= 0 && back > failed && remove.indexOf("return false") > back)
    }

    @Test
    fun aKeyIsGeneratedOnlyWhereNothingDependsOnIt() {
        // Every generateMasterKey( call site, besides its declaration.
        val sites = Regex("""generateMasterKey\(ks, """).findAll(crypto).count()
        assertEquals("the mint, the load's alias-less repair and the migration's fresh current alias", 3, sites)
        val load = functionBody(crypto, "private fun loadKeysetHandle(context: Context): KeysetHandle", "CryptoManager")
        val mint = load.substring(load.indexOf("MasterKeyLoadPlan.MINT_CURRENT ->"))
        assertTrue("the mint is refused while an erase is unresolved",
            mint.indexOf("WipeErasePolicy.mayMintDeviceKey()") in 0 until mint.indexOf("generateMasterKey("))
        val slot = functionBody(crypto, "private fun loadSlot(context: Context, slot: Slot): KeysetHandle", "CryptoManager")
        val gen = slot.indexOf("generateMasterKey(")
        assertTrue("a wrapped entry with no visible alias defers", slot.indexOf("MasterKeyMigrationPolicy.mayGenerateAlias(") in 0 until gen)
        assertTrue(slot.indexOf("throw KeyUnavailableException(\"device key not visible\")") in 0 until gen)
        assertTrue(slot.indexOf("WipeErasePolicy.mayMintDeviceKey()") in 0 until gen)
        assertFalse("no unconditional create-if-absent on every load any more", crypto.contains("ensureMasterKey("))
    }
}
