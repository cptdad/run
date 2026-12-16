package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Debug mode in a process that started on a LOCKED screen (a push wake): the consent flag
 * is sealed under the device key, which needs an unlocked screen, so the read in
 * `MainActivity.onCreate` (moved there from `RunApplication.onCreate` on 2026-12-10)
 * can come back unreadable and logging stays off. The vault-open
 * re-apply is the one place that turns it on for that process.
 *
 * It used to be skipped when the ViewModel's own flag already said ON — and that flag is
 * read when the ViewModel is created, with the screen unlocked, so it always said ON there.
 * Result (owner phone, 2026-12-10): the menu showed Debug mode ON, nothing was logged or
 * uploaded for the life of the process. SOURCE-LEVEL; comments are stripped first.
 */
class DebugModeReapplySourceTest {
    private val viewModel: String by lazy { SourcePins.stripped(SourcePins.RUN_VIEW_MODEL) }

    @Test
    fun theVaultOpenReapplyRunsWhateverTheViewModelFlagSays() {
        val call = "DebugMode.reapplyPersisted(debugModeStore, cryptoProvider)"
        assertEquals("one re-apply site", 1, viewModel.split(call).size - 1)
        assertTrue(viewModel.contains("if ($call) _debugMode.value = true"))
        assertFalse(
            "the re-apply must not be skipped on the ViewModel's own flag",
            Regex("""_debugMode\.value\s*&&\s*DebugMode\.reapplyPersisted""").containsMatchIn(viewModel),
        )
    }

    @Test
    fun theReapplySitsInTheVaultOpenPath() {
        val policy = functionBody(viewModel, "private fun applySessionPolicy()")
        assertTrue(policy.contains("DebugMode.reapplyPersisted("))
        val opened = functionBody(viewModel, "fun onVaultOpened(openedVault: VaultDatabase)")
        assertTrue("every vault open applies the session policy", opened.contains("applySessionPolicy()"))
    }
}
