package com.vg.run

import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Stage 2, G2: the non-key residue of an iOS wipe (UserDefaults sweep, Tor dir,
 * wipediag.txt) is deleted AND read back, reported as its own item, never blocks a
 * mint / unlock / set-up, and is retried only by the next start's launch pass on a
 * provably empty install.
 */
class WipeResidueTest {

    private class FakeResidueStore(var protectedData: Boolean = true) : WipeResidueStore {
        val scripts = mutableMapOf<WipeResidueItem, () -> EraseResult>()
        val calls = mutableListOf<WipeResidueItem>()
        override fun protectedDataAvailable(): Boolean = protectedData
        override fun erase(item: WipeResidueItem): EraseResult {
            calls += item
            return scripts[item]?.invoke() ?: deleted()
        }
    }

    @BeforeTest fun reset() { WipeEraseLatch.resetForTest(); WipeResidueLatch.resetForTest() }
    @AfterTest fun tearDown() { WipeEraseLatch.resetForTest(); WipeResidueLatch.resetForTest() }

    // -- the eraser ------------------------------------------------------------

    @Test
    fun everyItemAnswersIndependently_completeOnlyWhenNothingIsUnresolved() {
        for (failing in WipeResidueItem.entries) {
            val store = FakeResidueStore()
            store.scripts[failing] = { unresolved() }
            val r = WipeResidueEraser.run(store, WipeResidueEraser.ALL, passes = 1)
            assertEquals(WipeResidueEraser.ALL, store.calls, "$failing: a failure never skips another item")
            assertEquals(setOf(failing), r.unresolved)
            assertFalse(r.complete, "$failing: a wipe with residue left is never 'done'")
        }
        assertTrue(WipeResidueEraser.run(FakeResidueStore(), WipeResidueEraser.ALL).complete)
        assertFalse(WipeResidueReport(emptyMap()).complete, "an empty report proves nothing")
    }

    @Test
    fun aThrowIsUnresolved_retriedUpToTheImmediatePasses_resolvedItemsNotTouchedAgain() {
        val store = FakeResidueStore()
        store.scripts[WipeResidueItem.TOR_DIR] = { throw IllegalStateException("boom") }
        val r = WipeResidueEraser.run(store, WipeResidueEraser.ALL)
        assertEquals(EraseResult.STATUS_EXCEPTION, r.results.getValue(WipeResidueItem.TOR_DIR).status)
        assertEquals(WipeEraser.IMMEDIATE_PASSES, store.calls.count { it == WipeResidueItem.TOR_DIR })
        assertEquals(1, store.calls.count { it == WipeResidueItem.USER_DEFAULTS })
    }

    @Test
    fun whileLocked_theUserDefaultsSweepIsNeverTrusted_aFileDeleteIs_anAbsenceIsNot() {
        val store = FakeResidueStore(protectedData = false)
        store.scripts[WipeResidueItem.DIAG_FILE] = { absent() }
        val r = WipeResidueEraser.run(store, WipeResidueEraser.ALL, passes = 1)
        assertEquals(
            setOf(WipeResidueItem.USER_DEFAULTS, WipeResidueItem.DIAG_FILE), r.unresolved,
            "the lock-gated plist read-back proves nothing; an 'absent' file may be a lie",
        )
    }

    // -- the latch -------------------------------------------------------------

    @Test
    fun latchStates_noneConfirmedNotConfirmed() {
        assertEquals(WipeResidueState.NONE, WipeResidueLatch.state())
        assertTrue(WipeResidueLatch.complete, "no wipe in this process: nothing to report")
        WipeResidueLatch.record(report(WipeResidueItem.TOR_DIR to unresolved()))
        assertEquals(WipeResidueState.NOT_CONFIRMED, WipeResidueLatch.state())
        assertFalse(WipeResidueLatch.complete)
        assertEquals(2, WipeResidueLatch.state().code)
        WipeResidueLatch.record(report(WipeResidueItem.TOR_DIR to deleted()))
        assertEquals(WipeResidueState.CONFIRMED, WipeResidueLatch.state())
    }

    @Test
    fun anUnresolvedResidueNeverBlocksAMintAnUnlockOrASetUp() {
        WipeResidueLatch.record(report(
            WipeResidueItem.USER_DEFAULTS to unresolved(),
            WipeResidueItem.TOR_DIR to unresolved(),
            WipeResidueItem.DIAG_FILE to unresolved(),
        ))
        assertTrue(WipeErasePolicy.mayMintDeviceKey())
        assertTrue(WipeErasePolicy.mayProvision())
        assertTrue(WipeErasePolicy.mayOpenVault())
        assertTrue(WipeErasePolicy.mayReplayJournal())
        assertTrue(FreshProvisionGate.prepare(FakeWipeKeyStore(), false, true, true) {}, "the set-up gate ignores the residue")
    }

    // -- the next-start pass ---------------------------------------------------

    private val launchItems = listOf(WipeResidueItem.USER_DEFAULTS, WipeResidueItem.DIAG_FILE)

    @Test
    fun launchPass_runsOnAProvablyEmptyInstall_andRecordsItsOutcome() {
        val store = FakeResidueStore()
        store.scripts[WipeResidueItem.USER_DEFAULTS] = { absent() }
        store.scripts[WipeResidueItem.DIAG_FILE] = { deleted() }
        assertTrue(WipeResidueEraser.launchPass(store, launchItems) { true })
        assertEquals(launchItems, store.calls, "exactly the requested items, never the Tor dir")
        assertEquals(WipeResidueState.CONFIRMED, WipeResidueLatch.state())
    }

    @Test
    fun launchPass_neverOnAnInstallThatIsNotProvablyEmpty() {
        var asked = 0
        val store = FakeResidueStore()
        assertFalse(WipeResidueEraser.launchPass(store, launchItems) { asked++; false })
        assertEquals(1, asked)
        assertTrue(store.calls.isEmpty(), "a vault (or an ambiguous read) is never touched")
        assertNull(WipeResidueLatch.lastReport())
        assertFalse(WipeResidueEraser.launchPass(store, launchItems) { throw IllegalStateException("read") })
        assertTrue(store.calls.isEmpty(), "a throwing input is 'not empty'")
    }

    @Test
    fun launchPass_neverLocked_neverDuringOrAfterAWipeInThisProcess() {
        var asked = 0
        val locked = FakeResidueStore(protectedData = false)
        assertFalse(WipeResidueEraser.launchPass(locked, launchItems) { asked++; true })
        assertTrue(locked.calls.isEmpty())
        assertEquals(0, asked, "locked: not even the emptiness reads")

        val token = WipeEraseLatch.begin()
        val during = FakeResidueStore()
        assertFalse(WipeResidueEraser.launchPass(during, launchItems) { true })
        assertTrue(during.calls.isEmpty(), "a running wipe owns the outcome")
        WipeEraseLatch.finish(token, WipeEraseReport(mapOf(WipeItem.DEVICE_KEY to EraseResult(EraseOutcome.DELETED, 0))))

        WipeResidueLatch.record(report(WipeResidueItem.USER_DEFAULTS to deleted()))
        val after = FakeResidueStore()
        assertFalse(WipeResidueEraser.launchPass(after, launchItems) { true })
        assertTrue(after.calls.isEmpty(), "the wipe in this process already did it")
    }

    // -- the key sets ----------------------------------------------------------

    @Test
    fun launchSweep_skipsWhatANewInstallMayWriteBeforeSetUp_keepsEveryVaultKey() {
        val all = IosUserDefaultsKeys.all
        assertEquals(all, WipeResidueKeys.WIPE_SWEEP, "the wipe itself sweeps the whole list")
        assertTrue(all.containsAll(WipeResidueKeys.WRITTEN_BEFORE_SETUP))
        assertEquals(all.filterNot { it in WipeResidueKeys.WRITTEN_BEFORE_SETUP }, WipeResidueKeys.LAUNCH_SWEEP)
        for (k in listOf(IosUserDefaultsKeys.EULA_ACCEPTED, IosUserDefaultsKeys.RUNESTONE_THEME, IosUserDefaultsKeys.PLAIN_MODE)) {
            assertFalse(k in WipeResidueKeys.LAUNCH_SWEEP, "$k may be the new install's own choice")
        }
        for (k in listOf(
            VaultStoreKeys.CREDENTIAL_VERIFIER, VaultStoreKeys.WRAPPED_DBKEY, VaultStoreKeys.RECOVERY_BLOB,
            IosUserDefaultsKeys.CRYPTO_PROVIDER, IosUserDefaultsKeys.NOTIF_LEVEL, IosUserDefaultsKeys.INACTIVITY_MTIME_PROBE,
        )) assertTrue(k in WipeResidueKeys.LAUNCH_SWEEP, "$k exists only after a set-up")
    }

    @Test
    fun summary_carriesClassNamesAndNumbersOnly() {
        val s = report(WipeResidueItem.TOR_DIR to EraseResult.unresolved(EraseResult.STATUS_DIR_UNRESOLVED)).summary()
        assertEquals("TOR_DIR=UNRESOLVED(-4)", s)
    }

    private companion object {
        fun deleted() = EraseResult(EraseOutcome.DELETED, 0)
        fun absent() = EraseResult(EraseOutcome.ALREADY_ABSENT, 0)
        fun unresolved() = EraseResult.unresolved(EraseResult.STATUS_STILL_PRESENT)
        fun report(vararg r: Pair<WipeResidueItem, EraseResult>) = WipeResidueReport(mapOf(*r))
    }
}
