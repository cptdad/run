package com.vg.run

import android.content.Context
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

/**
 * V-03 on a real key store: an install from before 2026-05-23 (legacy alias WITHOUT
 * the unlocked-device flag, keyset in the legacy entry) keeps every blob readable
 * through the migration, ends on the current alias only, and a fresh install never
 * touches the legacy names. The step order and the crash cases are pinned off-device
 * by MasterKeyMigrationPolicyTest.
 *
 * Needs an UNLOCKED device with a lock screen set (the current master key is
 * unlocked-device-required). Synthetic data only.
 */
@RunWith(AndroidJUnit4::class)
class MasterKeyMigrationTest {

    private lateinit var context: Context
    private val ad = "v03-migration-test".toByteArray()

    private fun ks(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private fun prefs() = context.getSharedPreferences(CryptoManager.PREF_FILE_NAME, Context.MODE_PRIVATE)

    @Before
    fun setUp() {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        ProcessWipeLatch.resetForTest()
        // A wipe test earlier in this process may have left an erase pending (RAM).
        WipeRoutine.retryPendingErase(context) {}
        CryptoManager.eraseMasterKey(context)
    }

    @After
    fun tearDown() {
        CryptoManager.eraseMasterKey(context)
    }

    @Test
    fun legacyInstall_migratesTheSameKeyset_andDropsTheLegacyAliasAndEntry() {
        assertTrue("debug build: the fixture must install", CryptoManager.installLegacyKeysetForTest(context))
        val secret = "synthetic-vault-material".toByteArray()
        val sealedBefore = CryptoProvider(context).encrypt(secret, ad)
        assertTrue(ks().containsAlias(CryptoManager.LEGACY_MASTER_KEY_ALIAS))
        assertFalse("loading a legacy install creates no current slot", prefs().contains(CryptoManager.CURRENT_KEYSET_ENTRY))

        assertEquals(MasterKeyMigrationOutcome.DONE, CryptoManager.migrateLegacyMasterKey(context) { true })

        assertFalse(ks().containsAlias(CryptoManager.LEGACY_MASTER_KEY_ALIAS))
        assertFalse(prefs().contains(CryptoManager.LEGACY_KEYSET_ENTRY))
        assertTrue(ks().containsAlias(CryptoManager.CURRENT_MASTER_KEY_ALIAS))
        assertTrue(prefs().contains(CryptoManager.CURRENT_KEYSET_ENTRY))
        assertTrue("a blob sealed before the migration still opens", CryptoProvider(context).decrypt(sealedBefore, ad).contentEquals(secret))
        // Idempotent once done.
        assertEquals(MasterKeyMigrationOutcome.DONE, CryptoManager.migrateLegacyMasterKey(context) { true })
    }

    @Test
    fun closedGate_leavesTheLegacyInstallUntouched() {
        assertTrue(CryptoManager.installLegacyKeysetForTest(context))
        assertEquals(MasterKeyMigrationOutcome.SKIPPED, CryptoManager.migrateLegacyMasterKey(context) { false })
        assertTrue(ks().containsAlias(CryptoManager.LEGACY_MASTER_KEY_ALIAS))
        assertTrue(prefs().contains(CryptoManager.LEGACY_KEYSET_ENTRY))
        assertFalse(ks().containsAlias(CryptoManager.CURRENT_MASTER_KEY_ALIAS))
    }

    @Test
    fun freshInstall_goesStraightToTheCurrentSlot() {
        val sealed = CryptoProvider(context).encrypt("x".toByteArray(), ad)
        assertTrue(ks().containsAlias(CryptoManager.CURRENT_MASTER_KEY_ALIAS))
        assertTrue(prefs().contains(CryptoManager.CURRENT_KEYSET_ENTRY))
        assertFalse(ks().containsAlias(CryptoManager.LEGACY_MASTER_KEY_ALIAS))
        assertFalse(prefs().contains(CryptoManager.LEGACY_KEYSET_ENTRY))
        assertTrue(CryptoProvider(context).decrypt(sealed, ad).contentEquals("x".toByteArray()))
    }

    @Test
    fun theDeviceKeyErase_coversBothSlots() {
        assertTrue(CryptoManager.installLegacyKeysetForTest(context))
        // Half-migrated on purpose: the gate closes right before the legacy entry's
        // removal (asked before: the start, load, mint, write, verify, remove), so both
        // aliases and both entries exist — the crash window the erase must cover.
        var asked = 0
        val outcome = CryptoManager.migrateLegacyMasterKey(context) { ++asked < 6 }
        assertEquals(MasterKeyMigrationOutcome.DEFERRED, outcome)
        assertTrue(ks().containsAlias(CryptoManager.LEGACY_MASTER_KEY_ALIAS))
        assertTrue(ks().containsAlias(CryptoManager.CURRENT_MASTER_KEY_ALIAS))
        assertTrue(prefs().contains(CryptoManager.LEGACY_KEYSET_ENTRY))
        assertTrue(prefs().contains(CryptoManager.CURRENT_KEYSET_ENTRY))
        val result = CryptoManager.eraseMasterKeyChecked(context)
        assertTrue(result.outcome != EraseOutcome.UNRESOLVED)
        assertFalse(ks().containsAlias(CryptoManager.LEGACY_MASTER_KEY_ALIAS))
        assertFalse(ks().containsAlias(CryptoManager.CURRENT_MASTER_KEY_ALIAS))
        assertFalse(prefs().contains(CryptoManager.LEGACY_KEYSET_ENTRY))
        assertFalse(prefs().contains(CryptoManager.CURRENT_KEYSET_ENTRY))
    }

    @Test
    fun theDeviceKeyErase_strikesWhileAMigrationHoldsTheLock_andRemovesWhatItWroteAfterwards() {
        assertTrue(CryptoManager.installLegacyKeysetForTest(context))
        val midway = CountDownLatch(1)
        val resume = CountDownLatch(1)
        var asked = 0
        // Held right before "write current" (the 4th question): the gate runs under the
        // key lock, so the erase below meets a lock that is not released.
        val migration = thread {
            CryptoManager.migrateLegacyMasterKey(context) {
                if (++asked == 4) { midway.countDown(); resume.await(30, TimeUnit.SECONDS) }
                true
            }
        }
        assertTrue(midway.await(30, TimeUnit.SECONDS))
        var result: EraseResult? = null
        val erase = thread { result = CryptoManager.eraseMasterKeyChecked(context) }
        fun anyAlias() = ks().containsAlias(CryptoManager.LEGACY_MASTER_KEY_ALIAS) ||
            ks().containsAlias(CryptoManager.CURRENT_MASTER_KEY_ALIAS)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        while (anyAlias() && System.nanoTime() < deadline) Thread.sleep(20)
        assertFalse("both keys are gone while the migration still holds the lock", anyAlias())
        assertTrue("no verdict before the lock is free", erase.isAlive)
        resume.countDown()
        migration.join(30_000)
        erase.join(30_000)
        assertEquals(EraseOutcome.DELETED, result?.outcome)
        assertFalse(anyAlias())
        assertFalse(prefs().contains(CryptoManager.LEGACY_KEYSET_ENTRY))
        assertFalse(prefs().contains(CryptoManager.CURRENT_KEYSET_ENTRY))
    }
}
