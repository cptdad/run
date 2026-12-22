package com.vg.run

import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Debug mode does not exist on the Maximum level (owner 2026-12-20): the rule per level
 * read, and what holding the consent to it does to the stored flag and to logging.
 */
class DebugModeLevelTest {

    private class Store : DebugModeStore {
        val values = mutableMapOf<String, String>()
        var writes = 0
        /** The store will neither forget nor overwrite (what a revocation needs). */
        var refusesWrites = false
        override fun get(key: String): String? = values[key]
        override fun putSync(key: String, value: String) {
            writes++
            if (refusesWrites) throw KeyUnavailableException("store refuses")
            values[key] = value
        }
        override fun remove(key: String): Boolean {
            writes++
            if (refusesWrites) return false
            values.remove(key)
            return true
        }
    }

    private val cipher = FakeDeviceKeyCipher()
    private var savedLogging = false

    private fun storeWithConsent() = Store().also {
        it.values[DebugMode.KEY] = SealedPref.seal(cipher, DebugMode.SLOT, "1")
    }

    @BeforeTest
    fun setUp() {
        savedLogging = LoggingState.enabled
        DebugMode.clearRevocationOwedForTest()
    }

    @AfterTest
    fun tearDown() {
        LoggingState.enabled = savedLogging
        LogBuffer.clear()
        DebugMode.clearRevocationOwedForTest()
    }

    @Test
    fun theRule_perLevelRead() {
        assertEquals(DebugModeLevelRule.FORBIDDEN, DebugModePolicy.rule(ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM)))
        ProtectionLevel.entries.filter { it != ProtectionLevel.MAXIMUM }.forEach {
            assertEquals(DebugModeLevelRule.ALLOWED, DebugModePolicy.rule(ProtectionLevelRead.Present(it)), it.name)
        }
        assertEquals(DebugModeLevelRule.ALLOWED, DebugModePolicy.rule(ProtectionLevelRead.Absent))
        assertEquals(DebugModeLevelRule.FORBIDDEN, DebugModePolicy.rule(ProtectionLevelRead.Damaged))
        assertEquals(DebugModeLevelRule.UNKNOWN, DebugModePolicy.rule(ProtectionLevelRead.Unreadable))
    }

    @Test
    fun onlyAnAllowedRead_offersIt() {
        assertFalse(DebugModePolicy.available(ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM)))
        assertFalse(DebugModePolicy.available(ProtectionLevelRead.Damaged))
        assertFalse(DebugModePolicy.available(ProtectionLevelRead.Unreadable))
        assertTrue(DebugModePolicy.available(ProtectionLevelRead.Absent))
        assertTrue(DebugModePolicy.available(ProtectionLevelRead.Present(ProtectionLevel.CASUAL)))
    }

    @Test
    fun onMaximum_aConsentKeptFromALowerLevel_isRevoked() {
        val store = storeWithConsent()
        LoggingState.enabled = true
        assertTrue(DebugMode.isEnabledIn(store, cipher))

        val rule = DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM))

        assertEquals(DebugModeLevelRule.FORBIDDEN, rule)
        assertFalse(DebugMode.isEnabledIn(store, cipher), "the stored consent is gone")
        assertEquals(isDebugBuild, LoggingState.enabled, "logging is back to what the build itself sets")
        // Lowering the level later does not bring it back.
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.CASUAL)))
        assertFalse(DebugMode.reapplyPersistedIn(store, cipher))
    }

    @Test
    fun onMaximum_withNothingToRevoke_nothingIsWritten() {
        val store = Store()
        LoggingState.enabled = isDebugBuild
        LogBuffer.clear()
        val before = LoggingState.enabled

        assertEquals(DebugModeLevelRule.FORBIDDEN, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM)))

        assertEquals(0, store.writes, "no store write when no consent is stored")
        assertEquals(before, LoggingState.enabled)
    }

    @Test
    fun onALowerLevel_theConsentStays() {
        val store = storeWithConsent()
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.PRIVATE)))
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Absent))
        assertEquals(0, store.writes)
        assertTrue(DebugMode.isEnabledIn(store, cipher))
    }

    @Test
    fun aLevelThatCannotBeRead_revokesNothing() {
        val store = storeWithConsent()
        assertEquals(DebugModeLevelRule.UNKNOWN, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Unreadable))
        assertEquals(0, store.writes)
        assertTrue(DebugMode.isEnabledIn(store, cipher))
    }

    @Test
    fun aDamagedLevel_revokes() {
        val store = storeWithConsent()
        assertEquals(DebugModeLevelRule.FORBIDDEN, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Damaged))
        assertFalse(DebugMode.isEnabledIn(store, cipher))
    }
    // -- A revocation the store refused is owed, also after the level was lowered --------

    @Test
    fun aRevocationTheStoreRefused_isNotUndoneByLoweringTheLevel() {
        val store = storeWithConsent()
        store.refusesWrites = true
        LoggingState.enabled = true
        val maximum = ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM)
        val lower = ProtectionLevelRead.Present(ProtectionLevel.CASUAL)

        assertEquals(DebugModeLevelRule.FORBIDDEN, DebugMode.enforceLevelIn(store, cipher, maximum))
        assertTrue(DebugMode.storedOn(store, cipher), "the store kept the consent")
        assertFalse(DebugMode.isEnabledIn(store, cipher), "which is no consent any more: the switch and the reports read off")
        assertEquals(isDebugBuild, LoggingState.enabled, "logging stopped all the same")

        // The level is lowered while the store still refuses: nothing re-applies the consent.
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, lower))
        assertFalse(DebugMode.reapplyPersistedIn(store, cipher), "a consent whose revocation is owed is not re-applied")
        assertEquals(DebugMode.PERSISTED_OFF, DebugMode.reapplyPersistedTriStateIn(store, cipher))
        assertEquals(isDebugBuild, LoggingState.enabled)

        assertFalse(DebugMode.isEnabledIn(store, cipher))

        // The store works again: the next check writes the revocation, on the lower level too.
        store.refusesWrites = false
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, lower))
        assertFalse(DebugMode.storedOn(store, cipher), "the owed revocation is written")
        assertFalse(DebugMode.reapplyPersistedIn(store, cipher))
    }

    @Test
    fun aFreshConsentOnAnAllowedLevel_clearsWhatWasOwed() {
        val store = storeWithConsent()
        store.refusesWrites = true
        DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM))
        store.refusesWrites = false

        assertTrue(DebugMode.setEnabledIn(store, cipher, true), "the user switches it on where it is allowed")
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.CASUAL)))
        assertTrue(DebugMode.isEnabledIn(store, cipher), "that consent stays")
        assertTrue(DebugMode.reapplyPersistedIn(store, cipher))
    }

    @Test
    fun aLevelThatCannotBeRead_stopsLoggingInAReleaseBuild_untilAReadAllowsIt() {
        val store = storeWithConsent()
        LoggingState.enabled = true

        assertEquals(DebugModeLevelRule.UNKNOWN, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Unreadable))

        assertEquals(isDebugBuild, LoggingState.enabled, "a release build does not log on a consent it cannot hold to a level")
        assertTrue(DebugMode.isEnabledIn(store, cipher), "nothing revoked")
        // The next read that allows it switches it back on.
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.CASUAL)))
        assertTrue(DebugMode.reapplyPersistedIn(store, cipher))
        assertTrue(LoggingState.enabled)
    }
    @Test
    fun anOwedRevocation_isTriedAgainAlsoWhileTheLevelCannotBeRead() {
        val store = storeWithConsent()
        store.refusesWrites = true
        DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM))
        store.refusesWrites = false

        assertEquals(DebugModeLevelRule.UNKNOWN, DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Unreadable))

        assertFalse(DebugMode.storedOn(store, cipher), "written without waiting for a readable level")
    }

    @Test
    fun aLevelThatCannotBeRead_createsNoRevocationOfItsOwn() {
        val store = storeWithConsent()
        store.refusesWrites = true
        DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Unreadable)
        store.refusesWrites = false
        DebugMode.enforceLevelIn(store, cipher, ProtectionLevelRead.Unreadable)
        assertTrue(DebugMode.storedOn(store, cipher))
        assertTrue(DebugMode.isEnabledIn(store, cipher))
    }
    @Test
    fun aSwitchOffByTheUserThatTheStoreRefused_isNotUndoneByALaterLevelCheck() {
        val store = storeWithConsent()
        LoggingState.enabled = true
        store.refusesWrites = true
        val lower = ProtectionLevelRead.Present(ProtectionLevel.CASUAL)

        assertTrue(DebugMode.setEnabledIn(store, cipher, false), "the store still holds the consent")
        assertEquals(isDebugBuild, LoggingState.enabled)

        // Settings are opened again: the level allows Debug mode, the store still refuses.
        assertEquals(DebugModeLevelRule.ALLOWED, DebugMode.enforceLevelIn(store, cipher, lower))
        assertFalse(DebugMode.reapplyPersistedIn(store, cipher), "the switch-off is not undone")
        assertEquals(isDebugBuild, LoggingState.enabled)

        assertTrue(DebugMode.isRevocationOwed)
        store.refusesWrites = false
        DebugMode.enforceLevelIn(store, cipher, lower)
        assertFalse(DebugMode.storedOn(store, cipher), "written at the next check")
        assertFalse(DebugMode.isRevocationOwed, "owed before the check and not after: the caller's copy goes off")
    }
}
