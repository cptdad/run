package com.vg.run

import com.google.crypto.tink.Aead
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.aead.AeadConfig
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * V-03 — the legacy master-key migration (MasterKeyMigration.kt), pinned off-device.
 *
 * The steps run against a MODEL of the key store and the prefs file: aliases are
 * numbered key identities, an entry is "keyset K wrapped by key n". After a failure at
 * EVERY step (a throw before its effect, a throw after it — i.e. a crash right after
 * the write landed —, a `false` answer, the gate closing in front of it) the test
 * checks what CryptoManager's load would do with what is left: it must load, and load
 * the SAME keyset; the legacy alias may never be gone while the legacy entry is still
 * there; and a later clean run must finish the job.
 */
class MasterKeyMigrationPolicyTest {

    // ------------------------------------------------------------------ the model

    private data class Wrapped(val byKey: Int, val keyset: String)

    private class Disk {
        var nextKey = 100
        var legacyAlias: Int? = 1
        var currentAlias: Int? = null
        var legacyEntry: Wrapped? = Wrapped(1, KEYSET)
        var currentEntry: Wrapped? = null

        /**
         * What CryptoManager.loadKeysetHandle would load: the plan, the legacy load
         * falling back to the current entry, never a mint while an entry exists.
         * Null = nothing loadable (a brick).
         */
        fun load(): String? {
            fun open(e: Wrapped?, alias: Int?): String? = if (e != null && alias != null && e.byKey == alias) e.keyset else null
            return when (MasterKeyMigrationPolicy.loadPlan(legacyEntry != null, currentEntry != null)) {
                MasterKeyLoadPlan.LOAD_LEGACY -> open(legacyEntry, legacyAlias)
                    ?: if (MasterKeyMigrationPolicy.fallbackAfterLegacyFailure(currentEntry != null)) open(currentEntry, currentAlias) else null
                MasterKeyLoadPlan.LOAD_CURRENT -> open(currentEntry, currentAlias)
                MasterKeyLoadPlan.MINT_CURRENT -> null
            }
        }
    }

    private enum class Fault { THROW_BEFORE, THROW_AFTER, ANSWER_FALSE, GATE_CLOSED }

    private class Steps(val disk: Disk, val faultAt: String? = null, val fault: Fault? = null) : MasterKeyMigrationPolicy.Steps {
        val called = mutableListOf<String>()
        private var source: String? = null
        var gateOpen = true

        private inline fun <T> step(name: String, effect: () -> T, falseValue: T? = null): T {
            called += name
            if (name == faultAt && fault == Fault.THROW_BEFORE) throw IllegalStateException("injected")
            val r = effect()
            if (name == faultAt && fault == Fault.THROW_AFTER) throw IllegalStateException("injected")
            if (name == faultAt && fault == Fault.ANSWER_FALSE && falseValue != null) return falseValue
            return r
        }

        override fun mayProceed(): Boolean {
            // The gate closes right in front of the faulted step.
            if (fault == Fault.GATE_CLOSED && called.lastOrNull() == previousOf(faultAt)) gateOpen = false
            return gateOpen
        }
        override fun legacyKeysetPresent() = step("legacyPresent", { disk.legacyEntry != null })
        override fun currentKeysetPresent() = step("currentPresent", { disk.currentEntry != null })
        override fun loadLegacyKeyset() = step("load", {
            val e = disk.legacyEntry ?: throw IllegalStateException("no entry")
            check(e.byKey == disk.legacyAlias) { "legacy key gone" }
            source = e.keyset
        })
        override fun mintCurrentAlias() = step("mint", { disk.currentAlias = disk.nextKey++ })
        override fun writeCurrentKeyset() = step("write", { disk.currentEntry = Wrapped(checkNotNull(disk.currentAlias), checkNotNull(source)) })
        override fun verifyCurrentKeyset() = step("verify", {
            val e = disk.currentEntry
            e != null && e.byKey == disk.currentAlias && e.keyset == source
        }, falseValue = false)
        override fun removeLegacyKeyset() = step("removeLegacy", { disk.legacyEntry = null; true }, falseValue = false)
        override fun deleteLegacyAlias() = step("deleteAlias", { disk.legacyAlias = null; true }, falseValue = false)

        private fun previousOf(name: String?): String? {
            val order = listOf("legacyPresent", "load", "mint", "write", "verify", "removeLegacy", "deleteAlias")
            val i = order.indexOf(name)
            return if (i <= 0) null else order[i - 1]
        }
    }

    private fun assertInvariants(disk: Disk, label: String) {
        assertEquals(KEYSET, disk.load(), "$label: the same keyset must still load")
        assertFalse(
            disk.legacyAlias == null && disk.legacyEntry != null,
            "$label: the legacy alias must never be gone while the legacy entry still stands",
        )
    }

    // ------------------------------------------------------------------ the decisions

    @Test
    fun loadPlan_legacyEntryIsTheSourceUntilRemoved() {
        assertEquals(MasterKeyLoadPlan.LOAD_LEGACY, MasterKeyMigrationPolicy.loadPlan(true, false))
        assertEquals(MasterKeyLoadPlan.LOAD_LEGACY, MasterKeyMigrationPolicy.loadPlan(true, true), "an unverified copy never wins")
        assertEquals(MasterKeyLoadPlan.LOAD_CURRENT, MasterKeyMigrationPolicy.loadPlan(false, true))
        assertEquals(MasterKeyLoadPlan.MINT_CURRENT, MasterKeyMigrationPolicy.loadPlan(false, false), "a fresh install goes straight to v2")
        assertTrue(MasterKeyMigrationPolicy.fallbackAfterLegacyFailure(true))
        assertFalse(MasterKeyMigrationPolicy.fallbackAfterLegacyFailure(false), "a failed legacy load never mints")
    }

    @Test
    fun anAliasIsGeneratedOnlyWhenNothingOnDiskIsWrappedByIt() {
        assertTrue(MasterKeyMigrationPolicy.mayGenerateAlias(entryPresent = false, entryIsCleartext = false))
        assertTrue(MasterKeyMigrationPolicy.mayGenerateAlias(entryPresent = true, entryIsCleartext = true), "the cleartext repair")
        assertFalse(
            MasterKeyMigrationPolicy.mayGenerateAlias(entryPresent = true, entryIsCleartext = false),
            "a WRAPPED entry whose alias looks absent is a defer, never a new key over it",
        )
    }

    @Test
    fun wipeVerdict_coversBothAliases_unresolvedWhileEitherMayLive() {
        val o = EraseOutcome.entries
        for (a in o) for (b in o) {
            val v = MasterKeyMigrationPolicy.combineAliasOutcomes(a, b)
            when {
                a == EraseOutcome.UNRESOLVED || b == EraseOutcome.UNRESOLVED -> assertEquals(EraseOutcome.UNRESOLVED, v, "$a/$b")
                a == EraseOutcome.DELETED || b == EraseOutcome.DELETED -> assertEquals(EraseOutcome.DELETED, v, "$a/$b")
                else -> assertEquals(EraseOutcome.ALREADY_ABSENT, v, "$a/$b")
            }
        }
    }

    // ------------------------------------------------------------------ the step order

    @Test
    fun cleanRun_movesTheSameKeysetAndDeletesTheLegacyAliasLast() {
        val disk = Disk()
        val steps = Steps(disk)
        assertEquals(MasterKeyMigrationOutcome.DONE, MasterKeyMigrationPolicy.run(steps))
        assertEquals(listOf("legacyPresent", "load", "mint", "write", "verify", "removeLegacy", "deleteAlias"), steps.called)
        assertNull(disk.legacyEntry)
        assertNull(disk.legacyAlias)
        assertEquals(KEYSET, disk.load())
    }

    @Test
    fun aFailureAfterEveryStep_leavesALoadableKeyset_andALaterRunFinishes() {
        val faultable = listOf("legacyPresent", "load", "mint", "write", "verify", "removeLegacy", "deleteAlias")
        // A `false` answer only exists for the three proof steps.
        val answers = setOf("verify", "removeLegacy", "deleteAlias")
        var cases = 0
        for (at in faultable) for (fault in Fault.entries) {
            if (fault == Fault.ANSWER_FALSE && at !in answers) continue
            cases++
            val label = "$fault at $at"
            val disk = Disk()
            val outcome = MasterKeyMigrationPolicy.run(Steps(disk, at, fault))
            assertInvariants(disk, label)
            if (at != "deleteAlias") {
                // Nothing may be lost before the legacy entry is gone over a proven copy.
                val expected = if (at == "legacyPresent" && fault == Fault.GATE_CLOSED) {
                    MasterKeyMigrationOutcome.SKIPPED
                } else {
                    MasterKeyMigrationOutcome.DEFERRED
                }
                assertEquals(expected, outcome, label)
                if (disk.legacyEntry == null) {
                    // The removal landed but was not proven (crash right after it, or a
                    // read-back that did not confirm it): the verified copy carries on.
                    assertTrue(
                        at == "removeLegacy" && (fault == Fault.THROW_AFTER || fault == Fault.ANSWER_FALSE),
                        "$label: only the removal step itself may leave the legacy entry gone",
                    )
                    assertEquals(Wrapped(checkNotNull(disk.currentAlias), KEYSET), disk.currentEntry, label)
                } else {
                    assertEquals(1, disk.legacyAlias, "$label: the legacy alias is untouched")
                }
            } else {
                assertEquals(MasterKeyMigrationOutcome.ALIAS_PENDING, outcome, label)
                assertNull(disk.legacyEntry, label)
            }
            // The next unlock's run, with nothing failing, finishes it.
            assertEquals(MasterKeyMigrationOutcome.DONE, MasterKeyMigrationPolicy.run(Steps(disk)), "$label: retry")
            assertNull(disk.legacyEntry, "$label: retry")
            assertNull(disk.legacyAlias, "$label: retry")
            assertEquals(KEYSET, disk.load(), "$label: retry")
        }
        assertEquals(7 * 3 + 3, cases, "every step × every applicable fault ran")
    }

    @Test
    fun aCopyThatDoesNotProveTheSameKeyset_neverRemovesTheLegacyEntry() {
        val disk = Disk()
        val steps = object : MasterKeyMigrationPolicy.Steps by Steps(disk) {
            override fun writeCurrentKeyset() { disk.currentEntry = Wrapped(checkNotNull(disk.currentAlias), "SOME-OTHER-KEYSET") }
            override fun verifyCurrentKeyset() = disk.currentEntry?.keyset == KEYSET
        }
        assertEquals(MasterKeyMigrationOutcome.DEFERRED, MasterKeyMigrationPolicy.run(steps))
        assertNotNull(disk.legacyEntry)
        assertEquals(1, disk.legacyAlias)
        assertEquals(KEYSET, disk.load(), "the legacy entry stays the source over a wrong copy")
    }

    @Test
    fun closedGate_touchesNothing() {
        val disk = Disk()
        val steps = Steps(disk).apply { gateOpen = false }
        assertEquals(MasterKeyMigrationOutcome.SKIPPED, MasterKeyMigrationPolicy.run(steps))
        assertEquals(emptyList(), steps.called)
        assertEquals(Wrapped(1, KEYSET), disk.legacyEntry)
        assertNull(disk.currentAlias)
    }

    @Test
    fun alreadyMigrated_onlyRetriesTheLegacyAlias() {
        val disk = Disk().apply { legacyEntry = null; currentAlias = 7; currentEntry = Wrapped(7, KEYSET) }
        val steps = Steps(disk)
        assertEquals(MasterKeyMigrationOutcome.DONE, MasterKeyMigrationPolicy.run(steps))
        assertEquals(listOf("legacyPresent", "currentPresent", "deleteAlias"), steps.called)
        assertEquals(7, disk.currentAlias, "the current key is never re-minted once the legacy entry is gone")
        assertNull(disk.legacyAlias)
    }

    @Test
    fun noEntryAtAll_leavesTheLegacyAliasAlone() {
        val disk = Disk().apply { legacyEntry = null }
        val steps = Steps(disk)
        assertEquals(MasterKeyMigrationOutcome.NOTHING_TO_DO, MasterKeyMigrationPolicy.run(steps))
        assertEquals(1, disk.legacyAlias)
    }

    @Test
    fun anUnreadablePrefsFile_isADefer_neverAbsent() {
        val disk = Disk()
        val steps = object : MasterKeyMigrationPolicy.Steps by Steps(disk) {
            override fun legacyKeysetPresent(): Boolean = throw IllegalStateException("prefs unreadable")
        }
        assertEquals(MasterKeyMigrationOutcome.DEFERRED, MasterKeyMigrationPolicy.run(steps))
        assertEquals(1, disk.legacyAlias, "an unreadable entry must never let the legacy alias be deleted")
        assertNotNull(disk.legacyEntry)
    }

    // ------------------------------------------------------------------ the sameness proof (real Tink)

    @BeforeTest
    fun registerTink() {
        AeadConfig.register()
    }

    @Test
    fun keysetSameness_acceptsTheSameKeyset_rejectsAnother() {
        val a = KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM"))
        val b = KeysetHandle.generateNew(KeyTemplates.get("AES256_GCM"))
        assertTrue(KeysetSameness.roundTripsBothWays(a.getPrimitive(Aead::class.java), a.getPrimitive(Aead::class.java)))
        assertFalse(KeysetSameness.roundTripsBothWays(a.getPrimitive(Aead::class.java), b.getPrimitive(Aead::class.java)))
    }

    private companion object {
        const val KEYSET = "K"
    }
}
