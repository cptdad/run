package com.vg.run

import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Stage 2, G3: a vault-file protection class or backup exclusion that does not read
 * back is RE-APPLIED and read back again; what is still wrong is a state the app
 * can query. Reporting only: the pass never throws (so it can never fail an open).
 * The main file, the rollback journal and the WAL / SHM sidecars are all covered.
 */
class VaultFileProtectionRetryTest {

    /** One file's scripted behaviour. [classFailures] / [backupFailures]: read-backs that fail before one succeeds. */
    private class FileScript(
        var presence: Boolean? = true,
        var classFailures: Int = 0,
        var backupFailures: Int = 0,
        var vanishAfterFirstApply: Boolean = false,
        var throwEverything: Boolean = false,
    ) {
        var classApplies = 0
        var backupApplies = 0
    }

    private class FakeOps(val files: Map<String, FileScript>) : FileProtectionOps {
        private fun f(path: String) = files.getValue(path).also { if (it.throwEverything) throw IllegalStateException("io") }

        override fun presence(path: String): Boolean? {
            val s = f(path)
            if (s.vanishAfterFirstApply && s.classApplies > 0) return false
            return s.presence
        }

        override fun applyProtectionClass(path: String) { f(path).classApplies++ }
        override fun applyBackupExclusion(path: String) { f(path).backupApplies++ }

        override fun protectionClassReadsBack(path: String): Boolean {
            val s = f(path)
            if (s.classFailures > 0) { s.classFailures--; return false }
            return true
        }

        override fun backupExclusionReadsBack(path: String): Boolean {
            val s = f(path)
            if (s.backupFailures > 0) { s.backupFailures--; return false }
            return true
        }
    }

    private val ok = FileProtectionReadBack.OK
    private val absent = FileProtectionReadBack.ABSENT
    private val nc = FileProtectionReadBack.NOT_CONFIRMED

    @BeforeTest fun reset() = VaultFileProtectionStatus.reset()
    @AfterTest fun tearDown() = VaultFileProtectionStatus.reset()

    @Test
    fun aProtectionThatSticks_isAppliedOnce() {
        val s = FileScript()
        val r = protectFilesChecked(listOf("db"), FakeOps(mapOf("db" to s)))
        assertEquals(listOf(ok), r.protectionClass)
        assertEquals(listOf(ok), r.backupExclusion)
        assertEquals(1, s.classApplies)
        assertEquals(1, s.backupApplies)
    }

    @Test
    fun aWrongClassReadBack_isReappliedAndConfirmed_onlyThatKind() {
        val s = FileScript(classFailures = 1)
        val r = protectFilesChecked(listOf("db"), FakeOps(mapOf("db" to s)))
        assertTrue(r.allConfirmed, "the re-apply fixed it")
        assertEquals(2, s.classApplies, "the class was re-applied")
        assertEquals(1, s.backupApplies, "the exclusion that read back is not re-applied")
    }

    @Test
    fun aWrongBackupExclusion_isReappliedAndConfirmed() {
        val s = FileScript(backupFailures = 1)
        val r = protectFilesChecked(listOf("db"), FakeOps(mapOf("db" to s)))
        assertTrue(r.allConfirmed)
        assertEquals(1, s.classApplies)
        assertEquals(2, s.backupApplies)
    }

    @Test
    fun stillWrongAfterTheReapply_isNotConfirmed_afterExactlyTheBoundedRounds() {
        val s = FileScript(classFailures = 99, backupFailures = 99)
        val r = protectFilesChecked(listOf("db"), FakeOps(mapOf("db" to s)))
        assertEquals(listOf(nc), r.protectionClass)
        assertEquals(listOf(nc), r.backupExclusion)
        assertEquals(FILE_PROTECTION_ATTEMPTS, s.classApplies)
        assertEquals(FILE_PROTECTION_ATTEMPTS, s.backupApplies)
    }

    @Test
    fun everySidecarIsCovered_mainJournalWalShm() {
        val paths = VaultFiles.SIDECAR_SUFFIXES.map { "run.db$it" }
        assertEquals(listOf("run.db", "run.db-wal", "run.db-shm", "run.db-journal"), paths)
        val scripts = paths.associateWith { FileScript() }
        scripts.getValue("run.db-journal").classFailures = 99   // the journal does not take the class
        scripts.getValue("run.db-wal").presence = false          // a converted vault has no WAL
        val r = protectFilesChecked(paths, FakeOps(scripts))
        assertEquals(listOf(ok, absent, ok, nc), r.protectionClass)
        assertEquals(listOf(ok, absent, ok, ok), r.backupExclusion)
        assertEquals(0, scripts.getValue("run.db-wal").classApplies, "a confirmed-absent file is never touched")
        assertEquals(FILE_PROTECTION_ATTEMPTS, scripts.getValue("run.db-journal").classApplies)
    }

    @Test
    fun unknowablePresence_isNeverAbsent_andAVanishedSidecarIsAbsent() {
        val unknown = FileScript(presence = null)
        val vanished = FileScript(vanishAfterFirstApply = true)
        val r = protectFilesChecked(listOf("u", "v"), FakeOps(mapOf("u" to unknown, "v" to vanished)))
        assertEquals(listOf(nc, absent), r.protectionClass)
        assertEquals(listOf(nc, absent), r.backupExclusion)
        assertEquals(FILE_PROTECTION_ATTEMPTS, unknown.classApplies, "an unknowable file is still protected and re-tried")
    }

    @Test
    fun throwingPlatformCalls_neverEscape() {
        val r = protectFilesChecked(listOf("db"), FakeOps(mapOf("db" to FileScript(throwEverything = true))))
        assertEquals(listOf(nc), r.protectionClass, "a throw is 'not confirmed', never a failed open")
        assertEquals(listOf(nc), r.backupExclusion)
    }

    @Test
    fun theStateIsQueryable_lastPassWins_wipeResets() {
        assertEquals(VaultFileProtectionState.UNKNOWN, VaultFileProtectionStatus.state())
        VaultFileProtectionStatus.record(VaultFileProtectionReport(listOf(nc), listOf(ok)))
        assertEquals(VaultFileProtectionState.NOT_CONFIRMED, VaultFileProtectionStatus.state())
        assertEquals(2, VaultFileProtectionStatus.state().code)
        VaultFileProtectionStatus.record(VaultFileProtectionReport(listOf(ok, absent), listOf(ok, absent)))
        assertEquals(VaultFileProtectionState.CONFIRMED, VaultFileProtectionStatus.state())
        VaultFileProtectionStatus.reset()
        assertEquals(VaultFileProtectionState.UNKNOWN, VaultFileProtectionStatus.state())
    }
}
