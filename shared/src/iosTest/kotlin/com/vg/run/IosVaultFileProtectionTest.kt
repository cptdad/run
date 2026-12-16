@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.vg.run

import platform.Foundation.NSFileManager
import platform.Foundation.NSTemporaryDirectory
import platform.Foundation.NSUUID
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/**
 * V-02: [iosProtectVaultDbFiles] reads back what it set, per file and per kind, on a
 * real directory. Sidecars that do not exist are ABSENT (not failures); the main file
 * that does exist is classified from a real read-back. The backup exclusion is
 * asserted; the protection class is not, because the simulator's file system does not
 * enforce data protection classes (on a device it reads back as Complete) — only that
 * an existing file is never reported ABSENT.
 */
class IosVaultFileProtectionTest {

    private val fm = NSFileManager.defaultManager
    private lateinit var dir: String

    @BeforeTest
    fun setUp() {
        dir = NSTemporaryDirectory() + "v02-" + NSUUID().UUIDString
        fm.createDirectoryAtPath(dir, withIntermediateDirectories = true, attributes = null, error = null)
    }

    @AfterTest
    fun tearDown() {
        fm.removeItemAtPath(dir, null)
    }

    @Test
    fun absentSidecars_areAbsent_andTheExistingFileIsReadBack() {
        val db = "$dir/${VaultFiles.DB}"
        fm.createFileAtPath(db, contents = null, attributes = null)

        val report = iosProtectVaultDbFiles(db)

        assertEquals(VaultFiles.SIDECAR_SUFFIXES.size, report.protectionClass.size)
        assertEquals(VaultFiles.SIDECAR_SUFFIXES.size, report.backupExclusion.size)
        val mainAt = VaultFiles.SIDECAR_SUFFIXES.indexOf("")
        for ((i, _) in VaultFiles.SIDECAR_SUFFIXES.withIndex()) {
            if (i == mainAt) continue
            assertEquals(FileProtectionReadBack.ABSENT, report.protectionClass[i], "absent sidecar $i")
            assertEquals(FileProtectionReadBack.ABSENT, report.backupExclusion[i], "absent sidecar $i")
        }
        assertEquals(FileProtectionReadBack.OK, report.backupExclusion[mainAt], "backup exclusion read back")
        assertNotEquals(FileProtectionReadBack.ABSENT, report.protectionClass[mainAt], "an existing file is never absent")
        assertEquals(1, report.filesSeen)
    }

    @Test
    fun noFilesAtAll_isConfirmedAndSilent() {
        val report = iosProtectVaultDbFiles("$dir/${VaultFiles.DB}")
        assertEquals(0, report.filesSeen)
        assertEquals(null, report.warnLine())
    }
}
