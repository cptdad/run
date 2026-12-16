package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * V-02: the classification of the iOS vault-file protection read-back. An absent
 * file is not a failure; a present file whose value did not read back is; a file
 * whose presence is unknowable is never treated as absent. The log line carries
 * counts only.
 */
class VaultFileProtectionReportTest {

    @Test
    fun classification() {
        assertEquals(FileProtectionReadBack.OK, classifyFileProtection(presence = true, readBackOk = true))
        assertEquals(FileProtectionReadBack.NOT_CONFIRMED, classifyFileProtection(presence = true, readBackOk = false))
        assertEquals(FileProtectionReadBack.ABSENT, classifyFileProtection(presence = false, readBackOk = false))
        assertEquals(FileProtectionReadBack.ABSENT, classifyFileProtection(presence = false, readBackOk = true))
        assertEquals(
            FileProtectionReadBack.NOT_CONFIRMED, classifyFileProtection(presence = null, readBackOk = true),
            "an unknowable presence is never 'absent' and never 'ok'",
        )
    }

    @Test
    fun absentSidecarsAreNotFailures() {
        val ok = FileProtectionReadBack.OK
        val absent = FileProtectionReadBack.ABSENT
        val report = VaultFileProtectionReport(listOf(ok, absent, absent, absent), listOf(ok, absent, absent, absent))
        assertTrue(report.allConfirmed)
        assertEquals(1, report.filesSeen)
        assertNull(report.warnLine(), "nothing to report when every existing file read back")
    }

    @Test
    fun aNotConfirmedKindIsReportedWithCountsOnly() {
        val ok = FileProtectionReadBack.OK
        val absent = FileProtectionReadBack.ABSENT
        val nc = FileProtectionReadBack.NOT_CONFIRMED
        val report = VaultFileProtectionReport(listOf(nc, absent, absent, ok), listOf(ok, absent, absent, nc))
        assertFalse(report.allConfirmed)
        assertEquals(1, report.classNotConfirmed)
        assertEquals(1, report.backupNotConfirmed)
        assertEquals(2, report.filesSeen)
        val line = report.warnLine()!!
        assertEquals("V-02 vault file protection not confirmed: class=1 backup=1 files=2", line)
        assertFalse(line.contains("run.db") || line.contains("/"), "no path or file name in the line")
    }
}
