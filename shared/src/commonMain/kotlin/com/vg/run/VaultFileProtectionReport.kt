package com.vg.run

// ---------------------------------------------------------------------------
// V-02: the read-back of the iOS vault-file protection (iosProtectVaultDbFiles).
//
// Setting NSFileProtectionComplete and the backup exclusion used to discard both
// results, so a refused set (or one that did not stick) was indistinguishable from
// success. The iOS side now reads BOTH back per file; this pure part classifies the
// answers and builds the one count-only log line, so it is testable on the JVM.
// Reporting only: a not-confirmed file never fails an open (the protection is
// re-applied at every open and every key probe anyway).
// ---------------------------------------------------------------------------

/** The read-back of ONE protection kind (class or backup exclusion) on ONE file. */
internal enum class FileProtectionReadBack {
    /** The file exists and the read-back shows the wanted value. */
    OK,

    /** No such file (confirmed): nothing to protect — not a failure. */
    ABSENT,

    /** The file exists (or its presence is unknowable) and the value was not read back. */
    NOT_CONFIRMED,
}

/**
 * [presence]: true = the file exists, false = CONFIRMED absent, null = unknowable.
 * [readBackOk]: the read-back of the kind showed the wanted value (only meaningful
 * when the file exists). An unknowable presence is never treated as absent.
 */
internal fun classifyFileProtection(presence: Boolean?, readBackOk: Boolean): FileProtectionReadBack =
    when (presence) {
        false -> FileProtectionReadBack.ABSENT
        true -> if (readBackOk) FileProtectionReadBack.OK else FileProtectionReadBack.NOT_CONFIRMED
        null -> FileProtectionReadBack.NOT_CONFIRMED
    }

/** Per-file read-backs of one protection pass, for the protection class and the backup exclusion. */
internal class VaultFileProtectionReport(
    val protectionClass: List<FileProtectionReadBack>,
    val backupExclusion: List<FileProtectionReadBack>,
) {
    val classNotConfirmed: Int get() = protectionClass.count { it == FileProtectionReadBack.NOT_CONFIRMED }
    val backupNotConfirmed: Int get() = backupExclusion.count { it == FileProtectionReadBack.NOT_CONFIRMED }

    /** Files the pass saw as present or unknowable (absent files are not counted). */
    val filesSeen: Int get() = protectionClass.count { it != FileProtectionReadBack.ABSENT }

    /** Every file that exists had both kinds read back. A pass over no files is confirmed. */
    val allConfirmed: Boolean get() = classNotConfirmed == 0 && backupNotConfirmed == 0

    /**
     * The one log line when something is not confirmed, else null. Counts only — never a
     * path, a file name or any identifier.
     */
    fun warnLine(): String? = if (allConfirmed) null else
        "V-02 vault file protection not confirmed: class=$classNotConfirmed backup=$backupNotConfirmed files=$filesSeen"
}
