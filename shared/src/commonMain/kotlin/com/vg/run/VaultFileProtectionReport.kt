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

// ---------------------------------------------------------------------------
// Stage 2, G3: a wrong read-back is RE-APPLIED and read back again, and what is
// still wrong after that is a state the app can query (not only a log line).
// Reporting only, by design: a vault whose protection did not read back still
// opens, is still probed and is still deleted by a wipe — a refused open would
// lock the user out of a vault that is otherwise fine, and nothing here can make
// the protection hold.
// ---------------------------------------------------------------------------

/** The platform half of one protection pass (iOS: NSFileManager + a fresh NSURL). May throw. */
internal interface FileProtectionOps {
    /** true = present, false = CONFIRMED absent, null = unknowable. */
    fun presence(path: String): Boolean?
    fun applyProtectionClass(path: String)
    fun applyBackupExclusion(path: String)
    fun protectionClassReadsBack(path: String): Boolean
    fun backupExclusionReadsBack(path: String): Boolean
}

/** Set-then-read-back rounds per file: the first application plus one re-apply of what did not read back. */
internal const val FILE_PROTECTION_ATTEMPTS = 2

/**
 * One protection pass over [paths] (the vault file and every sidecar). A CONFIRMED-
 * absent file is ABSENT and untouched. Every other file gets BOTH kinds applied,
 * then read back; a kind that did not read back is re-applied (only that kind) and
 * read back again, up to [attempts] rounds. A file that vanishes between rounds
 * (SQLite removed its sidecar) is ABSENT. Every platform call is wrapped: a throw
 * counts as "not applied" / "not read back", never as a failed pass. Never throws.
 */
internal fun protectFilesChecked(
    paths: List<String>,
    ops: FileProtectionOps,
    attempts: Int = FILE_PROTECTION_ATTEMPTS,
): VaultFileProtectionReport {
    val protectionClass = ArrayList<FileProtectionReadBack>()
    val backupExclusion = ArrayList<FileProtectionReadBack>()
    for (path in paths) {
        var presence = try { ops.presence(path) } catch (_: Throwable) { null }
        var classOk = false
        var backupOk = false
        if (presence != false) {
            for (round in 0 until maxOf(1, attempts)) {
                if (!classOk) try { ops.applyProtectionClass(path) } catch (_: Throwable) { }
                if (!backupOk) try { ops.applyBackupExclusion(path) } catch (_: Throwable) { }
                presence = try { ops.presence(path) } catch (_: Throwable) { null }
                if (presence == false) break
                if (presence == true) {
                    if (!classOk) classOk = try { ops.protectionClassReadsBack(path) } catch (_: Throwable) { false }
                    if (!backupOk) backupOk = try { ops.backupExclusionReadsBack(path) } catch (_: Throwable) { false }
                }
                if (classOk && backupOk) break
            }
        }
        protectionClass += classifyFileProtection(presence, classOk)
        backupExclusion += classifyFileProtection(presence, backupOk)
    }
    return VaultFileProtectionReport(protectionClass, backupExclusion)
}

/** What the app can ask about the vault files' protection (G3). */
internal enum class VaultFileProtectionState(val code: Int) {
    /** No protection pass ran in this process yet (or the files were wiped since). */
    UNKNOWN(0),

    /** The last pass read back every existing file as protected AND backup-excluded. */
    CONFIRMED(1),

    /** The last pass left at least one existing (or unknowable) file not confirmed, after the re-apply. */
    NOT_CONFIRMED(2),
}

/** The last pass's outcome, RAM only (nothing about the vault files is persisted). Last pass wins. */
internal object VaultFileProtectionStatus {
    @kotlin.concurrent.Volatile private var last: VaultFileProtectionReport? = null

    fun record(report: VaultFileProtectionReport) { last = report }

    /** The wipe deleted the files the last pass described. */
    fun reset() { last = null }

    fun state(): VaultFileProtectionState = when (last?.allConfirmed) {
        null -> VaultFileProtectionState.UNKNOWN
        true -> VaultFileProtectionState.CONFIRMED
        false -> VaultFileProtectionState.NOT_CONFIRMED
    }
}
