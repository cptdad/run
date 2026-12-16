package com.vg.run

import java.security.MessageDigest

// ---------------------------------------------------------------------------
// InactivityAlarmPolicy — the PURE decisions behind the Android inactivity
// alarm (InactivityAlarm.kt; owner order 2026-12-10). No android.* imports, so
// every case is pinned by a JVM test (InactivityAlarmPolicyTest).
//
// The alarm lets the inactivity wipe fire while the phone stays powered and
// LOCKED. The receiver then cannot decrypt the sealed last-unlock stamp (the
// device key is unlocked-device-required), so the alarm carries its own facts
// ([Arm]) and the receiver asks only questions that need no key:
//
//  1. IDENTITY — is this alarm the one armed for the CURRENT stamp? The alarm
//     carries a SHA-256 of the stored stamp CIPHERTEXT (the base64 string in
//     inactivity_prefs, readable without any key). Every real unlock re-seals
//     the stamp under a fresh AEAD nonce, so the digest changes; a stale alarm
//     (an older unlock, a wiped vault, a vault set up again after a wipe)
//     never matches. Nothing extra is stored for this.
//  2. TIME — has enough time really passed? Measured on elapsedRealtime (kernel
//     uptime incl. deep sleep, not settable by the person holding the phone). An
//     ELAPSED alarm never survives a reboot, so the arm and the fire are always
//     in the same boot.
//  3. Only after a REBOOT (the arm made by the boot-time evaluation) does the
//     wall clock take part, and then as an ADDITIONAL requirement on top of (2):
//     both the uptime since the boot-time arm and the wall-clock deadline must
//     have passed. A wall clock that is wrong at boot (RTC lost, NITZ not yet
//     received) and gets corrected during [SETTLE_MS] can then not cause a wipe.
//
// FAIL DIRECTION: everything that is not positive evidence ends in IGNORE (the
// launch check in MainActivity stays the backstop) or in a later re-arm —
// never a wipe. The backward-clock "tamper" term of InactivityPolicy.isExpired is
// deliberately NOT used here: at boot the clock may legitimately read in the past
// (that would be a false wipe), and that verdict stays the launch check's.
// ---------------------------------------------------------------------------

object InactivityAlarmPolicy {

    /** Marker for "this arm has no wall-clock requirement" (a same-boot arm). */
    const val NO_WALL: Long = -1L

    /**
     * After a reboot, the least time between the boot-time evaluation and a wipe,
     * even when the wall clock already says the deadline has passed — so a clock
     * that is wrong at boot gets the chance to be corrected (network time) before
     * it can count. Capped at the window itself for the debug proof's short window.
     */
    const val SETTLE_MS: Long = 10L * 60 * 1000

    /** The boot-time evaluation could not read the stamp (screen locked, key busy): try again this much later. */
    const val LOCKED_RETRY_MS: Long = 60L * 60 * 1000

    /** The least delay of a re-arm, so a fire that comes a hair early cannot loop. */
    const val MIN_REARM_MS: Long = 60L * 1000

    /** The longest window of any tier — what an unreadable tier arms with (late, never early). */
    val LONGEST_WINDOW_MS: Long = ProtectionLevel.entries.maxOf { it.inactivityWipeMs }

    /**
     * What one armed alarm carries in its intent.
     * @property stampDigest [stampDigest] of the stored stamp ciphertext at arm time.
     * @property armUptimeMs elapsedRealtime when armed.
     * @property minElapsedMs uptime that must pass after [armUptimeMs] before a wipe.
     * @property windowMs the inactivity window the arm was made for (bounds a re-arm).
     * @property wallDeadlineMs [NO_WALL], or (boot-time arm only) the wall-clock deadline
     *   that must ALSO have passed.
     */
    data class Arm(
        val stampDigest: String,
        val armUptimeMs: Long,
        val minElapsedMs: Long,
        val windowMs: Long,
        val wallDeadlineMs: Long,
    ) {
        /** Well-formed: a digest, non-negative times, a positive window. */
        val valid: Boolean
            get() = stampDigest.isNotEmpty() && armUptimeMs >= 0L && minElapsedMs >= 0L && windowMs > 0L &&
                (wallDeadlineMs == NO_WALL || wallDeadlineMs >= 0L)

        /** The elapsedRealtime at which this arm's alarm is due. */
        val triggerUptimeMs: Long get() = addClamped(armUptimeMs, minElapsedMs)
    }

    sealed class Decision {
        /** Positive evidence the deadline of the CURRENT stamp has passed: wipe. */
        data object Wipe : Decision()
        /** Not this alarm's business (stale, nothing to guard, malformed): do nothing. */
        data object Ignore : Decision()
        /** Not yet: schedule [arm] (same identity) and decide again then. */
        data class Rearm(val arm: Arm) : Decision()
    }

    /**
     * The window an arm is made for. [overrideMs] is the DEBUG proof hook (null in
     * release, see TestHooks). Otherwise exactly the launch check's mapping
     * ([InactivityPolicy.thresholdMsOrNull] with the 7-day default) — except that an
     * UNREADABLE tier, where the launch check defers, arms with the LONGEST window:
     * late, never early. [atLeastMs] lets a tier change arm with the longer of the old
     * and the new window before the write lands (see InactivityAlarm.rearm).
     */
    fun windowMs(read: ProtectionLevelRead, overrideMs: Long? = null, atLeastMs: Long? = null): Long {
        if (overrideMs != null && overrideMs > 0L) return overrideMs
        val w = InactivityPolicy.thresholdMsOrNull(read, InactivityPolicy.THRESHOLD_MS) ?: LONGEST_WINDOW_MS
        return if (atLeastMs != null && atLeastMs > w) atLeastMs else w
    }

    /** The arm made at a real unlock (or a tier change in that session): uptime only, from now. */
    fun armAtUnlock(stampDigest: String, windowMs: Long, nowUptimeMs: Long): Arm =
        Arm(stampDigest, nowUptimeMs, windowMs, windowMs, NO_WALL)

    /**
     * The arm made after a REBOOT, from the decrypted stamp's wall time. The uptime
     * requirement is the wall-clock remainder, held between [SETTLE_MS] (never wipe
     * at the instant of boot) and the window (a stamp "in the future" means the
     * clock reads early, and real time since the stamp cannot be negative); the
     * wall-clock deadline must also have passed when it fires.
     */
    fun armAfterReboot(stampDigest: String, stampWallMs: Long, windowMs: Long, nowUptimeMs: Long, nowWallMs: Long): Arm {
        val wallDeadline = addClamped(stampWallMs.coerceAtLeast(0L), windowMs)
        val settle = minOf(SETTLE_MS, windowMs)
        val minElapsed = remaining(wallDeadline, nowWallMs).coerceIn(settle, windowMs)
        return Arm(stampDigest, nowUptimeMs, minElapsed, windowMs, wallDeadline)
    }

    /**
     * The receiver's decision for a fired alarm. Order matters only in that every
     * IGNORE comes before any time test, so a stale or malformed alarm can never
     * reach WIPE.
     *
     * @param currentStampDigest [stampDigest] of the stamp stored NOW, or null when none is.
     * @param vaultPresent a vault database file exists.
     */
    fun decide(
        arm: Arm?,
        currentStampDigest: String?,
        vaultPresent: Boolean,
        nowUptimeMs: Long,
        nowWallMs: Long,
    ): Decision {
        if (arm == null || !arm.valid) return Decision.Ignore
        // No stamp: wiped, never armed, or deleted (deletion tamper is the launch
        // check's verdict, through its fate-shared anchor — never this alarm's).
        if (currentStampDigest == null) return Decision.Ignore
        // Superseded by a later unlock, or a vault set up again after a wipe.
        if (!digestsEqual(arm.stampDigest, currentStampDigest)) return Decision.Ignore
        if (!vaultPresent) return Decision.Ignore
        // Uptime went backwards: not the boot this alarm was armed in. Cannot happen
        // for an ELAPSED alarm; never treated as evidence.
        if (nowUptimeMs < arm.armUptimeMs) return Decision.Ignore
        // Early delivery (the platform promises it never happens): wait out the rest.
        if (nowUptimeMs - arm.armUptimeMs < arm.minElapsedMs) return Decision.Rearm(arm)
        // Boot-time arm: the wall clock must agree too. If it reads early, re-arm for
        // what it still says, never more than one window (a clock held back keeps
        // postponing: that is the stated residual, never a false wipe).
        if (arm.wallDeadlineMs != NO_WALL && nowWallMs < arm.wallDeadlineMs) {
            val again = remaining(arm.wallDeadlineMs, nowWallMs).coerceIn(minOf(MIN_REARM_MS, arm.windowMs), arm.windowMs)
            return Decision.Rearm(arm.copy(armUptimeMs = nowUptimeMs, minElapsedMs = again))
        }
        return Decision.Wipe
    }

    /** Hex SHA-256 of the stored stamp string (ciphertext, base64). Reveals nothing about its time. */
    fun stampDigest(storedStampB64: String): String =
        MessageDigest.getInstance("SHA-256").digest(storedStampB64.toByteArray(Charsets.US_ASCII))
            .joinToString("") { "%02x".format(it) }

    private fun digestsEqual(a: String, b: String): Boolean =
        MessageDigest.isEqual(a.toByteArray(Charsets.US_ASCII), b.toByteArray(Charsets.US_ASCII))

    /** [deadline] − [now], 0 when passed; written so an overflow falls toward a later wipe. */
    private fun remaining(deadline: Long, now: Long): Long =
        if (now >= deadline) 0L else if (now < 0L && deadline > Long.MAX_VALUE + now) Long.MAX_VALUE else deadline - now

    private fun addClamped(a: Long, b: Long): Long =
        if (b > 0L && a > Long.MAX_VALUE - b) Long.MAX_VALUE else a + b
}
