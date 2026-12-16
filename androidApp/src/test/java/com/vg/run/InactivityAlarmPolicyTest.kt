package com.vg.run

import com.vg.run.InactivityAlarmPolicy.Decision
import com.vg.run.InactivityAlarmPolicy.NO_WALL
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The locked-screen inactivity alarm's pure decisions (InactivityAlarmPolicy).
 * FALSE-WIPE cases first: a wipe here is unconfirmed and irreversible, so every
 * input that is not positive evidence must end in IGNORE or a later re-arm.
 */
class InactivityAlarmPolicyTest {

    private val day = 24L * 60 * 60 * 1000
    private val week = 7 * day
    private val stampA = "ciphertext-of-unlock-A"
    private val stampB = "ciphertext-of-unlock-B"
    private val dA = InactivityAlarmPolicy.stampDigest(stampA)
    private val dB = InactivityAlarmPolicy.stampDigest(stampB)

    private val armUptime = 5_000_000L
    private fun unlockArm(digest: String = dA, window: Long = week) =
        InactivityAlarmPolicy.armAtUnlock(digest, window, armUptime)

    private fun decide(
        arm: InactivityAlarmPolicy.Arm?,
        current: String? = dA,
        vault: Boolean = true,
        nowUptime: Long = armUptime + week,
        nowWall: Long = 1_800_000_000_000L,
    ) = InactivityAlarmPolicy.decide(arm, current, vault, nowUptime, nowWall)

    // ---- false-wipe cases ----------------------------------------------------------

    @Test
    fun aWallClockJumpForward_neverWipes_aSameBootArm() {
        // Same boot, only a day of uptime, wall clock a year ahead (bad NITZ / typo).
        val d = decide(unlockArm(), nowUptime = armUptime + day, nowWall = 1_800_000_000_000L + 365 * day)
        assertTrue("uptime decides a same-boot arm; the wall clock has no vote: $d", d is Decision.Rearm)
    }

    @Test
    fun anEarlyDelivery_reArmsTheSameAlarm_neverWipes() {
        val arm = unlockArm()
        val d = decide(arm, nowUptime = armUptime + week - 1)
        assertEquals(Decision.Rearm(arm), d)
        assertEquals(armUptime + week, (d as Decision.Rearm).arm.triggerUptimeMs)
    }

    @Test
    fun aStaleAlarm_fromAnEarlierUnlock_isIgnored() {
        // The user unlocked again: the stamp was re-sealed (fresh nonce) → other digest.
        assertNotEquals(dA, dB)
        assertEquals(Decision.Ignore, decide(unlockArm(dA), current = dB, nowUptime = armUptime + 10 * week))
    }

    @Test
    fun anAlarmSurvivingAWipe_isIgnored_withNoStamp_andAfterASetUpAgain() {
        // Wiped: the stamp died with inactivity_prefs.
        assertEquals(Decision.Ignore, decide(unlockArm(), current = null, vault = false))
        // Wiped and set up again: a new stamp, another digest.
        assertEquals(Decision.Ignore, decide(unlockArm(), current = dB, vault = true))
    }

    @Test
    fun aDeliveredTwice_alarm_isIgnoredTheSecondTime() {
        assertEquals(Decision.Wipe, decide(unlockArm()))
        // After the wipe there is no stamp and no vault file.
        assertEquals(Decision.Ignore, decide(unlockArm(), current = null, vault = false))
    }

    @Test
    fun noVaultFile_isIgnored_evenWhenTheStampMatches() {
        assertEquals(Decision.Ignore, decide(unlockArm(), vault = false))
    }

    @Test
    fun uptimeGoingBackwards_isIgnored_neverEvidence() {
        assertEquals(Decision.Ignore, decide(unlockArm(), nowUptime = armUptime - 1))
    }

    @Test
    fun aMalformedOrMissingArm_isIgnored() {
        assertEquals(Decision.Ignore, decide(null))
        assertEquals(Decision.Ignore, decide(unlockArm().copy(stampDigest = "")))
        assertEquals(Decision.Ignore, decide(unlockArm().copy(armUptimeMs = -1)))
        assertEquals(Decision.Ignore, decide(unlockArm().copy(minElapsedMs = -1)))
        assertEquals(Decision.Ignore, decide(unlockArm().copy(windowMs = 0)))
        assertEquals(Decision.Ignore, decide(unlockArm().copy(wallDeadlineMs = -2)))
    }

    @Test
    fun afterAReboot_aClockThatReadsTheDeadlineAsPassed_stillWaitsTheSettleTime() {
        val now = 1_800_000_000_000L
        // Stamp 30 days "ago" by a clock that may be wrong at boot.
        val arm = InactivityAlarmPolicy.armAfterReboot(dA, now - 30 * day, week, nowUptimeMs = 1_000L, nowWallMs = now)
        assertEquals(InactivityAlarmPolicy.SETTLE_MS, arm.minElapsedMs)
        // Fired early (inside the settle time): re-arm, never wipe.
        assertTrue(decide(arm, nowUptime = 1_000L + InactivityAlarmPolicy.SETTLE_MS - 1, nowWall = now) is Decision.Rearm)
    }

    @Test
    fun afterAReboot_aBootClockCorrectedBackwards_withinTheSettleTime_doesNotWipe() {
        val bogusNow = 1_800_000_000_000L + 400 * day            // clock a year+ ahead at boot
        val stampWall = 1_800_000_000_000L - day                 // real last unlock: yesterday
        val arm = InactivityAlarmPolicy.armAfterReboot(dA, stampWall, week, nowUptimeMs = 1_000L, nowWallMs = bogusNow)
        // Network time fixed the clock before the alarm fired: the wall deadline is 6 days away.
        val realNow = 1_800_000_000_000L + 10 * 60 * 1000
        val d = decide(arm, nowUptime = 1_000L + InactivityAlarmPolicy.SETTLE_MS, nowWall = realNow)
        assertTrue("$d", d is Decision.Rearm)
        val again = (d as Decision.Rearm).arm
        assertEquals("re-armed for what the corrected clock says", stampWall + week - realNow, again.minElapsedMs)
        assertEquals(dA, again.stampDigest)
        assertEquals(stampWall + week, again.wallDeadlineMs)
    }

    @Test
    fun afterAReboot_aClockThatReadsInThePast_neverWipes_andReArmsAtMostOneWindow() {
        val now = 1_500_000_000_000L                               // RTC fell back years
        val stampWall = 1_800_000_000_000L
        val arm = InactivityAlarmPolicy.armAfterReboot(dA, stampWall, week, nowUptimeMs = 0L, nowWallMs = now)
        assertEquals("a stamp in the future is held to one window", week, arm.minElapsedMs)
        val d = decide(arm, nowUptime = week, nowWall = now + week)
        assertTrue("the backward clock is no tamper verdict here: $d", d is Decision.Rearm)
        assertEquals(week, (d as Decision.Rearm).arm.minElapsedMs)
    }

    @Test
    fun anUnreadableTier_armsTheLongestWindow_neverAShorterOne() {
        assertEquals(ProtectionLevel.CASUAL.inactivityWipeMs, InactivityAlarmPolicy.LONGEST_WINDOW_MS)
        assertEquals(InactivityAlarmPolicy.LONGEST_WINDOW_MS, InactivityAlarmPolicy.windowMs(ProtectionLevelRead.Unreadable))
    }

    @Test
    fun aTierChange_armsTheLongerOfOldAndNew_beforeTheWrite() {
        // MAXIMUM (7 d) stored, moving to CASUAL (180 d): the pre-write arm already uses 180 d.
        val pre = InactivityAlarmPolicy.windowMs(
            ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM),
            atLeastMs = ProtectionLevel.CASUAL.inactivityWipeMs,
        )
        assertEquals(ProtectionLevel.CASUAL.inactivityWipeMs, pre)
        // Shortening (CASUAL → MAXIMUM): the pre-write arm keeps the longer, stored window.
        val shorten = InactivityAlarmPolicy.windowMs(
            ProtectionLevelRead.Present(ProtectionLevel.CASUAL),
            atLeastMs = ProtectionLevel.MAXIMUM.inactivityWipeMs,
        )
        assertEquals(ProtectionLevel.CASUAL.inactivityWipeMs, shorten)
    }

    @Test
    fun theArmedDeadline_isNeverEarlierThanTheLaunchChecks() {
        // The launch check expires at stamp + window on the uptime term; the alarm is
        // armed AFTER the stamp was written, so its trigger is at or after that.
        val stampUptime = armUptime - 3
        val arm = unlockArm()
        assertTrue(arm.triggerUptimeMs >= stampUptime + week)
        assertTrue(!InactivityPolicy.isExpired(0L, 0L, week, stampUptime, arm.triggerUptimeMs - 4))
    }

    // ---- the positive cases --------------------------------------------------------

    @Test
    fun theDeadlineOfTheCurrentStamp_onTheSameBoot_wipes() {
        assertEquals(Decision.Wipe, decide(unlockArm()))
        assertEquals(Decision.Wipe, decide(unlockArm(), nowUptime = armUptime + 3 * week))
        // The wall clock held back (automatic time off) does not stop a same-boot arm.
        assertEquals(Decision.Wipe, decide(unlockArm(), nowWall = 0L))
    }

    @Test
    fun afterAReboot_bothClocksPast_wipes() {
        val now = 1_800_000_000_000L
        val stampWall = now - 2 * day
        val arm = InactivityAlarmPolicy.armAfterReboot(dA, stampWall, week, nowUptimeMs = 0L, nowWallMs = now)
        assertEquals(5 * day, arm.minElapsedMs)
        assertEquals(stampWall + week, arm.wallDeadlineMs)
        assertEquals(Decision.Wipe, decide(arm, nowUptime = 5 * day, nowWall = now + 5 * day))
    }

    @Test
    fun theWindowMapping_isTheLaunchChecks() {
        for (level in ProtectionLevel.entries) {
            assertEquals(level.inactivityWipeMs, InactivityAlarmPolicy.windowMs(ProtectionLevelRead.Present(level)))
        }
        assertEquals(InactivityPolicy.THRESHOLD_MS, InactivityAlarmPolicy.windowMs(ProtectionLevelRead.Absent))
        assertEquals(ProtectionLevel.MAXIMUM.inactivityWipeMs, InactivityAlarmPolicy.windowMs(ProtectionLevelRead.Damaged))
    }

    @Test
    fun theDebugOverride_replacesTheWindow_onlyWhenPositive() {
        assertEquals(180_000L, InactivityAlarmPolicy.windowMs(ProtectionLevelRead.Absent, overrideMs = 180_000L))
        assertEquals(InactivityPolicy.THRESHOLD_MS, InactivityAlarmPolicy.windowMs(ProtectionLevelRead.Absent, overrideMs = 0L))
        // A debug window shorter than the settle time: the boot arm waits the window, not more.
        val arm = InactivityAlarmPolicy.armAfterReboot(dA, 0L, 180_000L, nowUptimeMs = 0L, nowWallMs = 10 * day)
        assertEquals(180_000L, arm.minElapsedMs)
        assertEquals(NO_WALL, unlockArm().wallDeadlineMs)
    }

    @Test
    fun theDigest_isOfTheCiphertext_hexSha256() {
        assertEquals(64, dA.length)
        assertTrue(dA.all { it in '0'..'9' || it in 'a'..'f' })
        assertEquals(dA, InactivityAlarmPolicy.stampDigest(stampA))
    }

    @Test
    fun extremeValues_neverOverflowTowardAWipe() {
        val arm = InactivityAlarmPolicy.Arm(dA, Long.MAX_VALUE - 10, Long.MAX_VALUE, week, NO_WALL)
        assertEquals(Long.MAX_VALUE, arm.triggerUptimeMs)
        assertTrue(decide(arm, nowUptime = Long.MAX_VALUE) is Decision.Rearm)
        val far = InactivityAlarmPolicy.armAfterReboot(dA, Long.MAX_VALUE, week, 0L, Long.MIN_VALUE)
        assertEquals(week, far.minElapsedMs)
    }
}
