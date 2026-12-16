package com.vg.run

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.SystemClock

// ---------------------------------------------------------------------------
// InactivityAlarm — the Android inactivity wipe also fires while the phone is
// powered and LOCKED, without Rún being opened (owner order 2026-12-10). iOS has
// no guaranteed background execution and keeps the launch-time check only.
//
// ONE alarm slot (one PendingIntent: same component, action and request code;
// the mode and the facts ride in extras, which do not change the identity), so
// arming anything replaces whatever was pending (AlarmManager.set*: "If there is
// already an alarm scheduled for the same IntentSender, that previous alarm will
// first be canceled"):
//  - DEADLINE: armed at every real vault unlock (InactivityWipe.recordUnlock →
//    [onUnlockRecorded]) and re-armed around every tier write in that session
//    ([rearm]); fires [InactivityAlarmReceiver], which decides through
//    [InactivityAlarmPolicy.decide] and wipes only through
//    [InactivityWipe.wipeFromAlarm] → WipeRoutine.
//  - EVALUATE: after a reboot (BOOT_COMPLETED, delivered only after the first
//    unlock: the app is not direct-boot aware and must stay so) the deadline
//    alarm is gone. The receiver reads the sealed stamp while the screen is still
//    unlocked and arms a DEADLINE from the wall clock; if the screen is already
//    locked again it arms an EVALUATE retry an hour later.
//
// Timing: ELAPSED_REALTIME_WAKEUP (kernel uptime incl. deep sleep — no wall
// clock, no time zone, nothing the holder can set). API 31+: setAndAllowWhileIdle
// (no permission; fires in Doze; the platform documents delivery within an hour
// of the trigger on Android 12+, Doze spacing aside). API 30: setExactAndAllowWhileIdle,
// which needs NO permission there (SCHEDULE_EXACT_ALARM exists from API 31 only)
// and avoids API 30's inexact window of up to 75 % of the delay (days, for a
// 7-day alarm). No exact-alarm permission is declared in any manifest.
//
// Wipe: WipeRoutine cancels this slot ([cancel]). A kill (ProcessEnd) is not a
// force-stop, so the alarm survives it; a force-stop or the platform's unused-app
// hibernation cancels it — the launch check stays the backstop.
// ---------------------------------------------------------------------------

object InactivityAlarm {

    internal const val ACTION = "com.vg.run.action.INACTIVITY_ALARM"
    internal const val EXTRA_MODE = "com.vg.run.inactivity_mode"
    internal const val MODE_DEADLINE = "deadline"
    internal const val MODE_EVALUATE = "evaluate"
    internal const val EXTRA_DIGEST = "com.vg.run.inactivity_digest"
    internal const val EXTRA_ARM_UPTIME = "com.vg.run.inactivity_arm_uptime"
    internal const val EXTRA_MIN_ELAPSED = "com.vg.run.inactivity_min_elapsed"
    internal const val EXTRA_WINDOW = "com.vg.run.inactivity_window"
    internal const val EXTRA_WALL_DEADLINE = "com.vg.run.inactivity_wall_deadline"

    // Distinct from SensitiveClipboard's 0x0C11.
    private const val REQUEST_CODE = 0x1A7E

    private fun debugLog(msg: String) {
        // DEBUG builds only (wipe-related lines never exist in release, Debug mode
        // included); never a time, an identifier or a digest.
        if (BuildConfig.DEBUG) LogBuffer.append("I", "InactivityAlarm", msg)
    }

    /**
     * Called by [InactivityWipe.recordUnlock] at every REAL vault unlock, right after
     * the stamp write. [stamped] false (the write failed) ⇒ CANCEL: the stored stamp
     * is the previous unlock's, and an alarm for it would fire a window after THAT
     * unlock — earlier than the user's real last use. The launch check, reading the
     * same old stamp, stays as before.
     */
    fun onUnlockRecorded(context: Context, stamped: Boolean, levelRead: () -> ProtectionLevelRead) {
        if (!stamped) {
            cancel(context)
            debugLog("stamp not written — alarm cancelled")
            return
        }
        rearm(context, levelRead)
    }

    /**
     * Arms the DEADLINE alarm for the CURRENT stored stamp, from now, with the tier's
     * window (or the longer [atLeast] window). Used at every unlock and around every
     * tier write: a tier change re-arms BEFORE the write with the longer of the old
     * and the new window and AFTER it with the new one, so a process death between
     * the write and the re-arm can only leave an alarm that fires LATE. No stamp
     * stored ⇒ cancel (nothing to identify the alarm with). Never throws.
     */
    fun rearm(context: Context, levelRead: () -> ProtectionLevelRead, atLeast: ProtectionLevel? = null) {
        try {
            val app = context.applicationContext
            val digest = InactivityWipe.currentStampDigest(app)
            if (digest == null) {
                cancel(app)
                return
            }
            val read = try { levelRead() } catch (_: Exception) { ProtectionLevelRead.Unreadable }
            val window = InactivityAlarmPolicy.windowMs(
                read,
                overrideMs = TestHooks.inactivityAlarmWindowOverrideMs(app),
                atLeastMs = atLeast?.inactivityWipeMs,
            )
            schedule(app, InactivityAlarmPolicy.armAtUnlock(digest, window, SystemClock.elapsedRealtime()))
            debugLog("deadline armed")
        } catch (_: Exception) {
            // Best-effort: the launch check stays the backstop.
        }
    }

    /** Arms [arm] in the one slot (DEADLINE mode). */
    internal fun schedule(context: Context, arm: InactivityAlarmPolicy.Arm) {
        if (!arm.valid) return
        val intent = baseIntent(context)
            .putExtra(EXTRA_MODE, MODE_DEADLINE)
            .putExtra(EXTRA_DIGEST, arm.stampDigest)
            .putExtra(EXTRA_ARM_UPTIME, arm.armUptimeMs)
            .putExtra(EXTRA_MIN_ELAPSED, arm.minElapsedMs)
            .putExtra(EXTRA_WINDOW, arm.windowMs)
            .putExtra(EXTRA_WALL_DEADLINE, arm.wallDeadlineMs)
        set(context, arm.triggerUptimeMs, intent)
    }

    /** Arms an EVALUATE retry in the one slot (the boot-time read could not run yet). */
    internal fun scheduleEvaluateRetry(context: Context) {
        val intent = baseIntent(context).putExtra(EXTRA_MODE, MODE_EVALUATE)
        set(context, SystemClock.elapsedRealtime() + InactivityAlarmPolicy.LOCKED_RETRY_MS, intent)
        debugLog("boot evaluation deferred")
    }

    /**
     * Cancels whatever is pending in the slot. Creates nothing (FLAG_NO_CREATE), writes
     * no file — safe inside the wipe, after the crypto-erase. Never throws.
     */
    fun cancel(context: Context) {
        try {
            val app = context.applicationContext
            val pi = PendingIntent.getBroadcast(
                app, REQUEST_CODE, baseIntent(app),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE,
            ) ?: return
            app.getSystemService(AlarmManager::class.java)?.cancel(pi)
            pi.cancel()
        } catch (_: Exception) { /* nothing pending */ }
    }

    /** The fired DEADLINE alarm's facts, or null when an extra is missing. */
    internal fun armFrom(intent: Intent): InactivityAlarmPolicy.Arm? {
        val digest = intent.getStringExtra(EXTRA_DIGEST) ?: return null
        if (!intent.hasExtra(EXTRA_ARM_UPTIME) || !intent.hasExtra(EXTRA_MIN_ELAPSED) ||
            !intent.hasExtra(EXTRA_WINDOW) || !intent.hasExtra(EXTRA_WALL_DEADLINE)
        ) return null
        return InactivityAlarmPolicy.Arm(
            stampDigest = digest,
            armUptimeMs = intent.getLongExtra(EXTRA_ARM_UPTIME, -1L),
            minElapsedMs = intent.getLongExtra(EXTRA_MIN_ELAPSED, -1L),
            windowMs = intent.getLongExtra(EXTRA_WINDOW, -1L),
            wallDeadlineMs = intent.getLongExtra(EXTRA_WALL_DEADLINE, -2L),
        )
    }

    private fun baseIntent(context: Context): Intent =
        Intent(context, InactivityAlarmReceiver::class.java).setAction(ACTION)

    // The exact call runs on API 30 only, where SCHEDULE_EXACT_ALARM does not exist and
    // no permission is needed (see the header); API 31+ takes the inexact branch.
    @android.annotation.SuppressLint("MissingPermission", "ScheduleExactAlarm")
    private fun set(context: Context, triggerUptimeMs: Long, intent: Intent) {
        try {
            val am = context.getSystemService(AlarmManager::class.java) ?: return
            val pi = PendingIntent.getBroadcast(
                context, REQUEST_CODE, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerUptimeMs, pi)
            } else {
                am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerUptimeMs, pi)
            }
        } catch (_: Exception) { /* best-effort; the launch check stays the backstop */ }
    }

    /**
     * The receiver's DEADLINE path: decide, then wipe / re-arm / do nothing. Every
     * input is read without a key, so it works on a locked screen. Main thread
     * (onReceive), like the launch check's wipe, so it cannot interleave with an
     * unlock's stamp write + re-arm (also main thread).
     */
    internal fun onDeadline(context: Context, intent: Intent) {
        val app = context.applicationContext
        val decision = InactivityAlarmPolicy.decide(
            arm = armFrom(intent),
            currentStampDigest = InactivityWipe.currentStampDigest(app),
            vaultPresent = !WipeRoutine.vaultFilesConfirmedAbsent(app),
            nowUptimeMs = SystemClock.elapsedRealtime(),
            nowWallMs = System.currentTimeMillis(),
        )
        when (decision) {
            InactivityAlarmPolicy.Decision.Wipe -> {
                debugLog("deadline passed — wiping")
                // NOTHING after this: no re-arm, no write (WipeRoutine cancels the slot).
                InactivityWipe.wipeFromAlarm(app)
            }
            is InactivityAlarmPolicy.Decision.Rearm -> {
                schedule(app, decision.arm)
                debugLog("not yet — re-armed")
            }
            InactivityAlarmPolicy.Decision.Ignore -> debugLog("stale or nothing to guard — ignored")
        }
    }

    /**
     * The receiver's EVALUATE path (BOOT_COMPLETED, or the retry it armed). Never
     * wipes by itself: at most it arms a DEADLINE, whose fire is decided like any
     * other. Nothing to guard (no vault file, no stamp) ⇒ nothing is touched — no
     * key, no write, no alarm.
     */
    internal fun onEvaluate(context: Context) {
        val app = context.applicationContext
        if (WipeRoutine.vaultFilesConfirmedAbsent(app)) return
        if (InactivityWipe.currentStampDigest(app) == null) return
        if (InactivityWipe.isDeviceCurrentlyLocked(app)) {
            scheduleEvaluateRetry(app)
            return
        }
        when (val read = InactivityWipe.readStampForAlarm(app)) {
            InactivityWipe.AlarmStampRead.Absent -> Unit
            // A stamp that does not decrypt on an unlocked screen: the launch
            // check's verdict (it may wipe), never this background path's.
            InactivityWipe.AlarmStampRead.Unusable -> debugLog("stamp unusable — left to the launch check")
            InactivityWipe.AlarmStampRead.Unavailable -> scheduleEvaluateRetry(app)
            is InactivityWipe.AlarmStampRead.Ok -> {
                val window = InactivityAlarmPolicy.windowMs(
                    read.levelRead, overrideMs = TestHooks.inactivityAlarmWindowOverrideMs(app),
                )
                schedule(
                    app,
                    InactivityAlarmPolicy.armAfterReboot(
                        read.digest, read.stampWallMs, window,
                        SystemClock.elapsedRealtime(), System.currentTimeMillis(),
                    ),
                )
                debugLog("deadline armed after boot")
            }
        }
    }
}

/**
 * The inactivity alarm's receiver: the DEADLINE / EVALUATE alarms of [InactivityAlarm]
 * and BOOT_COMPLETED. Declared `exported="false"` (the system's own broadcast still
 * reaches it; no other app can). Not direct-boot aware: BOOT_COMPLETED arrives only
 * after the first unlock, when credential-encrypted storage is available.
 *
 * The ONLY receiver of the app that may open the device key (the boot evaluation's
 * sealed stamp read). So it requests the process end itself, on EVERY path, in a
 * `finally` ([ProcessEnd.afterAlarmWork], 2026-12-10). The work itself runs
 * synchronously in onReceive (every alarm it arms is set before it returns); the
 * broadcast is taken with goAsync() only so ProcessEnd can keep it open while it
 * waits out bounded work (a wipe's push late passes): a process running a receiver
 * is not frozen by the cached-apps freezer. ProcessEnd finishes it, then a process
 * the alarm started ends by the same rule as after a session — a wipe's unresolved
 * erase still keeps it.
 */
class InactivityAlarmReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        // goAsync: the broadcast stays open until ProcessEnd has waited out the bounded
        // work after it (a process running a receiver cannot be frozen); ProcessEnd
        // finishes it on every path.
        ProcessEnd.alarmWorkBegan()
        val pending = goAsync()
        try {
            when (intent.action) {
                Intent.ACTION_BOOT_COMPLETED -> InactivityAlarm.onEvaluate(context)
                InactivityAlarm.ACTION -> when (intent.getStringExtra(InactivityAlarm.EXTRA_MODE)) {
                    InactivityAlarm.MODE_DEADLINE -> InactivityAlarm.onDeadline(context, intent)
                    InactivityAlarm.MODE_EVALUATE -> InactivityAlarm.onEvaluate(context)
                    else -> Unit
                }
                else -> Unit
            }
        } finally {
            ProcessEnd.afterAlarmWork(context, pending)
        }
    }
}
