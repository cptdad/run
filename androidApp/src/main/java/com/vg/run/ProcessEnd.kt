package com.vg.run

import android.app.Activity
import android.app.ActivityManager
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * The ONE place the Android app ends its own process (owner order 2026-12-10).
 * The decision is [ProcessEndPolicy]; this object gathers its inputs, waits out
 * the bounded work it names, and kills.
 *
 * Why: a backgrounded process used to stay cached for minutes after the
 * whole-session teardown, and a memory image of it still held freed heap of the
 * session (message text, names, device-key copies inside Tink, which cannot be
 * zeroed). Ending the process is the only thing that clears it. iOS has always
 * done the same (`exit(0)` while invisible; docs/vault-relay-internals.md
 * "Ending the Android process after the app leaves the screen").
 *
 * A process the system starts without showing the app (a push wake, the clipboard
 * clear, a library's own receiver) never opens the device key, so it holds nothing
 * of the vault and is left alone. The one exception is the inactivity-alarm
 * receiver (it reads the sealed stamp); it requests the end itself when its work is
 * done ([afterAlarmWork]).
 *
 * Sequence, every trigger ([ProcessEndPolicy.Trigger]):
 *  1. called on the MAIN thread right after the work it follows;
 *  2. ONE worker thread (requests run one after the other, each decided on its own)
 *     waits while the verdict is WAIT, at most [ProcessEndPolicy.WAIT_MAX_MS] from
 *     the request, and stops waiting at once when an Activity appears (the user came
 *     back); one system-state read per round. The alarm receiver's request alone
 *     never gives up ([ProcessEndPolicy.givesUpAtDeadline]): past that time another
 *     running component (a push binding) no longer postpones it, and it keeps polling
 *     (once a second) only for our own bounded work;
 *  3. one MAIN-thread message, posted at least [ProcessEndPolicy.FRESH_READ_GAP_MS]
 *     after the waiter's last system-state read (so its own read is a real one, not
 *     the platform's cached sample), re-reads every input and kills only on END.
 *     The visibility inputs are read in that same message, immediately before the
 *     kill, so no Activity callback can run in between. The worker holds still until
 *     that step has run (no timeout); a WAIT there goes back to step 2 with the same
 *     deadline.
 *
 * `Process.killProcess(myPid())`, not `exitProcess`: SIGKILL runs no shutdown hook,
 * finalizer or library callback, so nothing can write after the decision. It is not
 * a force-stop: alarms (the clipboard clear, the inactivity alarm) stay scheduled,
 * posted notifications stay, and push wakes still start a fresh process.
 */
object ProcessEnd {

    /** Activity instances created and not yet destroyed, in this process. */
    private val liveActivities = AtomicInteger(0)

    @Volatile
    private var credentialChecked = false

    /**
     * A passphrase or PIN is about to be checked against the vault in this process
     * (unlock, set-up, recovery). Called on the main thread BEFORE the check starts,
     * so it is true before anything of a session can be in this process's memory,
     * whether or not the screen lives to see the check's answer. Never cleared: only a
     * new process is clean.
     *
     * A check also takes back the admission an end out of reach gave ([endOutOfReach]):
     * that let ONE return in, to a process that could not end then. The session this
     * check may open is answered for by an end like any other, and what stood in the
     * way may be gone by its close.
     */
    fun noteCredentialCheck() {
        credentialChecked = true
        endOutOfReach = false
    }

    /**
     * True when a NEW screen must not be shown in this process: a credential was
     * checked in it ([noteCredentialCheck]) and no Tor is kept warm for a return. What
     * a session leaves in this process's memory is answered for by the end of the
     * process alone, and a user who opens the app again before that end has arrived
     * (measured 0.6 to 2.2 s after the app closes) must not get a second session, or a
     * lock screen, beside the first one's memory. [MainActivity] closes itself in
     * onCreate and asks for the end again; the user's next open starts a fresh process.
     *
     * The one exception is the bounded Tor keep-alive: a return while it holds a Tor is
     * the warm return it exists for, and its own end ends the process. Which sessions
     * get one is the keep-alive gate's decision at that background (never the passphrase
     * tier), so no tier is read here. Not under instrumentation (never ended), and not
     * once an end has proved out of reach in this process ([endOutOfReach]): a screen
     * that closes itself is only right where the process then ends.
     */
    val refusesNewScreen: Boolean
        get() = credentialChecked && !endOutOfReach && !underInstrumentation && !TorKeepAliveHolder.isKeeping

    /** Set by [endIfStillAllowed] ([ProcessEndPolicy.endOutOfReach]); cleared by the next credential check only. */
    @Volatile
    private var endOutOfReach = false

    /** Our push callbacks ([pushCallback]) running right now, in this process. */
    private val pushCallbacksRunning = AtomicInteger(0)

    /** Uptime of the last system-state read (see FRESH_READ_GAP_MS). */
    @Volatile
    private var lastImportanceReadAt: Long = -1L

    private val main: Handler by lazy { Handler(Looper.getMainLooper()) }

    /**
     * True when an instrumentation runner shares this process: its classes are on
     * the app's class path only then (the app never links androidx.test). Ending
     * the process would end the test run.
     */
    private val underInstrumentation: Boolean by lazy {
        try {
            Class.forName("androidx.test.platform.app.InstrumentationRegistry")
            true
        } catch (_: Throwable) {
            false
        }
    }

    /** RunApplication.onCreate: count Activity instances for the visibility input. */
    fun install(app: Application) {
        app.registerActivityLifecycleCallbacks(object : Application.ActivityLifecycleCallbacks {
            override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {
                liveActivities.incrementAndGet()
            }
            override fun onActivityDestroyed(activity: Activity) {
                liveActivities.decrementAndGet()
            }
            override fun onActivityStarted(activity: Activity) {}
            override fun onActivityResumed(activity: Activity) {}
            override fun onActivityPaused(activity: Activity) {}
            override fun onActivityStopped(activity: Activity) {}
            override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}
        })
    }

    /**
     * Wraps the body of every push callback (`RunFcmService.handleIntent`, every
     * `RunPushService` callback). A counter only: while one runs, a session teardown
     * or keep-alive end in the same process WAITs instead of killing a banner being
     * posted ([ProcessEndPolicy.Inputs.pushCallbackInFlight]). It requests no end:
     * a push process holds nothing of the vault.
     */
    internal inline fun <T> pushCallback(block: () -> T): T {
        pushCallbackBegan()
        try {
            return block()
        } finally {
            pushCallbackEnded()
        }
    }

    @PublishedApi
    internal fun pushCallbackBegan() {
        pushCallbacksRunning.incrementAndGet()
    }

    @PublishedApi
    internal fun pushCallbackEnded() {
        pushCallbacksRunning.updateAndGet { if (it > 0) it - 1 else 0 }
    }

    /**
     * The alarm receiver's broadcast is open in this process: from the start of its
     * onReceive until its request is decided. While set, EVERY trigger also waits for
     * the system to stop reporting a running receiver ([ProcessEndPolicy.Inputs.alarmBroadcastOpen]),
     * so a session teardown or keep-alive end never kills inside it.
     */
    private val alarmBroadcast = AtomicBoolean(false)

    /** The first statement of `InactivityAlarmReceiver.onReceive`. */
    fun alarmWorkBegan() {
        alarmBroadcast.set(true)
    }

    /**
     * The end of `InactivityAlarmReceiver.onReceive`, on EVERY path (a `finally`), with
     * the receiver's `goAsync()` result. The broadcast is held OPEN while the decision
     * waits on bounded work (a wipe's push late passes take up to ~18 s): a process
     * that runs a receiver is at foreground adj (`OomAdjuster`: "broadcast"), so the
     * cached-apps freezer (10 s debounce, `CachedAppOptimizer`, Android 14+) cannot
     * freeze it mid-wait. Phones proved the freeze: a frozen waiter never ran again,
     * and the process (which had opened the device key) stayed for minutes. Then the
     * broadcast is finished and, for THIS trigger, the decision also waits until the
     * system no longer reports a running receiver here (`PendingResult.finish()` may
     * defer behind `QueuedWork`), for at most 20 s counted from that finish: after that
     * the process is kept above cached by another component (a push wake's binding
     * lasts 20 s, and a second push renews it), and the end no longer waits for it.
     * This request never gives up. The broadcast itself is never open past 20 s from
     * the request, even with the worker busy (a main-thread timer finishes it).
     */
    fun afterAlarmWork(context: Context, pending: BroadcastReceiver.PendingResult?) {
        // No Application (a test double): the process stays, as before this rule.
        val app = context.applicationContext as? Application
        if (app == null) {
            finishQuietly(pending)
            alarmBroadcast.set(false)
            return
        }
        afterTeardown(app, ProcessEndPolicy.Trigger.ALARM_WORK_DONE, pending)
    }

    private fun finishQuietly(pending: BroadcastReceiver.PendingResult?) {
        try { pending?.finish() } catch (_: Exception) { /* already finished */ }
    }

    /**
     * ONE worker thread runs every decision, one after the other (each request is still
     * decided on its own), so no two decisions sample the system state at once and the
     * final read's freshness argument holds.
     */
    private val worker: ExecutorService by lazy {
        Executors.newSingleThreadExecutor { r -> Thread(r, "process-end").apply { isDaemon = true } }
    }

    /**
     * The single seam. Called only from the end of `RunViewModel.onCleared`
     * ([ProcessEndPolicy.Trigger.SESSION_TEARDOWN]), from the keep-alive's end
     * without reuse ([ProcessEndPolicy.Trigger.KEEP_ALIVE_ENDED]) and from
     * [afterAlarmWork] ([ProcessEndPolicy.Trigger.ALARM_WORK_DONE]).
     */
    internal fun afterTeardown(
        app: Application,
        trigger: ProcessEndPolicy.Trigger,
        pending: BroadcastReceiver.PendingResult? = null,
    ) {
        val held = HeldBroadcast(pending)
        try {
            // The deadline starts at the request, not when the worker gets to it.
            val deadline = SystemClock.elapsedRealtime() + ProcessEndPolicy.WAIT_MAX_MS
            // A held broadcast is finished by then whatever the worker is doing (it may
            // be busy with an earlier request): never open past the bound (plus whatever
            // the main thread is late by; the system allows a broadcast far longer).
            if (pending != null) main.postDelayed({ held.finishOnce() }, ProcessEndPolicy.WAIT_MAX_MS)
            worker.execute { awaitThenDecide(trigger, deadline, held) }
        } catch (_: Throwable) {
            // No worker: the process stays, exactly as before this rule.
            held.finishOnce()
            if (trigger == ProcessEndPolicy.Trigger.ALARM_WORK_DONE) alarmBroadcast.set(false)
        }
    }

    /**
     * The alarm receiver's `goAsync()` result with EXACTLY ONE finish, whoever gets
     * there first. `PendingResult.finish()` defers behind `QueuedWork` when writes are
     * pending, and a second finish queued there throws "Broadcast already finished" on
     * the queued-work thread, outside any catch here: a phone showed that as a crash at
     * launch (Pixel 7, Android 17).
     */
    private class HeldBroadcast(private val pending: BroadcastReceiver.PendingResult?) {
        private var finishedAt: Long = -1L

        /** Finishes on the first call only; every caller gets the uptime of that one finish. */
        @Synchronized
        fun finishOnce(): Long {
            if (finishedAt < 0) {
                finishedAt = SystemClock.elapsedRealtime()
                finishQuietly(pending)
            }
            return finishedAt
        }
    }

    /** WORKER thread. Returns when the request is decided (killed, kept, or given up; the alarm's never gives up). */
    private fun awaitThenDecide(
        trigger: ProcessEndPolicy.Trigger,
        deadline: Long,
        held: HeldBroadcast,
    ) {
        try {
            var decideBy = deadline
            if (trigger == ProcessEndPolicy.Trigger.ALARM_WORK_DONE) {
                // Hold the alarm broadcast open (the process cannot be frozen) while
                // bounded work runs; our own receiver does not count as "running" here.
                while (ProcessEndPolicy.decide(inputs(trigger, deadline).copy(receiverRunning = false)) ==
                    ProcessEndPolicy.Verdict.WAIT && SystemClock.elapsedRealtime() < deadline
                ) {
                    try {
                        Thread.sleep(ProcessEndPolicy.WAIT_POLL_MS)
                    } catch (_: InterruptedException) {
                        return
                    }
                }
                val finishedAt = held.finishOnce()
                // Another running component may postpone the alarm's end for
                // WAIT_MAX_MS counted from the FINISH (whoever made it: this thread or
                // the timer), not from the request: the hold may have used all of that,
                // and the finish can still be deferred behind QueuedWork (pending
                // preference writes a kill would lose).
                decideBy = finishedAt + ProcessEndPolicy.WAIT_MAX_MS
            }
            decideInTurn(trigger, decideBy)
        } finally {
            held.finishOnce()
            if (trigger == ProcessEndPolicy.Trigger.ALARM_WORK_DONE) alarmBroadcast.set(false)
        }
    }

    private fun decideInTurn(trigger: ProcessEndPolicy.Trigger, deadline: Long) {
        // The alarm receiver's request never gives up: nothing else ends that process.
        val givesUp = ProcessEndPolicy.givesUpAtDeadline(trigger)
        while (true) {
            while (true) {
                val i = inputs(trigger, deadline)
                if (ProcessEndPolicy.decide(i) != ProcessEndPolicy.Verdict.WAIT || (givesUp && i.waitedOut)) break
                try {
                    Thread.sleep(ProcessEndPolicy.pollMs(i.waitedOut))
                } catch (_: InterruptedException) {
                    return
                }
            }
            val since = lastImportanceReadAt.let { if (it < 0) null else SystemClock.elapsedRealtime() - it }
            val done = CountDownLatch(1)
            var settled = true
            main.postDelayed({
                try {
                    settled = endIfStillAllowed(trigger, deadline)
                } finally {
                    done.countDown()
                }
            }, ProcessEndPolicy.finalReadDelayMs(since))
            // The worker holds still until the main-thread step has run (however long the main
            // thread takes), so nothing else samples the system state meanwhile and that
            // step's verdict is never orphaned.
            try {
                done.await()
            } catch (_: InterruptedException) {
                return
            }
            // A WAIT at the final step with time left (a push callback began in the gap):
            // back to waiting against the ORIGINAL deadline, so the process still ends once
            // it is done. Whether the time is up is the final step's reading alone: the
            // same reading that admits the next screen, so a request never gives up
            // without that.
            if (settled) return
        }
    }

    /**
     * MAIN thread: fresh inputs (one real system-state read), then the kill in the same
     * message. False = still waiting with time left; true = this request is over.
     */
    private fun endIfStillAllowed(trigger: ProcessEndPolicy.Trigger, deadline: Long): Boolean {
        val i = inputs(trigger, deadline)
        val verdict = ProcessEndPolicy.decide(i)
        if (ProcessEndPolicy.endOutOfReach(i, trigger, verdict)) endOutOfReach = true
        when (verdict) {
            ProcessEndPolicy.Verdict.END -> {
                LogBuffer.append("D", "ProcessEnd", "app off screen and no Tor kept - ending the process")
                android.os.Process.killProcess(android.os.Process.myPid())
            }
            ProcessEndPolicy.Verdict.WAIT ->
                if (i.waitedOut && ProcessEndPolicy.givesUpAtDeadline(trigger)) {
                    LogBuffer.append("W", "ProcessEnd", "process kept - teardown not confirmed in time")
                }
            ProcessEndPolicy.Verdict.STAY -> LogBuffer.append(
                "D", "ProcessEnd",
                when {
                    i.keptTor -> "process kept - Tor kept warm"
                    i.anyActivityAlive || i.systemBringingAppForward -> "process kept - app on screen"
                    else -> "process kept"
                },
            )
        }
        return verdict != ProcessEndPolicy.Verdict.WAIT || (i.waitedOut && ProcessEndPolicy.givesUpAtDeadline(trigger))
    }

    /** ONE snapshot: one system-state read per decision round. */
    private fun inputs(trigger: ProcessEndPolicy.Trigger, deadline: Long): ProcessEndPolicy.Inputs {
        val importance = readImportance()
        return ProcessEndPolicy.Inputs(
            trigger = trigger,
            // Every caller runs after its work has returned (onCleared's lockSession;
            // TorKeepAlive.expire after its stopTor + releaseService; the alarm receiver's work).
            teardownComplete = true,
            keptTor = TorKeepAliveHolder.isKeeping,
            anyActivityAlive = liveActivities.get() > 0,
            // Foreground importance = the system has put (or is putting) this process on
            // screen: a TOP activity, possibly one whose launch is queued behind us. Any
            // doubt answers true (the process then stays).
            systemBringingAppForward = importance == null ||
                importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND,
            underInstrumentation = underInstrumentation,
            wipeInFlight = WipeEraseLatch.wipeInFlight,
            eraseUnresolved = WipeEraseLatch.unresolved,
            pushTeardownPending = VendorPush.lateSweepsPending(),
            keepAliveServicePending = TorKeepAliveService.startPending,
            torChildAlive = !TorChildLedger.noneAlive(),
            pushCallbackInFlight = pushCallbacksRunning.get() > 0,
            // Not yet back to cached = the system still counts a component running here
            // (for the alarm trigger: its broadcast is not finished). Doubt = running.
            receiverRunning = importance == null ||
                importance < ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED,
            alarmBroadcastOpen = alarmBroadcast.get(),
            waitedOut = SystemClock.elapsedRealtime() >= deadline,
            credentialChecked = credentialChecked,
        )
    }

    /** The system's importance of this process; null when unreadable. The only getMyMemoryState call. */
    private fun readImportance(): Int? = try {
        val info = ActivityManager.RunningAppProcessInfo()
        ActivityManager.getMyMemoryState(info)
        info.importance
    } catch (_: Exception) {
        null
    } finally {
        lastImportanceReadAt = SystemClock.elapsedRealtime()
    }
}
