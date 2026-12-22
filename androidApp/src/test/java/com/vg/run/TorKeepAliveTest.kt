package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The bounded Tor keep-alive (TorKeepAlive.kt) — hermetic: a fake scheduler
 * with a manual clock and a fake "Tor", no Android framework.
 *
 * Pins the four promises of the design:
 *  1. a new session that reclaims BEFORE expiry reuses the kept instance;
 *  2. expiry stops it (the preserving stop, never the discard), and the next
 *     session is told why it starts cold;
 *  3. MAXIMUM (and an unprovable tier) never keeps Tor alive;
 *  4. a wipe never keeps it alive, and discards (not merely stops) a kept one.
 */
class TorKeepAliveTest {

    private class FakeTor(val name: String)

    /** Manual-clock scheduler: [advance] fires every due task in order. */
    private class FakeScheduler {
        var now = 0L
        private val tasks = mutableListOf<Triple<Long, Int, () -> Unit>>()
        private var nextId = 0
        val pending: Int get() = tasks.size

        fun schedule(delayMs: Long, action: () -> Unit): () -> Unit {
            val id = nextId++
            tasks += Triple(now + delayMs, id, action)
            return { tasks.removeAll { it.second == id } }
        }

        fun advance(ms: Long) {
            now += ms
            while (true) {
                val due = tasks.filter { it.first <= now }.minByOrNull { it.first } ?: return
                tasks.remove(due)
                due.third()
            }
        }
    }

    private class Harness {
        val scheduler = FakeScheduler()
        val stopped = mutableListOf<FakeTor>()
        val discarded = mutableListOf<FakeTor>()
        var serviceReleases = 0
        val keeper = TorKeepAlive<FakeTor>(
            schedule = scheduler::schedule,
            stopTor = { stopped += it },
            discardTor = { discarded += it },
            releaseService = { serviceReleases++ },
        )
    }

    private val healthy: (FakeTor) -> Boolean = { true }

    // ------------------------------------------- over-age (S2 F4, 2026-11-06)

    /** The expiry timer runs on uptime; a sleep-inclusive clock that passed the
     *  window must refuse reuse even when the timer has not fired yet. */
    @Test
    fun reclaim_pastTheWindowOnTheSleepInclusiveClock_isExpired_evenIfTheTimerHasNotFired() {
        val scheduler = FakeScheduler()
        val stopped = mutableListOf<FakeTor>()
        var wall = 0L
        var releases = 0
        val keeper = TorKeepAlive<FakeTor>(
            schedule = scheduler::schedule,
            stopTor = { stopped += it },
            discardTor = { },
            releaseService = { releases++ },
            nowMs = { wall },
        )
        val tor = FakeTor("t1")
        assertTrue(keeper.arm())
        assertTrue(keeper.park(tor, connected = true))
        // The device slept: uptime (the scheduler) barely moved, wall time ran on.
        scheduler.advance(1_000)
        wall = TorKeepAlive.KEEP_ALIVE_MS + 1

        val r = keeper.reclaim(healthy)

        assertEquals(TorKeepAlive.Reclaim.Expired, r)
        assertEquals("the over-age child is stopped, not adopted", listOf(tor), stopped)
        assertEquals(1, releases)
        assertEquals(TorKeepAlive.State.IDLE, keeper.state)
    }

    @Test
    fun reclaim_insideTheWindowOnTheSleepInclusiveClock_stillReuses() {
        val scheduler = FakeScheduler()
        var wall = 0L
        val keeper = TorKeepAlive<FakeTor>(
            schedule = scheduler::schedule,
            stopTor = { },
            discardTor = { },
            releaseService = { },
            nowMs = { wall },
        )
        val tor = FakeTor("t1")
        keeper.arm()
        keeper.park(tor, connected = true)
        wall = TorKeepAlive.KEEP_ALIVE_MS
        assertTrue(keeper.reclaim(healthy) is TorKeepAlive.Reclaim.Warm)
    }

    /** The wake lock is bounded to the window and released with the service. */
    @Test
    fun holder_holdsATimedPartialWakeLock_releasedWithTheService() {
        val holder = stripComments(SourcePins.text("androidApp/src/main/java/com/vg/run/TorKeepAliveHolder.kt"))
        assertTrue(holder.contains("PowerManager.PARTIAL_WAKE_LOCK"))
        assertTrue("timed to the window, never open-ended", holder.contains("wl.acquire(TorKeepAlive.KEEP_ALIVE_MS)"))
        assertFalse("never an untimed acquire", Regex("""\.acquire\(\s*\)""").containsMatchIn(holder))
        assertTrue("not reference-counted, so one release is final", holder.contains("setReferenceCounted(false)"))
        val release = holder.indexOf("releaseService = {")
        assertTrue(release >= 0 && holder.indexOf("releaseWakeLock()", release) in release until holder.indexOf("TorKeepAliveService.release()", release))
        assertTrue("the keeper reads the sleep-inclusive clock", holder.contains("nowMs = { SystemClock.elapsedRealtime() }"))
        assertTrue(SourcePins.text("androidApp/src/main/AndroidManifest.xml").contains("android.permission.WAKE_LOCK\""))
    }

    // ---------------------------------------------------------------- 1. reuse

    @Test
    fun attachBeforeExpiry_reusesTheKeptInstance_andEndsTheKeepAlive() {
        val h = Harness()
        val tor = FakeTor("t1")
        assertTrue(h.keeper.arm())
        assertTrue(h.keeper.park(tor, connected = true))
        h.scheduler.advance(TorKeepAlive.KEEP_ALIVE_MS - 1)

        val r = h.keeper.reclaim(healthy)

        assertTrue(r is TorKeepAlive.Reclaim.Warm)
        assertTrue((r as TorKeepAlive.Reclaim.Warm).tor === tor)
        assertEquals(TorKeepAlive.State.IDLE, h.keeper.state)
        assertEquals("timer cancelled on reclaim", 0, h.scheduler.pending)
        assertEquals("service released exactly once", 1, h.serviceReleases)
        // The (cancelled) timer can never stop the adopted instance later.
        h.scheduler.advance(10 * TorKeepAlive.KEEP_ALIVE_MS)
        assertTrue(h.stopped.isEmpty())
        assertTrue(h.discarded.isEmpty())
    }

    @Test
    fun reclaim_ofAnInstanceThatDiedWhileParked_stopsIt_andReportsExpired() {
        val h = Harness()
        val tor = FakeTor("t1")
        h.keeper.arm()
        h.keeper.park(tor, connected = true)

        val r = h.keeper.reclaim { false }

        assertEquals(TorKeepAlive.Reclaim.Expired, r)
        assertEquals("stopped BEFORE the caller's cold start can race it", listOf(tor), h.stopped)
        assertEquals(1, h.serviceReleases)
    }

    @Test
    fun reclaim_withNothingKept_isCold() {
        val h = Harness()
        assertEquals(TorKeepAlive.Reclaim.Cold, h.keeper.reclaim(healthy))
        assertEquals(0, h.serviceReleases)
    }

    /** A new session that starts before the old one parked (fast return): the
     *  pending arm is dropped, and the late park is refused ⇒ caller stops. */
    @Test
    fun reclaimWhileOnlyArmed_dropsTheArm_andALateParkIsRefused() {
        val h = Harness()
        h.keeper.arm()
        assertEquals(TorKeepAlive.Reclaim.Cold, h.keeper.reclaim(healthy))
        assertEquals(1, h.serviceReleases)
        assertFalse(h.keeper.park(FakeTor("late"), connected = true))
        assertEquals(TorKeepAlive.State.IDLE, h.keeper.state)
    }

    // --------------------------------------------------------------- 2. expiry

    @Test
    fun expiry_stopsTheKeptInstance_withThePreservingStop() {
        val h = Harness()
        val tor = FakeTor("t1")
        h.keeper.arm()
        h.keeper.park(tor, connected = true)

        h.scheduler.advance(TorKeepAlive.KEEP_ALIVE_MS)

        assertEquals(listOf(tor), h.stopped)
        assertTrue("expiry is not a wipe", h.discarded.isEmpty())
        assertEquals(TorKeepAlive.State.IDLE, h.keeper.state)
        assertEquals(1, h.serviceReleases)
        // The next session learns why it starts cold — once.
        assertEquals(TorKeepAlive.Reclaim.Expired, h.keeper.reclaim(healthy))
        assertEquals(TorKeepAlive.Reclaim.Cold, h.keeper.reclaim(healthy))
    }

    @Test
    fun theWindowIsMeasuredFromArm_notFromPark() {
        val h = Harness()
        val tor = FakeTor("t1")
        h.keeper.arm()
        h.scheduler.advance(30_000)
        h.keeper.park(tor, connected = true)
        h.scheduler.advance(TorKeepAlive.KEEP_ALIVE_MS - 30_000)
        assertEquals(listOf(tor), h.stopped)
    }

    @Test
    fun systemTimeout_actsLikeExpiry_andIsIdempotent() {
        val h = Harness()
        val tor = FakeTor("t1")
        h.keeper.arm()
        h.keeper.park(tor, connected = true)
        h.keeper.expire()          // Service.onTimeout
        h.keeper.expire()          // …and the onDestroy that follows
        h.scheduler.advance(TorKeepAlive.KEEP_ALIVE_MS)
        assertEquals(listOf(tor), h.stopped)
        assertEquals(1, h.serviceReleases)
    }

    @Test
    fun aNotConnectedInstanceIsNeverKept() {
        val h = Harness()
        h.keeper.arm()
        assertFalse(h.keeper.park(FakeTor("boot"), connected = false))
        assertEquals(TorKeepAlive.State.IDLE, h.keeper.state)
        assertEquals("the arm's service is released at once", 1, h.serviceReleases)
        assertEquals(0, h.scheduler.pending)
    }

    @Test
    fun parkWithoutArm_isRefused() {
        val h = Harness()
        assertFalse(h.keeper.park(FakeTor("t"), connected = true))
        assertEquals(0, h.serviceReleases)
    }

    @Test
    fun theWindowIsTwoMinutes() {
        assertEquals(120_000L, TorKeepAlive.KEEP_ALIVE_MS)
    }

    // ------------------------------------------------------------ 3. tier gate

    @Test
    fun aSessionAnswerOfNo_refuses_whateverTheLiveReadSays() {
        // A session on the passphrase tier, or one whose tier is being written right now
        // (the live read may still show the old tier): no Tor is kept.
        for (live in listOf(
            ProtectionLevelRead.Present(ProtectionLevel.CASUAL), ProtectionLevelRead.Present(ProtectionLevel.PRIVATE),
            ProtectionLevelRead.Absent, ProtectionLevelRead.Unreadable,
        )) {
            assertFalse("$live", TorKeepAlive.shouldKeepAlive(false, true, true, live, sessionTierAllowed = false))
        }
        // And every Android tier write passes the one seam that takes the answer with it:
        // no while the write is under way, then the stored tier's.
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        val rearm = vm.substringAfter("fun rearmInactivityAlarm(atLeast: ProtectionLevel? = null) {").substringBefore("\n    }")
        assertTrue(rearm.trimStart().startsWith("sessionTierAllowsKeepAlive = if (atLeast != null) false else sessionKeepAliveAnswer()"))
        // A tier that does not read is unknown, not a no: the live read at backgrounding
        // then decides alone (and refuses when it does not read either).
        val answer = vm.substringAfter("private fun sessionKeepAliveAnswer(): Boolean? =").substringBefore("\n        }")
        assertTrue(answer.contains("is ProtectionLevelRead.Unreadable -> null"))
        assertTrue(answer.contains("else -> TorKeepAlive.tierAllowsKeepAlive(read)"))
        assertTrue("written off the main thread by a commit's last step", vm.contains("@Volatile\n    private var sessionTierAllowsKeepAlive: Boolean? = null"))
        // The settings screen says no on the main thread at the tap, before a credential
        // chain or a commit off the main thread can let a background read the old tier.
        val screen = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ProtectionLevelSettingsScreen.kt")
        val veto = screen.indexOf("viewModel.vetoTorKeepAliveForTierChange()")
        assertTrue(veto in 0 until screen.indexOf("phase = LevelChangePhase.CHANGE_CRED"))
        assertTrue(veto < screen.indexOf("viewModel.viewModelScope.launch {", veto))
        assertEquals(1, screen.split("viewModel.vetoTorKeepAliveForTierChange()").size - 1)
        assertFalse("no dispatch between the tap's decisions and the no", screen.substring(screen.lastIndexOf("val needPassphrase", veto), veto).contains("withContext("))
    }

    @Test
    fun maximumTier_bypassesTheKeepAlive() {
        assertFalse(
            TorKeepAlive.shouldKeepAlive(
                isWipe = false, torConnected = true, notKnownWedged = true,
                liveTier = ProtectionLevelRead.Present(ProtectionLevel.MAXIMUM),
                sessionTierAllowed = true,
            ),
        )
    }

    @Test
    fun lowerTiers_keepAlive_whenConnected() {
        for (level in listOf(ProtectionLevel.CASUAL, ProtectionLevel.PRIVATE)) {
            assertTrue(
                level.name,
                TorKeepAlive.shouldKeepAlive(
                    isWipe = false, torConnected = true, notKnownWedged = true,
                    liveTier = ProtectionLevelRead.Present(level), sessionTierAllowed = null,
                ),
            )
        }
        assertTrue(
            "legacy never-chosen tier keeps today's constants",
            TorKeepAlive.shouldKeepAlive(false, true, true, ProtectionLevelRead.Absent, null),
        )
    }

    @Test
    fun damagedTier_failsSecure() {
        assertFalse(TorKeepAlive.shouldKeepAlive(false, true, true, ProtectionLevelRead.Damaged, true))
    }

    @Test
    fun unreadableTier_fallsBackToTheUnlockTimeDecision_andRefusesWithoutOne() {
        assertTrue(TorKeepAlive.shouldKeepAlive(false, true, true, ProtectionLevelRead.Unreadable, true))
        assertFalse(TorKeepAlive.shouldKeepAlive(false, true, true, ProtectionLevelRead.Unreadable, false))
        assertFalse(TorKeepAlive.shouldKeepAlive(false, true, true, ProtectionLevelRead.Unreadable, null))
    }

    @Test
    fun notConnected_bypassesTheKeepAlive() {
        assertFalse(
            TorKeepAlive.shouldKeepAlive(
                isWipe = false, torConnected = false, notKnownWedged = true,
                liveTier = ProtectionLevelRead.Present(ProtectionLevel.CASUAL), sessionTierAllowed = true,
            ),
        )
    }

    /** "Tor failing → restart the app": a session that never reached the relay
     *  must not hand its (possibly wedged) daemon to the next one. */
    @Test
    fun aSessionThatNeverReachedTheRelay_bypassesTheKeepAlive() {
        assertFalse(
            TorKeepAlive.shouldKeepAlive(
                isWipe = false, torConnected = true, notKnownWedged = false,
                liveTier = ProtectionLevelRead.Present(ProtectionLevel.CASUAL), sessionTierAllowed = true,
            ),
        )
    }

    // ------------------------------------------------------------------ 4. wipe

    @Test
    fun wipe_bypassesTheKeepAlive() {
        assertFalse(
            TorKeepAlive.shouldKeepAlive(
                isWipe = true, torConnected = true, notKnownWedged = true,
                liveTier = ProtectionLevelRead.Present(ProtectionLevel.CASUAL), sessionTierAllowed = true,
            ),
        )
    }

    @Test
    fun wipe_discardsAKeptInstance_neverTheMerePreservingStop() {
        val h = Harness()
        val tor = FakeTor("t1")
        h.keeper.arm()
        h.keeper.park(tor, connected = true)

        h.keeper.discard()

        assertEquals(listOf(tor), h.discarded)
        assertTrue(h.stopped.isEmpty())
        assertEquals(TorKeepAlive.State.IDLE, h.keeper.state)
        assertEquals(0, h.scheduler.pending)
        assertEquals(1, h.serviceReleases)
        // Nothing survives into the next session — not even the "expired" note.
        assertEquals(TorKeepAlive.Reclaim.Cold, h.keeper.reclaim(healthy))
        h.scheduler.advance(TorKeepAlive.KEEP_ALIVE_MS)
        assertTrue(h.stopped.isEmpty())
    }

    @Test
    fun wipe_withNothingKept_isANoOp() {
        val h = Harness()
        h.keeper.discard()
        assertEquals(0, h.serviceReleases)
        assertTrue(h.discarded.isEmpty())
    }

    // ---------------------------------------------------------- session hooks

    @Test
    fun hooks_areInertWhenUnbound_andFollowTheBoundSession() {
        val hooks = TorSessionHooks()
        assertNull("no descriptor hedge without a session", hooks.descriptorHedge())
        assertTrue("hung-circuit rung inert without a session", hooks.hsCircuitAnswered())
        hooks.onNewCircuitAccepted() // no-op, must not throw

        val oldSession = Any()
        val newSession = Any()
        var newCircuits = 0
        val oldHedge = DescriptorHedge()
        val newHedge = DescriptorHedge()
        hooks.bind(oldSession, { oldHedge }, { newCircuits += 100 }, { true })
        hooks.bind(newSession, { newHedge }, { newCircuits++ }, { false })
        assertSame("a kept Tor drives the NEW session's hedge (fresh budget)", newHedge, hooks.descriptorHedge())
        // The OLD session's late teardown must not unbind the new one.
        hooks.unbind(oldSession)
        assertTrue(hooks.isBound)
        hooks.onNewCircuitAccepted()
        assertEquals(1, newCircuits)
        assertFalse(hooks.hsCircuitAnswered())
        hooks.unbind(newSession)
        assertFalse(hooks.isBound)
        assertNull(hooks.descriptorHedge())
        assertTrue(hooks.hsCircuitAnswered())
    }

    // ------------------------------------------- no identifier in the phrases

    @Test
    fun panelPhrases_carryNoIdentifier_andSurviveRedaction() {
        for (p in listOf(TorKeepAlive.PHRASE_REUSED, TorKeepAlive.PHRASE_EXPIRED)) {
            ConnectionLog.clear()
            ConnectionLog.append(ConnectionLog.Kind.TOR, p)
            val line = ConnectionLog.lines.value.single()
            ConnectionLog.clear()
            assertEquals("redact() must leave a fixed phrase untouched", p, line.text)
            assertEquals("deliberately uncoded (relay allowlist unchanged)", null, line.code)
            assertFalse(p, Regex("\\d").containsMatchIn(p))
            assertFalse(p, p.contains(".onion"))
        }
    }

    // ------------------------------------------------- wiring (source-level)

    private fun src(path: String) = File(repoRoot(), path).readText()

    @Test
    fun wiring_lockSessionHandsOverInsteadOfStopping_andWipesDiscard() {
        val vm = src(SourcePins.RUN_VIEW_MODEL)
        assertTrue(vm.contains("if (!TorKeepAliveHolder.parkOnTeardown(tor, connected)) tor.stop()"))
        assertTrue(vm.contains("TorKeepAliveHolder.hooks.unbind(this)"))
        assertTrue("the emergency wipe keeps its discard", vm.contains("torManager?.stopAndDiscardState()"))
        val wipe = src(SourcePins.WIPE_ROUTINE)
        assertTrue(wipe.contains("TorKeepAliveHolder.discardForWipe()"))
        assertTrue(
            "the discard must precede the tor_direct deletion",
            wipe.indexOf("TorKeepAliveHolder.discardForWipe()") <
                wipe.indexOf("""java.io.File(context.filesDir, "tor_direct").deleteRecursively()"""),
        )
        val activity = src(SourcePins.MAIN_ACTIVITY)
        assertTrue(
            "arm before the teardown starts",
            activity.indexOf(".armTorKeepAliveOnBackground()") in 0 until
                activity.lastIndexOf("finishAndRemoveTask()"),
        )
        val manifest = src("androidApp/src/main/AndroidManifest.xml")
        assertTrue(manifest.contains("android:foregroundServiceType=\"shortService\""))
        assertTrue(manifest.contains("android.permission.FOREGROUND_SERVICE\""))
    }

    // ------------------- the process end at the keep-alive's end (2026-12-10)

    private class EndHarness(var wall: Long = 0L) {
        val scheduler = FakeScheduler()
        val events = mutableListOf<String>()
        val keeper = TorKeepAlive<FakeTor>(
            schedule = scheduler::schedule,
            stopTor = { events += "stop:${it.name}" },
            discardTor = { events += "discard:${it.name}" },
            releaseService = { events += "release" },
            nowMs = { wall },
            onEndedWithoutReuse = { events += "end" },
        )
    }

    @Test
    fun expiry_reportsTheEnd_once_afterTheTorStopAndTheServiceRelease() {
        val h = EndHarness()
        h.keeper.arm()
        h.keeper.park(FakeTor("t1"), connected = true)
        h.scheduler.advance(TorKeepAlive.KEEP_ALIVE_MS)
        assertEquals(listOf("release", "stop:t1", "end"), h.events)
        h.keeper.expire()   // a late OS end of the same arm
        assertEquals("reported exactly once", 1, h.events.count { it == "end" })
    }

    @Test
    fun anArmThatNeverParked_stillReportsTheEndAtExpiry() {
        val h = EndHarness()
        h.keeper.arm()
        h.keeper.expire()   // e.g. the service's onTimeout / onDestroy
        assertEquals(listOf("release", "end"), h.events)
    }

    @Test
    fun aWarmReturn_keepsTheProcess_andAWipeIsNotAKeepAliveEnd() {
        val h = EndHarness()
        h.keeper.arm()
        h.keeper.park(FakeTor("t1"), connected = true)
        assertTrue(h.keeper.reclaim(healthy) is TorKeepAlive.Reclaim.Warm)
        h.keeper.arm()
        h.keeper.park(FakeTor("t2"), connected = true)
        h.keeper.discard()
        assertFalse("neither reuse nor a wipe reports the end", h.events.contains("end"))
    }

    @Test
    fun aShortenedWindow_isWhatTheTimerAndTheReuseCheckUse() {
        val h = EndHarness()
        assertTrue(h.keeper.arm(windowMs = 30_000L))
        h.keeper.park(FakeTor("t1"), connected = true)
        h.wall = 30_001L
        assertEquals("past the shortened window: no reuse", TorKeepAlive.Reclaim.Expired, h.keeper.reclaim(healthy))
        val h2 = EndHarness()
        h2.keeper.arm(windowMs = 30_000L)
        h2.scheduler.advance(30_000L)
        assertTrue("the timer fires at the shortened window", h2.events.contains("end"))
    }

    @Test
    fun anArmNeverExceedsTheKeepAliveWindow() {
        val h = EndHarness()
        h.keeper.arm(windowMs = TorKeepAlive.KEEP_ALIVE_MS * 10)
        h.scheduler.advance(TorKeepAlive.KEEP_ALIVE_MS)
        assertTrue(h.events.contains("end"))
    }

    @Test
    fun residueCap_backgroundingAnUnlockedSession_getsTheFullWindow() {
        assertEquals(
            TorKeepAlive.KEEP_ALIVE_MS,
            TorKeepAlive.windowFor(nowMs = 500_000L, sessionUnlockedNow = true, lastUnlockedLockAtMs = 10L),
        )
    }

    @Test
    fun residueCap_quickReturnsOnlyGetWhatIsLeft_measuredFromTheLastUnlockedLock() {
        val lock = 1_000_000L
        assertEquals(90_000L, TorKeepAlive.windowFor(lock + 30_000L, sessionUnlockedNow = false, lastUnlockedLockAtMs = lock))
        assertEquals(TorKeepAlive.MIN_WINDOW_MS,
            TorKeepAlive.windowFor(lock + TorKeepAlive.RESIDUE_CAP_MS - TorKeepAlive.MIN_WINDOW_MS, false, lock))
        assertNull("under the floor: refuse, the process ends with the teardown",
            TorKeepAlive.windowFor(lock + TorKeepAlive.RESIDUE_CAP_MS - TorKeepAlive.MIN_WINDOW_MS + 1, false, lock))
        assertNull(TorKeepAlive.windowFor(lock + 10 * TorKeepAlive.RESIDUE_CAP_MS, false, lock))
    }

    @Test
    fun residueCap_aProcessThatNeverUnlocked_isBoundedPerStretchOnly() {
        assertEquals(TorKeepAlive.KEEP_ALIVE_MS, TorKeepAlive.windowFor(123L, sessionUnlockedNow = false, lastUnlockedLockAtMs = null))
    }

    @Test
    fun wiring_theCapIsFedByTheUnlockedLock_andTheEndReachesTheProcessEndSeam() {
        val vm = stripComments(src(SourcePins.RUN_VIEW_MODEL))
        val lock = functionBody(vm, "private fun lockSession(stopTor: Boolean) {")
        assertTrue(lock.contains("if (debugLogWasOpen) TorKeepAliveHolder.noteUnlockedSessionLocked()"))
        assertTrue(vm.contains("TorKeepAliveHolder.armOnBackground(getApplication(), sessionUnlockedNow = vault != null)"))
        val holder = stripComments(src("androidApp/src/main/java/com/vg/run/TorKeepAliveHolder.kt"))
        assertTrue(holder.contains("ProcessEnd.afterTeardown(it, ProcessEndPolicy.Trigger.KEEP_ALIVE_ENDED)"))
        assertTrue("the arm uses the capped window", holder.contains("keeper.arm(windowMs)"))
        val service = stripComments(src("androidApp/src/main/java/com/vg/run/TorKeepAliveService.kt"))
        assertTrue("a delivered, stopped service is never restarted", service.contains("return START_NOT_STICKY"))
        assertTrue(functionBody(service, "override fun onDestroy()").contains("startPending = false"))
    }
}
