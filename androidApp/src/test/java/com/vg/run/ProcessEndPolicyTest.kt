package com.vg.run

import com.vg.run.ProcessEndPolicy.Inputs
import com.vg.run.ProcessEndPolicy.Trigger
import com.vg.run.ProcessEndPolicy.Verdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The process-end rule (ProcessEndPolicy, owner order 2026-12-10): the process
 * ends once the app is off screen and no Tor is kept warm for it; never while
 * anything says the app is (about to be) on screen; never before bounded work
 * that must finish has finished; never while a wipe's erase is unresolved.
 */
class ProcessEndPolicyTest {

    /** Everything finished, nothing kept, nothing on screen: the one END case. */
    private fun quiet(trigger: Trigger = Trigger.SESSION_TEARDOWN) = Inputs(
        trigger = trigger,
        teardownComplete = true,
        keptTor = false,
        anyActivityAlive = false,
        systemBringingAppForward = false,
        underInstrumentation = false,
        wipeInFlight = false,
        eraseUnresolved = false,
        pushTeardownPending = false,
        keepAliveServicePending = false,
        torChildAlive = false,
        pushCallbackInFlight = false,
        receiverRunning = false,
        alarmBroadcastOpen = false,
    )

    private fun decide(i: Inputs) = ProcessEndPolicy.decide(i)

    @Test
    fun offScreen_noTorKept_teardownDone_ends() {
        assertEquals(Verdict.END, decide(quiet()))
    }

    @Test
    fun theKeepAliveEnd_runsTheIdenticalRule() {
        // Every single-flag variation answers the same for both triggers.
        val flips: List<(Inputs) -> Inputs> = listOf(
            { it },
            { it.copy(teardownComplete = false) },
            { it.copy(keptTor = true) },
            { it.copy(anyActivityAlive = true) },
            { it.copy(systemBringingAppForward = true) },
            { it.copy(underInstrumentation = true) },
            { it.copy(wipeInFlight = true) },
            { it.copy(eraseUnresolved = true) },
            { it.copy(pushTeardownPending = true) },
            { it.copy(keepAliveServicePending = true) },
            { it.copy(torChildAlive = true) },
        )
        for (f in flips) {
            assertEquals(
                decide(f(quiet(Trigger.SESSION_TEARDOWN))),
                decide(f(quiet(Trigger.KEEP_ALIVE_ENDED))),
            )
        }
    }

    // ---------------------------------------------------------------- STAY

    @Test
    fun aKeptTor_keepsTheProcess_theKeepAliveEndDecidesLater() {
        assertEquals(Verdict.STAY, decide(quiet().copy(keptTor = true)))
    }

    @Test
    fun neverAVisibleProcess_anActivityInstanceExists() {
        assertEquals(Verdict.STAY, decide(quiet().copy(anyActivityAlive = true)))
    }

    @Test
    fun neverAVisibleProcess_theSystemIsBringingItForward() {
        // The iOS trap: a re-tap whose launch is already decided but not delivered.
        assertEquals(Verdict.STAY, decide(quiet().copy(systemBringingAppForward = true)))
    }

    @Test
    fun visibilityWins_evenOverPendingWork() {
        // A returning user must never be made to wait for, or lose, the process.
        val i = quiet().copy(
            anyActivityAlive = true, wipeInFlight = true, pushTeardownPending = true,
            keepAliveServicePending = true, torChildAlive = true,
        )
        assertEquals(Verdict.STAY, decide(i))
    }

    @Test
    fun notBeforeTheTeardownHasFinished() {
        assertEquals(Verdict.STAY, decide(quiet().copy(teardownComplete = false)))
    }

    @Test
    fun neverUnderAnInstrumentationRunner() {
        assertEquals(Verdict.STAY, decide(quiet().copy(underInstrumentation = true)))
    }

    @Test
    fun anUnresolvedErase_keepsTheProcess_soItsRetryOnTheNextForegroundSurvives() {
        assertEquals(Verdict.STAY, decide(quiet().copy(eraseUnresolved = true)))
    }

    // ---------------------------------------------------------------- WAIT

    @Test
    fun aTorChildNotConfirmedGone_waits_neverOrphansTheBinary() {
        assertEquals(Verdict.WAIT, decide(quiet().copy(torChildAlive = true)))
    }

    @Test
    fun aWipeInFlight_waits_evenThoughItsLatchReadsUnresolved() {
        // WipeEraseLatch.unresolved is true while a wipe is in flight; the wait wins.
        assertEquals(Verdict.WAIT, decide(quiet().copy(wipeInFlight = true, eraseUnresolved = true)))
    }

    @Test
    fun thePushSdkLatePasses_waits() {
        assertEquals(Verdict.WAIT, decide(quiet().copy(pushTeardownPending = true)))
    }

    @Test
    fun theKeepAliveServiceStartOrStop_waits() {
        assertEquals(Verdict.WAIT, decide(quiet().copy(keepAliveServicePending = true)))
    }

    @Test
    fun theWaitIsBounded() {
        assertEquals(20_000L, ProcessEndPolicy.WAIT_MAX_MS)
        assert(ProcessEndPolicy.WAIT_POLL_MS in 1..ProcessEndPolicy.WAIT_MAX_MS)
    }

    // ------------------------------------------- ALARM_WORK_DONE + push in-flight (2026-12-10)

    /** The decision as shipped at 895a8014 (no push callback input). */
    private fun decide895(i: Inputs): Verdict = when {
        !i.teardownComplete || i.keptTor || i.anyActivityAlive ||
            i.systemBringingAppForward || i.underInstrumentation -> Verdict.STAY
        i.wipeInFlight || i.pushTeardownPending || i.keepAliveServicePending || i.torChildAlive -> Verdict.WAIT
        i.eraseUnresolved -> Verdict.STAY
        else -> Verdict.END
    }

    /** Every combination of the ten boolean inputs. */
    private fun everyCombination(trigger: Trigger, pushCallback: Boolean, receiver: Boolean = false): Sequence<Inputs> =
        (0 until (1 shl 10)).asSequence().map { m ->
            fun b(bit: Int) = (m shr bit) and 1 == 1
            Inputs(
                trigger = trigger,
                teardownComplete = b(0), keptTor = b(1), anyActivityAlive = b(2),
                systemBringingAppForward = b(3), underInstrumentation = b(4),
                wipeInFlight = b(5), eraseUnresolved = b(6), pushTeardownPending = b(7),
                keepAliveServicePending = b(8), torChildAlive = b(9),
                pushCallbackInFlight = pushCallback,
                receiverRunning = receiver,
                alarmBroadcastOpen = false,
            )
        }

    @Test
    fun withoutAPushCallback_everyTriggerDecidesExactlyAsThePhoneProvenRule() {
        for (t in Trigger.values()) {
            for (i in everyCombination(t, pushCallback = false)) {
                assertEquals("$i", decide895(i), decide(i))
            }
        }
    }

    @Test
    fun aPushCallbackRunning_turnsOnlyAnEndIntoAWait() {
        // A session teardown or keep-alive end while our FCM / UnifiedPush callback
        // posts its banner in the same process: wait, never kill the banner. A STAY
        // stays a STAY (visibility, kept Tor, unresolved erase).
        for (t in Trigger.values()) {
            for (i in everyCombination(t, pushCallback = true)) {
                val before = decide895(i)
                val expected = if (before == Verdict.END) Verdict.WAIT else before
                assertEquals("$i", expected, decide(i))
            }
        }
    }

    @Test
    fun theAlarmReceiver_endsItsProcessByTheSameRule() {
        val alarm = quiet(Trigger.ALARM_WORK_DONE)
        assertEquals(Verdict.END, decide(alarm))
        // The user taps the icon while the decision runs.
        assertEquals(Verdict.STAY, decide(alarm.copy(anyActivityAlive = true)))
        assertEquals(Verdict.STAY, decide(alarm.copy(systemBringingAppForward = true)))
        // An alarm into the keep-alive's process: the keep-alive's own end decides.
        assertEquals(Verdict.STAY, decide(alarm.copy(keptTor = true)))
    }

    @Test
    fun theAlarmWipe_keepsTheExistingRule() {
        // The deadline alarm wiped inside onReceive: a wipe still running WAITs, the
        // push SDK's late passes WAIT, an unresolved erase STAYs (its retry runs on the
        // next foreground of THIS process), and only a resolved erase ends.
        val alarm = quiet(Trigger.ALARM_WORK_DONE)
        assertEquals(Verdict.WAIT, decide(alarm.copy(wipeInFlight = true, eraseUnresolved = true)))
        assertEquals(Verdict.WAIT, decide(alarm.copy(pushTeardownPending = true)))
        assertEquals(Verdict.WAIT, decide(alarm.copy(pushTeardownPending = true, eraseUnresolved = true)))
        assertEquals(Verdict.STAY, decide(alarm.copy(eraseUnresolved = true)))
    }

    @Test
    fun theFinalRead_comesAfterThePlatformsCacheWindow() {
        // getMyMemoryState: RateLimitingCache(10 ms, 2 reads) in the platform sources.
        assertTrue(ProcessEndPolicy.FRESH_READ_GAP_MS > 10)
        assertEquals(ProcessEndPolicy.FRESH_READ_GAP_MS, ProcessEndPolicy.finalReadDelayMs(null))
        assertEquals(ProcessEndPolicy.FRESH_READ_GAP_MS, ProcessEndPolicy.finalReadDelayMs(0))
        assertEquals(ProcessEndPolicy.FRESH_READ_GAP_MS - 5, ProcessEndPolicy.finalReadDelayMs(5))
        assertEquals(0L, ProcessEndPolicy.finalReadDelayMs(ProcessEndPolicy.FRESH_READ_GAP_MS))
        assertEquals(0L, ProcessEndPolicy.finalReadDelayMs(500))
        assertEquals(ProcessEndPolicy.FRESH_READ_GAP_MS, ProcessEndPolicy.finalReadDelayMs(-3))
    }

    @Test
    fun theOlderTriggers_ignoreTheReceiverSignal_exactlyAsProvenOnPhones() {
        for (t in listOf(Trigger.SESSION_TEARDOWN, Trigger.KEEP_ALIVE_ENDED)) {
            for (i in everyCombination(t, pushCallback = false, receiver = true)) {
                assertEquals("$i", decide895(i), decide(i))
            }
        }
    }

    @Test
    fun theAlarmTrigger_waitsUntilItsBroadcastIsFinished() {
        // PendingResult.finish() defers sendFinished() while QueuedWork has pending
        // SharedPreferences writes: the system still reports a receiver running.
        for (i in everyCombination(Trigger.ALARM_WORK_DONE, pushCallback = false, receiver = true)) {
            val before = decide895(i)
            val expected = if (before == Verdict.STAY && !i.eraseUnresolved) Verdict.STAY
            else if (before == Verdict.STAY) {
                // STAY from the first clause wins; an unresolved erase is only reached after the waits.
                val firstClause = !i.teardownComplete || i.keptTor || i.anyActivityAlive ||
                    i.systemBringingAppForward || i.underInstrumentation
                if (firstClause) Verdict.STAY else Verdict.WAIT
            } else Verdict.WAIT
            assertEquals("$i", expected, decide(i))
        }
        assertEquals(Verdict.END, decide(quiet(Trigger.ALARM_WORK_DONE).copy(receiverRunning = false)))
    }

    @Test
    fun theAlarmRequest_neverGivesUp_theOthersDo() {
        assertFalse(ProcessEndPolicy.givesUpAtDeadline(Trigger.ALARM_WORK_DONE))
        assertTrue(ProcessEndPolicy.givesUpAtDeadline(Trigger.SESSION_TEARDOWN))
        assertTrue(ProcessEndPolicy.givesUpAtDeadline(Trigger.KEEP_ALIVE_ENDED))
        assertEquals(ProcessEndPolicy.WAIT_POLL_MS, ProcessEndPolicy.pollMs(waitedOut = false))
        assertEquals(1_000L, ProcessEndPolicy.pollMs(waitedOut = true))
    }

    @Test
    fun pastTheDeadline_anotherRunningComponent_noLongerPostponesTheAlarmsEnd() {
        // A push binding keeps the process above cached (receiverRunning) for 20 s per push.
        val bound = quiet(Trigger.ALARM_WORK_DONE).copy(receiverRunning = true)
        assertEquals(Verdict.WAIT, decide(bound))
        assertEquals(Verdict.END, decide(bound.copy(waitedOut = true)))
        // Everything else decides exactly as before the deadline: the app on screen and
        // a kept Tor stay, our own bounded work and a running push callback still wait.
        for (i in everyCombination(Trigger.ALARM_WORK_DONE, pushCallback = false, receiver = false) +
            everyCombination(Trigger.ALARM_WORK_DONE, pushCallback = true, receiver = false)) {
            assertEquals("$i", decide(i), decide(i.copy(receiverRunning = true, waitedOut = true)))
        }
        // Only the alarm's own request: a session teardown or keep-alive end inside an
        // open alarm broadcast still waits for it (and gives up at its own deadline).
        for (t in listOf(Trigger.SESSION_TEARDOWN, Trigger.KEEP_ALIVE_ENDED)) {
            val open = quiet(t).copy(alarmBroadcastOpen = true, receiverRunning = true)
            assertEquals(Verdict.WAIT, decide(open.copy(waitedOut = true)))
            assertEquals(decide(quiet(t)), decide(quiet(t).copy(waitedOut = true)))
        }
    }

    @Test
    fun whileTheAlarmBroadcastIsOpen_everyTrigger_waitsForIt() {
        // A session teardown or keep-alive end in the alarm's process must not kill
        // inside its unfinished broadcast.
        for (t in listOf(Trigger.SESSION_TEARDOWN, Trigger.KEEP_ALIVE_ENDED)) {
            for (i in everyCombination(t, pushCallback = false, receiver = true)) {
                val open = i.copy(alarmBroadcastOpen = true)
                val firstClause = !i.teardownComplete || i.keptTor || i.anyActivityAlive ||
                    i.systemBringingAppForward || i.underInstrumentation
                assertEquals("$open", if (firstClause) Verdict.STAY else Verdict.WAIT, decide(open))
            }
            // Open but the receiver is gone: the phone-proven verdict.
            for (i in everyCombination(t, pushCallback = false, receiver = false)) {
                assertEquals("$i", decide895(i), decide(i.copy(alarmBroadcastOpen = true)))
            }
        }
    }

    // ------------------------------------------------ a process where a credential was checked

    @Test
    fun withoutACredentialCheck_nothingChanges() {
        for (t in Trigger.values()) {
            for (i in everyCombination(t, pushCallback = false)) {
                if (!i.systemBringingAppForward) assertEquals("$i", decide(i), decide(i.copy(credentialChecked = true)))
            }
        }
    }

    @Test
    fun whereACredentialWasChecked_onScreenWithNoActivity_isWaitedOut_neverTakenAsAReturn() {
        // The screen that closed itself in onCreate has just gone: the system still
        // counts the process as on screen for a moment. Before the mark that was STAY
        // (request dropped, the old session's process kept).
        val tail = quiet().copy(systemBringingAppForward = true)
        assertEquals(Verdict.STAY, decide(tail))
        assertEquals(Verdict.WAIT, decide(tail.copy(credentialChecked = true)))
        // Once the system stops counting it: the one END case.
        assertEquals(Verdict.END, decide(quiet().copy(credentialChecked = true)))
    }

    @Test
    fun whereACredentialWasChecked_aLiveActivity_aKeptTor_orInstrumentation_stillKeepTheProcess() {
        for (t in Trigger.values()) {
            for (i in everyCombination(t, pushCallback = false)) {
                if (!i.teardownComplete || i.keptTor || i.anyActivityAlive || i.underInstrumentation) {
                    assertEquals("$i", Verdict.STAY, decide(i.copy(credentialChecked = true)))
                }
            }
        }
    }

    @Test
    fun whereACredentialWasChecked_itNeverTurnsAVerdictIntoEnd() {
        for (t in Trigger.values()) {
            for (i in everyCombination(t, pushCallback = false)) {
                if (decide(i) != Verdict.END) assertNotEquals("$i", Verdict.END, decide(i.copy(credentialChecked = true)))
            }
        }
    }

    // ------------------------------------------------ an end that cannot come

    @Test
    fun anEndIsOutOfReach_onlyAfterAWaitThatRanOut_orAnEraseThatStaysUnproven() {
        // The ordinary case: the process ends, or stays for a reason that passes by itself.
        assertFalse(ProcessEndPolicy.endOutOfReach(quiet(), Trigger.SESSION_TEARDOWN, Verdict.END))
        for (stays in listOf(
            quiet().copy(anyActivityAlive = true), quiet().copy(keptTor = true), quiet().copy(teardownComplete = false),
            quiet().copy(underInstrumentation = true), quiet().copy(systemBringingAppForward = true),
        )) {
            assertEquals("$stays", Verdict.STAY, decide(stays))
            assertFalse("$stays", ProcessEndPolicy.endOutOfReach(stays, stays.trigger, Verdict.STAY))
            // An erase that is unproven as well changes nothing while that reason holds.
            assertFalse(ProcessEndPolicy.endOutOfReach(stays.copy(eraseUnresolved = true), stays.trigger, Verdict.STAY))
        }
        // A wait that is still inside its time.
        val waiting = quiet().copy(torChildAlive = true)
        assertEquals(Verdict.WAIT, decide(waiting))
        assertFalse(ProcessEndPolicy.endOutOfReach(waiting, waiting.trigger, Verdict.WAIT))

        // Out of reach: the wait ran out (never for the alarm's request, which does not give up) ...
        val ranOut = waiting.copy(waitedOut = true)
        assertTrue(ProcessEndPolicy.endOutOfReach(ranOut, Trigger.SESSION_TEARDOWN, Verdict.WAIT))
        assertTrue(ProcessEndPolicy.endOutOfReach(ranOut, Trigger.KEEP_ALIVE_ENDED, Verdict.WAIT))
        assertFalse(ProcessEndPolicy.endOutOfReach(ranOut.copy(trigger = Trigger.ALARM_WORK_DONE), Trigger.ALARM_WORK_DONE, Verdict.WAIT))
        // ... on screen with no Activity for the whole wait counts the same (the user IS back) ...
        val onScreen = quiet().copy(systemBringingAppForward = true, credentialChecked = true, waitedOut = true)
        assertEquals(Verdict.WAIT, decide(onScreen))
        assertTrue(ProcessEndPolicy.endOutOfReach(onScreen, onScreen.trigger, Verdict.WAIT))
        // ... and an erase that stays unproven.
        val unproven = quiet().copy(eraseUnresolved = true)
        assertEquals(Verdict.STAY, decide(unproven))
        assertTrue(ProcessEndPolicy.endOutOfReach(unproven, unproven.trigger, Verdict.STAY))
    }
}
