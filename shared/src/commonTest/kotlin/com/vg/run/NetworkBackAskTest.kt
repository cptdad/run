package com.vg.run

import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * "Network back: ask the relay now" ([NetworkBackAsk], 2026-12-09): one ask per
 * restore event, only for an open session on a Connected Tor with a usable port and
 * a network; the control loop's idle wait is woken through [UnreadSweepWake].
 */
class NetworkBackAskTest {

    private var now = 9_000_000L

    @BeforeTest
    fun setUp() {
        SocksPortRedirect.reset()
        UnreadSweepWake.clear()
        UnreadSweepWake.clockMs = { now }
    }

    @AfterTest
    fun tearDown() {
        SocksPortRedirect.reset()
        UnreadSweepWake.clear()
        UnreadSweepWake.clockMs = { GroupUnreadTally.monotonicNowMs() }
    }

    private fun ask(
        trigger: NetworkBackAsk.Trigger = NetworkBackAsk.Trigger.TOR_NETWORK_ON,
        skip: NetworkRestoreKick.SkipReason? = null,
        sessionOpen: Boolean = true,
        torConnected: Boolean = true,
        networkUp: Boolean = true,
        portUsable: Boolean = true,
    ) = NetworkBackAsk.shouldAsk(trigger, skip, sessionOpen, torConnected, networkUp, portUsable)

    @Test
    fun holdEnded_asks() {
        assertTrue(ask())
    }

    @Test
    fun neverWithoutSession_tor_network_orPort() {
        assertFalse(ask(sessionOpen = false), "vault locked / move freeze / no transport")
        assertFalse(ask(torConnected = false), "Tor not Connected")
        assertFalse(ask(networkUp = false), "the network is down again")
        assertFalse(ask(portUsable = false), "the SOCKS port is blocked")
        for (t in NetworkBackAsk.Trigger.entries) {
            assertFalse(ask(trigger = t, sessionOpen = false))
        }
    }

    @Test
    fun restore_asksAfterItsToggle_orWhenAGuardWasAlreadyUp() {
        assertTrue(ask(NetworkBackAsk.Trigger.RESTORE, skip = null), "the toggle completed")
        assertTrue(ask(NetworkBackAsk.Trigger.RESTORE, NetworkRestoreKick.SkipReason.GUARD_ALREADY_UP))
    }

    @Test
    fun restore_afterTheHoldEnded_doesNotAskAgain_norForAnyOtherSkip() {
        for (skip in NetworkRestoreKick.SkipReason.entries) {
            val expected = skip == NetworkRestoreKick.SkipReason.GUARD_ALREADY_UP
            assertEquals(expected, ask(NetworkBackAsk.Trigger.RESTORE, skip), "skip $skip")
        }
        assertFalse(ask(NetworkBackAsk.Trigger.RESTORE, NetworkRestoreKick.SkipReason.TOR_NETWORK_ON),
            "one ask per restore event: the hold's end already asked")
    }

    @Test
    fun portUsable_followsTheRedirect() {
        assertFalse(NetworkBackAsk.portUsable(0), "no port handed out")
        assertTrue(NetworkBackAsk.portUsable(40_001))
        SocksPortRedirect.beginMove(40_001)
        assertFalse(NetworkBackAsk.portUsable(40_001), "blocked from the =1 on")
        assertTrue(SocksPortRedirect.completeMove(40_001, 40_002))
        assertTrue(NetworkBackAsk.portUsable(40_001), "re-pointed after the readback")
    }

    @Test
    fun ask_wakesTheIdleControlWait_inASession_andNotDuringASweep() {
        // Before the session's first sweep: not armed, nothing to wake.
        NetworkBackAsk.ask()
        assertFalse(UnreadSweepWake.due())
        // A sweep in flight already carries requests on the new port: no repeat.
        UnreadSweepWake.sweepStarted()
        NetworkBackAsk.ask()
        UnreadSweepWake.sweepEnded()
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        assertFalse(UnreadSweepWake.due(), "an ask during a running sweep is dropped")
        // Idle between sweeps: woken (after the existing floor).
        NetworkBackAsk.ask()
        assertTrue(UnreadSweepWake.due())
        UnreadSweepWake.sweepStarted()
        UnreadSweepWake.sweepEnded()
        now += UnreadSweepWake.MIN_GAP_AFTER_SWEEP_MS
        assertFalse(UnreadSweepWake.due(), "served once")
    }

    @Test
    fun phraseIsFixed_andCarriesNoNumberOrAddress() {
        assertEquals("network back: asking the relay now", NetworkBackAsk.PHRASE)
        assertFalse(NetworkBackAsk.PHRASE.any { it.isDigit() })
    }
}
