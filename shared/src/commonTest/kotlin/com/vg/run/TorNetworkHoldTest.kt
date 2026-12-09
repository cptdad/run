package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// TorNetworkHold (2026-12-09): Tor's network access follows the phone's network.
// The shared decision both platforms' owners act on.
// ---------------------------------------------------------------------------

class TorNetworkHoldTest {

    private val off = TorNetworkHold.Step.SWITCH_OFF
    private val on = TorNetworkHold.Step.SWITCH_ON
    private val stay = TorNetworkHold.Step.STAY

    @Test
    fun noNetwork_connectedTor_switchesOff_once() {
        val h = TorNetworkHold()
        assertEquals(off, h.next(networkUp = false, torConnected = true))
        assertTrue(h.isHeld)
        // A second loss report (or the re-check) during the same outage: nothing more.
        assertEquals(stay, h.next(networkUp = false, torConnected = true))
    }

    @Test
    fun networkStillUp_neverSwitchesOff() {
        // A Wi-Fi -> mobile switch: the owner reports networkUp = true.
        val h = TorNetworkHold()
        assertEquals(stay, h.next(networkUp = true, torConnected = true))
        assertFalse(h.isHeld)
    }

    @Test
    fun torNotConnected_isLeftAlone() {
        // Still bootstrapping (or no control channel): the bootstrap rungs own it.
        val h = TorNetworkHold()
        assertEquals(stay, h.next(networkUp = false, torConnected = false))
        assertFalse(h.isHeld)
    }

    @Test
    fun networkBack_switchesOn_once_andOnlyOurOwnHold() {
        val h = TorNetworkHold()
        h.next(networkUp = false, torConnected = true)
        assertEquals(on, h.next(networkUp = true, torConnected = true))
        assertFalse(h.isHeld)
        // The re-check or a duplicate callback after that: nothing.
        assertEquals(stay, h.next(networkUp = true, torConnected = true))
    }

    @Test
    fun networkBack_withoutOurHold_neverSwitchesOn() {
        // Another owner's DisableNetwork (start-up, a kick) is never touched.
        val h = TorNetworkHold()
        assertEquals(stay, h.next(networkUp = true, torConnected = false))
        assertEquals(stay, h.next(networkUp = true, torConnected = true))
    }

    @Test
    fun switchOn_doesNotNeedAConnectedTor() {
        // The hold is undone whatever Tor's state became meanwhile: a network is up.
        val h = TorNetworkHold()
        h.next(networkUp = false, torConnected = true)
        assertEquals(on, h.next(networkUp = true, torConnected = false))
    }

    @Test
    fun refusedOff_dropsTheHold_soNothingIsSwitchedOnLater() {
        val h = TorNetworkHold()
        h.next(networkUp = false, torConnected = true)
        h.offNotApplied()
        assertFalse(h.isHeld)
        assertEquals(stay, h.next(networkUp = true, torConnected = true))
    }

    @Test
    fun failedOn_keepsTheHold_theRecheckRetries_andLogsOncePerHold() {
        val h = TorNetworkHold()
        h.next(networkUp = false, torConnected = true)
        assertEquals(on, h.next(networkUp = true, torConnected = true))
        assertTrue(h.onNotApplied())          // first failure: logged
        assertTrue(h.isHeld)
        assertEquals(on, h.next(networkUp = true, torConnected = true))   // the re-check
        assertFalse(h.onNotApplied())         // same hold: not logged again
        assertEquals(on, h.next(networkUp = true, torConnected = true))
        assertFalse(h.isHeld)
        // A new outage is a new hold: its first failure is logged again.
        assertEquals(off, h.next(networkUp = false, torConnected = true))
        assertEquals(on, h.next(networkUp = true, torConnected = true))
        assertTrue(h.onNotApplied())
    }

    @Test
    fun flapping_alternatesInDecisionOrder() {
        // Off, on, off, on: each decision is booked at once, so the commands go out
        // in the order decided even while earlier replies are still in flight.
        val h = TorNetworkHold()
        assertEquals(off, h.next(false, true))
        assertEquals(on, h.next(true, true))
        assertEquals(off, h.next(false, true))
        assertEquals(on, h.next(true, true))
        assertFalse(h.isHeld)
    }

    @Test
    fun clear_forgetsTheHold() {
        val h = TorNetworkHold()
        h.next(networkUp = false, torConnected = true)
        h.clear()
        assertFalse(h.isHeld)
        assertEquals(stay, h.next(networkUp = true, torConnected = true))
    }

    @Test
    fun phrases_areFixed_andCarryNoNumbersOrIdentifiers() {
        for (p in listOf(
            TorNetworkHold.OFF_PHRASE, TorNetworkHold.ON_PHRASE, TorNetworkHold.CHECK_ON_PHRASE,
            TorNetworkHold.OFF_FAILED_PHRASE, TorNetworkHold.ON_FAILED_PHRASE,
        )) {
            assertTrue(p.startsWith("network "), p)
            assertFalse(p.any { it.isDigit() }, p)
            assertFalse(p.contains(".onion") || Regex("""\w:\w""").containsMatchIn(p), p)
        }
        assertEquals("network lost: Tor network access off", TorNetworkHold.OFF_PHRASE)
        assertEquals("network back: Tor network access on", TorNetworkHold.ON_PHRASE)
        assertEquals(
            "network check: a network is up but Tor was still off - switching it on",
            TorNetworkHold.CHECK_ON_PHRASE,
        )
    }
}
