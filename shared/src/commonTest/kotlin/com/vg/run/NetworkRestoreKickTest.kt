package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// NetworkRestoreKick (2026-10-25, chain:push Case A): the shared decision behind
// both platforms' network-restore kick. Explicit clock (the *At forms); the keys
// are synthetic opaque handles.
// ---------------------------------------------------------------------------

private const val WIFI = "wifi-handle"
private const val CELL = "cell-handle"

class NetworkRestoreKickTest {

    /** Tor's last GUARD UP on the test clock; null = none. */
    private var guardUpAt: Long? = null

    /** The pre-2026-12-08 tests: guard wait == debounce, no guard up → unchanged timing. */
    private fun kick() = NetworkRestoreKick(2_000, 15_000, 2_000) { guardUpAt }

    /** The production timing: 2 s debounce, 5 s guard wait. */
    private fun kickWithGuardWait() =
        NetworkRestoreKick(2_000, 15_000, NetworkRestoreKick.GUARD_WAIT_MS) { guardUpAt }

    // ---- the initial callback is never a restore -------------------------------

    @Test
    fun baseline_networkUp_isNotARestore() {
        val k = kick()
        assertEquals(NetworkRestoreKick.NO_RECHECK, k.observeAt(WIFI, 0))
        assertFalse(k.dueAt(10_000).fire)
    }

    @Test
    fun registrationsInitialCallback_forTheBaselineNetwork_isIgnored() {
        // Android: the owner seeds the baseline from activeNetwork, then the
        // registration delivers onAvailable for that same network.
        val k = kick()
        k.observeAt(WIFI, 0)
        assertEquals(NetworkRestoreKick.NO_RECHECK, k.observeAt(WIFI, 50))
        assertFalse(k.dueAt(10_000).fire)
    }

    @Test
    fun baseline_noNetwork_thenAvailable_isARestore() {
        // Launched offline: no initial callback arrives; the first network IS a restore.
        val k = kick()
        k.observeAt(null, 0)
        assertEquals(2_000L, k.observeAt(WIFI, 1_000))
        assertTrue(k.dueAt(3_000).fire)
    }

    // ---- what counts as a restore ------------------------------------------------

    @Test
    fun lossThenSameNetwork_isARestore() {
        val k = kick()
        k.observeAt(WIFI, 0)
        k.observeLostAt(WIFI, 1_000)
        assertFalse(k.isNetworkUp())
        assertEquals(2_000L, k.observeAt(WIFI, 5_000))
        assertTrue(k.dueAt(7_000).fire)
    }

    @Test
    fun switchToADifferentNetwork_isARestore_withoutALoss() {
        val k = kick()
        k.observeAt(WIFI, 0)
        assertEquals(2_000L, k.observeAt(CELL, 1_000))
        assertTrue(k.dueAt(3_000).fire)
    }

    @Test
    fun lostNonDefaultNetwork_isIgnored() {
        val k = kick()
        k.observeAt(WIFI, 0)
        assertEquals(NetworkRestoreKick.NO_RECHECK, k.observeLostAt(CELL, 1_000))
        assertTrue(k.isNetworkUp())
        assertEquals(NetworkRestoreKick.NO_RECHECK, k.observeAt(WIFI, 2_000))
    }

    @Test
    fun lossAlone_neverFires() {
        val k = kick()
        k.observeAt(WIFI, 0)
        k.observeAt(null, 1_000)
        assertFalse(k.dueAt(60_000).fire)
        assertEquals(NetworkRestoreKick.NO_RECHECK, k.dueAt(60_000).waitMs)
    }

    // ---- debounce ------------------------------------------------------------------

    @Test
    fun debounce_notBeforeTheWindow_thenOnce() {
        val k = kick()
        k.observeAt(null, 0)
        k.observeAt(WIFI, 10_000)
        val early = k.dueAt(11_500)
        assertFalse(early.fire)
        assertEquals(500L, early.waitMs)
        assertFalse(early.rateLimited)
        assertTrue(k.dueAt(12_000).fire)
        // One restore, one fire.
        assertFalse(k.dueAt(12_001).fire)
        assertEquals(NetworkRestoreKick.NO_RECHECK, k.dueAt(12_001).waitMs)
    }

    @Test
    fun debounce_aLossInsideTheWindowCancels() {
        val k = kick()
        k.observeAt(null, 0)
        k.observeAt(WIFI, 1_000)
        k.observeAt(null, 2_000)
        assertFalse(k.dueAt(5_000).fire)
        assertEquals(NetworkRestoreKick.NO_RECHECK, k.dueAt(5_000).waitMs)
    }

    @Test
    fun debounce_aFlapRestartsTheWindowFromTheLatestRestore() {
        val k = kick()
        k.observeAt(null, 0)
        k.observeAt(WIFI, 1_000)
        k.observeAt(null, 1_500)
        k.observeAt(WIFI, 2_500)
        assertFalse(k.dueAt(3_500).fire)        // 2 s from the FIRST restore, not the latest
        assertTrue(k.dueAt(4_500).fire)
    }

    // ---- rate limit ----------------------------------------------------------------

    @Test
    fun rateLimit_aSecondRestoreInsideTheIntervalIsDeferredNotDropped() {
        val k = kick()
        k.observeAt(null, 0)
        k.observeAt(WIFI, 0)
        assertTrue(k.dueAt(2_000).fire)          // kick #1 at t=2 s
        k.observeAt(null, 4_000)
        k.observeAt(WIFI, 5_000)
        val d = k.dueAt(7_000)                    // debounced, but only 5 s since #1
        assertFalse(d.fire)
        assertTrue(d.rateLimited)
        assertEquals(10_000L, d.waitMs)           // until t = 17 s
        assertTrue(k.dueAt(17_000).fire)          // kick #2 exactly at the interval
    }

    @Test
    fun rateLimit_deferredRestoreIsCancelledByALoss() {
        val k = kick()
        k.observeAt(null, 0)
        k.observeAt(WIFI, 0)
        assertTrue(k.dueAt(2_000).fire)
        k.observeAt(null, 3_000)
        k.observeAt(CELL, 4_000)
        assertTrue(k.dueAt(6_000).rateLimited)
        k.observeAt(null, 8_000)
        assertFalse(k.dueAt(17_000).fire)
    }

    @Test
    fun rateLimit_isTheKicksOwn_spacedRestoresAllFire() {
        val k = kick()
        k.observeAt(null, 0)
        var t = 0L
        repeat(3) {
            k.observeAt(WIFI, t)
            assertTrue(k.dueAt(t + 2_000).fire)
            k.observeAt(null, t + 5_000)
            t += 20_000
        }
    }

    // ---- Tor got there first: no toggle (2026-12-08) -------------------------------

    @Test
    fun guardUpAfterTheLoss_restoreFiresWithoutTheToggle_atTheDebounce() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        k.observeAt(null, 10_000)                 // Wi-Fi off
        k.observeAt(WIFI, 110_000)                // back
        guardUpAt = 111_400                       // Tor reconnected by itself ~1.4 s later
        val d = k.dueAt(112_000)
        assertTrue(d.fire)
        assertTrue(d.guardAlreadyUp)
        assertFalse(k.dueAt(112_001).fire)        // one restore, one decision
    }

    @Test
    fun guardUpJustBeforeThePathMonitorSawTheRestore_stillCounts() {
        // Tor can reconnect a moment before the platform reports the network back:
        // the anchor is the LOSS, not the restore event.
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        k.observeAt(null, 10_000)
        guardUpAt = 109_800
        k.observeAt(WIFI, 110_000)
        val d = k.dueAt(112_000)
        assertTrue(d.fire && d.guardAlreadyUp)
    }

    @Test
    fun guardUpBeforeTheLoss_doesNotCount_andTheToggleWaitsForTheGuardWindow() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        guardUpAt = 5_000                         // from the session before the outage
        k.observeAt(null, 10_000)
        k.observeAt(WIFI, 110_000)
        val early = k.dueAt(112_000)              // debounced, no fresh guard yet
        assertFalse(early.fire)
        assertEquals(3_000L, early.waitMs)        // until 5 s after the restore
        assertFalse(early.rateLimited)
        val d = k.dueAt(115_000)
        assertTrue(d.fire)
        assertFalse(d.guardAlreadyUp)             // Case A: Tor did not come back → toggle
    }

    @Test
    fun guardUpInsideTheGuardWindow_firesAtOnceWithoutTheToggle() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        k.observeAt(null, 10_000)
        k.observeAt(WIFI, 110_000)
        assertFalse(k.dueAt(112_000).fire)
        guardUpAt = 113_000
        val d = k.dueAt(113_000)
        assertTrue(d.fire && d.guardAlreadyUp)
    }

    @Test
    fun switchWithoutALoss_anchorsOnTheSwitch() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        guardUpAt = 500                           // before the switch: does not count
        k.observeAt(CELL, 1_000)
        assertFalse(k.dueAt(3_000).fire)
        guardUpAt = 3_500
        val d = k.dueAt(3_500)
        assertTrue(d.fire && d.guardAlreadyUp)
    }

    @Test
    fun guardAlreadyUp_stillBooksTheRateLimit() {
        val k = kickWithGuardWait()
        k.observeAt(null, 0)
        k.observeAt(WIFI, 1_000)
        guardUpAt = 1_500
        assertTrue(k.dueAt(3_000).guardAlreadyUp)
        k.observeAt(null, 4_000)
        k.observeAt(WIFI, 5_000)
        assertTrue(k.dueAt(10_000).rateLimited)   // until t = 18 s
    }

    @Test
    fun productionConstructor_usesTheProcessGuardClock() {
        // The public constructor reads NetworkRestoreKick.noteGuardUp's clock; a
        // guard noted now lies after a loss observed earlier on that same clock.
        val k = NetworkRestoreKick()
        k.observe(WIFI)
        k.observe(null)
        NetworkRestoreKick.noteGuardUp()
        k.observe(WIFI)
        // Not yet debounced, so no verdict yet — but never a crash or a fire.
        assertFalse(k.due().fire)
    }

    // ---- our own re-enable: no toggle (2026-12-09, TorNetworkHold) -----------------

    @Test
    fun torNetworkOnAfterTheLoss_firesAtTheDebounce_withoutTheToggle_orTheGuardWait() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        k.observeAt(null, 10_000)                 // Wi-Fi off → the owner switched Tor off
        k.observeAt(WIFI, 94_000)                 // back
        k.noteTorNetworkOnAt(94_010)              // the owner's DisableNetwork=0, at once
        val d = k.dueAt(96_000)                   // the debounce, not the 5 s guard wait
        assertTrue(d.fire)
        assertTrue(d.torNetworkOn)
        assertFalse(d.guardAlreadyUp)
        assertEquals(NetworkRestoreKick.SkipReason.TOR_NETWORK_ON, d.noToggleReason)
    }

    @Test
    fun torNetworkOnBeforeTheLoss_doesNotCount() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        k.noteTorNetworkOnAt(5_000)               // an earlier outage's re-enable
        k.observeAt(null, 10_000)
        k.observeAt(WIFI, 94_000)
        assertFalse(k.dueAt(96_000).fire)         // the guard wait applies again
        val d = k.dueAt(99_000)
        assertTrue(d.fire)
        assertFalse(d.torNetworkOn)
        assertEquals(null, d.noToggleReason)      // Case A: toggle
    }

    @Test
    fun torNetworkOn_winsOverGuardUp_asTheReason() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        k.observeAt(null, 10_000)
        k.observeAt(WIFI, 94_000)
        k.noteTorNetworkOnAt(94_000)
        guardUpAt = 95_000
        val d = k.dueAt(96_000)
        assertTrue(d.fire && d.torNetworkOn && d.guardAlreadyUp)
        assertEquals(NetworkRestoreKick.SkipReason.TOR_NETWORK_ON, d.noToggleReason)
    }

    @Test
    fun guardUpAlone_isTheGuardReason() {
        val k = kickWithGuardWait()
        k.observeAt(WIFI, 0)
        k.observeAt(null, 10_000)
        k.observeAt(WIFI, 94_000)
        guardUpAt = 95_000
        assertEquals(NetworkRestoreKick.SkipReason.GUARD_ALREADY_UP, k.dueAt(96_000).noToggleReason)
    }

    // ---- phrases: fixed text, nothing variable but a number ----------------------

    @Test
    fun phrases_areFixed_andCarryNoKey() {
        assertEquals("network restored: tor kick sent", NetworkRestoreKick.KICK_SENT_PHRASE)
        assertEquals("network back: checking Tor", NetworkRestoreKick.SEEN_PHRASE)
        assertEquals(
            "network restore: skipped (not embedded Tor)",
            NetworkRestoreKick.skipLine(NetworkRestoreKick.SkipReason.NOT_EMBEDDED_TOR),
        )
        for (r in NetworkRestoreKick.SkipReason.entries) {
            val line = NetworkRestoreKick.skipLine(r)
            assertTrue(line.startsWith("network restore: skipped ("), line)
            assertFalse(line.contains(WIFI) || line.contains(CELL), line)
        }
        assertEquals("network restore: kick deferred 10 s (rate limit)", NetworkRestoreKick.deferredLine(9_001))
        assertEquals(
            "network restore: skipped (Tor reconnected a guard by itself)",
            NetworkRestoreKick.skipLine(NetworkRestoreKick.SkipReason.GUARD_ALREADY_UP),
        )
        assertEquals(
            "network restore: skipped (Tor network access was switched back on)",
            NetworkRestoreKick.skipLine(NetworkRestoreKick.SkipReason.TOR_NETWORK_ON),
        )
    }
}
