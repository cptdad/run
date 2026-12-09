package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// NetworkRestoreRecovery (2026-12-08): the short post-restore window. Explicit
// clock; the restore is at 1_000_000 ms.
// ---------------------------------------------------------------------------

class NetworkRestoreRecoveryTest {

    private val restore = 1_000_000L
    private val q = NetworkRestoreRecovery.QUICK_RESTART_MS

    @Test
    fun constants_areTheApprovedOnes() {
        assertEquals(20_000L, NetworkRestoreRecovery.QUICK_RESTART_MS)
        assertEquals(90_000L, NetworkRestoreRecovery.REOPEN_HINT_AFTER_MS)
    }

    @Test
    fun noRestoreAnchored_noShortWindow() {
        assertNull(NetworkRestoreRecovery.quickRestartWaitMs(null, null, restore))
    }

    @Test
    fun theWait_countsFromTheRestore_notFromThePass() {
        // Pass starts at the restore: the full 20 s.
        assertEquals(q, NetworkRestoreRecovery.quickRestartWaitMs(restore, null, restore))
        // isRelayReachable flipped false 12 s later: only the rest.
        assertEquals(q - 12_000, NetworkRestoreRecovery.quickRestartWaitMs(restore, null, restore + 12_000))
        // Exactly at the end: due now.
        assertEquals(0L, NetworkRestoreRecovery.quickRestartWaitMs(restore, null, restore + q))
    }

    @Test
    fun anAnswerBeforeTheRestore_doesNotCancelIt() {
        assertEquals(q, NetworkRestoreRecovery.quickRestartWaitMs(restore, restore - 1, restore))
        assertFalse(NetworkRestoreRecovery.answeredSince(restore, restore - 1))
        assertFalse(NetworkRestoreRecovery.answeredSince(restore, null))
    }

    @Test
    fun anAnswerAtOrAfterTheRestore_cancelsIt() {
        assertNull(NetworkRestoreRecovery.quickRestartWaitMs(restore, restore, restore + 1_000))
        assertNull(NetworkRestoreRecovery.quickRestartWaitMs(restore, restore + 5_000, restore + 6_000))
        assertTrue(NetworkRestoreRecovery.answeredSince(restore, restore + 5_000))
    }

    @Test
    fun theWindowBelongsToThisRestoreOnly_andExpires() {
        // An unreachable pass that starts after the window (an unrelated outage
        // later) never inherits the short window.
        assertNull(NetworkRestoreRecovery.quickRestartWaitMs(restore, null, restore + q + 1))
        assertNull(NetworkRestoreRecovery.quickRestartWaitMs(restore, null, restore + 3_600_000))
    }

    @Test
    fun aClockBeforeTheRestore_isNotTrusted() {
        assertNull(NetworkRestoreRecovery.quickRestartWaitMs(restore, null, restore - 1))
    }

    @Test
    fun phrases_areFixed_andCarryNoIdentifier() {
        for (p in listOf(NetworkRestoreRecovery.QUICK_RESTART_PHRASE, NetworkRestoreRecovery.REOPEN_HINT_PHRASE)) {
            assertTrue(p.startsWith("network restore: "), p)
            assertFalse(p.contains(".onion"), p)
            assertFalse(Regex("""\d+\.\d+\.\d+\.\d+""").containsMatchIn(p), p)
            assertFalse(p.contains('$'), p)
        }
        assertTrue(NetworkRestoreRecovery.QUICK_RESTART_PHRASE.contains("${q / 1000} s"))
        assertTrue(NetworkRestoreRecovery.REOPEN_HINT_PHRASE.contains("${NetworkRestoreRecovery.REOPEN_HINT_AFTER_MS / 1000} s"))
    }
}
