package com.vg.run

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TorEventIdleReadTest {

    @Test
    fun aTimeoutTheSocketReportsAsAPlainError_isAnIdleTimeout() {
        // The event reader's two timeouts: 65 s while waiting for events, 2 s while a reply is pending.
        assertTrue(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 65_003, timeoutMs = 65_000))
        assertTrue(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 64_200, timeoutMs = 65_000))
        assertTrue(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 2_001, timeoutMs = 2_000))
        assertTrue(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 1_000, timeoutMs = 2_000))
    }

    @Test
    fun anErrorThatComesBackAtOnce_isABrokenStream() {
        assertFalse(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 0, timeoutMs = 65_000))
        assertFalse(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 30_000, timeoutMs = 65_000))
        assertFalse(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 63_999, timeoutMs = 65_000))
        assertFalse(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 999, timeoutMs = 2_000))
    }

    @Test
    fun aReportedTimeoutType_isAlwaysAnIdleTimeout() {
        assertTrue(TorEventIdleRead.isIdleTimeout(interrupted = true, waitedMs = 0, timeoutMs = 65_000))
        assertTrue(TorEventIdleRead.isIdleTimeout(interrupted = true, waitedMs = 0, timeoutMs = 0))
    }

    @Test
    fun withoutAReadTimeout_anErrorIsNeverATimeout() {
        assertFalse(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 600_000, timeoutMs = 0))
        assertFalse(TorEventIdleRead.isIdleTimeout(interrupted = false, waitedMs = 600_000, timeoutMs = -1))
    }
}
