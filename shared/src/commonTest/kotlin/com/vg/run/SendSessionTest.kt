package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

// The send-session epoch: a send captures it when it starts and acts only while it
// is still current. The platform lock / wipe / unlock seams are pinned at source
// level by SendSessionLockWiringSourceTest (androidApp).
class SendSessionTest {

    @Test
    fun aNewSession_bumpsTheEpoch() {
        val s = SendSession()
        val before = s.sessionEpoch
        s.beginSession()
        assertNotEquals(before, s.sessionEpoch)
    }

    @Test
    fun anEndedSession_bumpsTheEpoch() {
        val s = SendSession()
        val before = s.sessionEpoch
        s.endSession()
        assertNotEquals(before, s.sessionEpoch)
    }

    @Test
    fun aCapturedEpoch_isStaleAfterEndSession() {
        val s = SendSession()
        s.beginSession()
        val captured = s.sessionEpoch
        assertEquals(captured, s.sessionEpoch, "unchanged while the session runs")
        s.endSession()
        assertTrue(captured != s.sessionEpoch, "a send that started before the lock must see it as stale")
        s.endSession()
        assertTrue(captured != s.sessionEpoch, "a second end (lock after wipe) keeps it stale")
    }

    @Test
    fun theSharedSession_isOneInstance() {
        assertTrue(SendSession.shared === SendSession.shared)
    }
}
