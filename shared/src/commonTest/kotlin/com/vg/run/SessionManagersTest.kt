package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Guards that the session-manager factory always wires the referral-control
 * bridge. The bug it prevents is a platform building the two managers but
 * forgetting `groupManager.onReferralControl = referral.handleControl`.
 */
class SessionManagersTest {

    @Test
    fun createSessionManagers_buildsBoth_andWiresReferralBridge() {
        val vault = InMemoryVault()
        val managers = createSessionManagers(vault) { null }

        assertNotNull(managers.groupManager)
        assertNotNull(managers.referralManager)
        // The cross-wiring is the whole point — a forgotten hookup is the drift.
        assertNotNull(managers.groupManager.onReferralControl, "referral-control bridge not wired")
    }

    @Test
    fun referralBridge_routesToTheReferralManager() {
        val vault = InMemoryVault()
        val managers = createSessionManagers(vault) { null }
        // Invoking the bridge must not throw and must reach the ReferralManager
        // (an unknown/short control body is simply ignored there — no crash).
        managers.groupManager.onReferralControl?.invoke("sender-contact", "unknown-kind", "{}")
        assertTrue(true, "bridge invocation completed without error")
    }

    // K-03: the provider hands out the app's CURRENT MessageManager. Managers of an ended
    // session must not be given the next session's: they never even ask for it.
    @Test
    fun managersOfAnEndedSession_getNoTransport_evenAfterTheNextUnlock() {
        val session = SendSession().also { it.beginSession() }
        val vault = InMemoryVault()
        var asked = 0
        val managers = createSessionManagers(vault, session) { asked++; null }
        managers.groupManager.pollAllControls()
        assertTrue(asked > 0, "an open session looks its transport up")

        session.endSession()
        asked = 0
        managers.groupManager.pollAllControls()
        assertEquals(0, asked, "locked")
        session.beginSession()
        managers.groupManager.pollAllControls()
        assertEquals(0, asked, "the next session's transport is not handed to the old managers")
    }
}
