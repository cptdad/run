package com.vg.run

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// cross:multi3 step 17 (2026-12-03, 2 of 4 attempts): the iPhone was closed, two contacts
// each invited it to a relay group, it relaunched and acknowledged both invitations, and
// only ONE ever became a dialog or a row.
//
// `GroupManager.refreshRelayInvites` read the parked invites from the vault with no lock and
// then wrote the RAM list the platforms show. Its callers run on different threads right
// after unlock (unlock pass, control ingest, relay-group sweep). A refresh that read before
// the second invite was parked could write its older list after the refresh that read both,
// and the second invite was gone from RAM until some later refresh.
//
// Deterministic interleaving, no production seam: the vault's read of the FIRST inviter's
// contact (inside the first refresh, between its read and its write) starts a second thread
// that receives the second invitation through the real control path. The first refresh goes on
// only once that thread has PARKED the invitation (a latch on its vault write) and then either
// finished (no serialisation: its refresh ran inside the first one's window) or is waiting at
// the refresh itself (serialised). No fixed sleep: a timeout only fails a stalled run. Needs
// real threads, so it lives here and not in commonTest.
// ---------------------------------------------------------------------------
class RelayInviteRefreshRaceTest {

    /** Runs [onRead] once, on the next read of contact [armedFor] (then reads as usual). */
    private class HookedVault : InMemoryVault() {
        @Volatile var armedFor: String? = null
        @Volatile var onRead: (() -> Unit)? = null
        /** Counted down when [parker] writes an invitation into the vault. */
        @Volatile var parker: Thread? = null
        val parked = CountDownLatch(1)
        override fun putMeta(key: String, value: String) {
            super.putMeta(key, value)
            if (key.startsWith(GroupV2MetaKeys.INVITE_PREFIX) && Thread.currentThread() === parker) parked.countDown()
        }
        override fun getContact(contactId: String): ContactRecord? {
            if (armedFor != null && contactId == armedFor) {
                armedFor = null
                onRead?.invoke()
            }
            return super.getContact(contactId)
        }
    }

    @Test
    fun aSecondInvitationParkedWhileAnEarlierRefreshIsReading_staysInTheList() {
        if (!(aeadUp() && x25519Up())) return
        val w = HookWorld()
        val hooked = HookedVault()
        val i = w.phone("I", V3TestVault(hooked))
        val x = w.phone("X"); val y = w.phone("Y")
        w.pair(i, x); w.pair(i, y)
        w.exchange(i, x); w.exchange(i, y)

        val g1 = assertNotNull(x.gm.createRelayGroup("From X", listOf(x.cid(i))), "X's group")
        i.gm.pollAllControls()
        assertEquals(setOf(g1), relayInviteIds(i), "precondition: X's invitation is parked and listed")
        val g2 = assertNotNull(y.gm.createRelayGroup("From Y", listOf(y.cid(i))), "Y's group")
        assertEquals(setOf(g1), relayInviteIds(i), "precondition: Y's invitation still waits on the relay")

        // The first refresh has read {X's} and is about to name its inviter: Y's invitation now
        // arrives on another thread (control ingest, which refreshes too).
        val failure = AtomicReference<Throwable?>(null)
        val second = Thread { try { i.gm.pollAllControls() } catch (t: Throwable) { failure.set(t) } }
        val started = AtomicBoolean(false)
        val reached = AtomicReference<String?>(null)
        hooked.parker = second
        hooked.onRead = {
            started.set(true)
            second.start()
            reached.set(awaitContention(hooked, second))
        }
        hooked.armedFor = i.cid(x)
        i.gm.refreshRelayInvites()
        assertTrue(started.get(), "precondition: the first refresh read X's invitation and named its inviter")
        assertNotNull(reached.get(), "the second thread reached the contention point in time")
        second.join(30_000)
        assertFalse(second.isAlive, "the second receive finished")
        assertNull(failure.get(), "the second receive did not throw")

        assertEquals(setOf(g1, g2), relayInviteIds(i), "both invitations are listed")
    }

    /**
     * On the first refresh's thread, inside its window: waits until [second] has parked its
     * invitation, then until it has either finished ("done": nothing stopped its refresh) or is
     * waiting inside `refreshRelayInvites` ("waiting": serialised behind the first). Null = it got
     * to neither within the bound (a stalled run; the test then fails).
     */
    private fun awaitContention(hooked: HookedVault, second: Thread): String? {
        if (!hooked.parked.await(BOUND_MS, TimeUnit.MILLISECONDS)) return null
        val deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(BOUND_MS)
        while (System.nanoTime() < deadline) {
            when (second.state) {
                Thread.State.TERMINATED -> return "done"
                Thread.State.WAITING, Thread.State.BLOCKED ->
                    if (second.stackTrace.any { it.methodName.startsWith("refreshRelayInvites") }) return "waiting"
                else -> {}
            }
            Thread.onSpinWait()
        }
        return null
    }

    private companion object { const val BOUND_MS = 10_000L }

    private fun relayInviteIds(p: HookPhone): Set<String> =
        p.gm.pendingInvites().filter { it.isRelayGroup }.mapTo(HashSet()) { it.groupId }
}
