package com.vg.run

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The unread sweep (contact dots first, then the relay-group dots) must not wait for a
// relay group's lock: an operation holds that lock across its relay calls, and over Tor
// one call can hang for a minute and is repeated. Before 2026-11-30 the sweep's absorb
// step waited for the lock, so every contact dot (computed, but returned only after the
// relay-group part) waited too. A busy group cannot be looked at in that round (its
// contact tags / asks are not taken off): a member IN the group then shows the plain peek
// (production report 2026-12-01: "keeps its last dot" meant NO dot in every session whose
// first rounds found the group busy, because a lock clears the dots). Needs REAL threads,
// so it lives here and not in commonTest.
// ---------------------------------------------------------------------------
class GroupV2UnreadSweepDoesNotWaitTest {

    @Test
    fun theUnreadSweep_doesNotWaitForABusyGroup_andAMemberStillGetsItsDot() {
        if (!(aeadUp() && x25519Up())) return
        val w = HookWorld()
        val a = w.phone("A"); val b = w.phone("B"); val c = w.phone("C")
        w.pair(a, b); w.pair(a, c); w.pair(b, c)
        w.exchange(a, b); w.exchange(a, c); w.exchange(b, c)
        val gid = a.gm.createRelayGroup("Crew", listOf(a.cid(b), a.cid(c)))
        assertNotNull(gid)
        b.gm.pollAllControls(); c.gm.pollAllControls()
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a))); assertTrue(c.gm.acceptRelayGroupInvite(gid, c.cid(a)))
        w.settle(gid)
        a.poll(gid); b.poll(gid); c.poll(gid)
        c.gm.contactUnreadSweep()
        assertEquals(0, c.gm.groupUnreadCounts()[gid] ?: 0)
        assertEquals(2, b.gm.sendGroupMessage(gid, "while C is busy").delivered)

        // C's own operation on the group hangs in a relay call while holding the group's lock.
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val hang = AtomicBoolean(true)
        w.groupRelay.faults = { r ->
            if (hang.get() && r.op == "GET state") { entered.countDown(); release.await(30, TimeUnit.SECONDS) }
            null
        }
        val worker = Thread { try { c.gm.refreshRelayGroup(gid) } catch (_: Throwable) { } }
        worker.start()
        try {
            assertTrue(entered.await(10, TimeUnit.SECONDS), "the operation holds the lock in a relay call")
            val sweep = Thread { c.gm.contactUnreadSweep() }
            sweep.start()
            sweep.join(5_000)
            assertFalse(sweep.isAlive, "the unread sweep must not wait for the group's lock")
            assertEquals(1, c.gm.groupUnreadCounts()[gid] ?: 0, "busy: not looked at, a member in the group shows the plain peek")
            // The wake counts the plain peek too (errs toward a banner).
            val woke = AtomicReference<Int?>(null)
            val wake = Thread { woke.set(c.gm.peekRelayGroupInboxesPending()) }
            wake.start()
            wake.join(5_000)
            assertFalse(wake.isAlive, "the wake does not wait either")
            assertEquals(1, woke.get())
        } finally {
            hang.set(false)
            release.countDown()
            worker.join(30_000)
        }
        w.groupRelay.faults = { null }
        c.gm.contactUnreadSweep()
        assertEquals(1, c.gm.groupUnreadCounts()[gid] ?: 0, "free again: the dot follows the inbox")
    }

    /**
     * Android ends the session on every background, and a lock clears every relay-group dot: in a
     * fresh session there is no "last dot" for a busy group to keep. The group's own background
     * pass (resume, admin duties, tags) holds its lock across relay calls right after unlock.
     */
    @Test
    fun aFreshSession_whoseGroupIsBusy_stillShowsTheDotOfAMessageThatWaits() {
        if (!(aeadUp() && x25519Up())) return
        val w = HookWorld()
        val a = w.phone("A"); val b = w.phone("B")
        w.pair(a, b); w.exchange(a, b)
        val gid = a.gm.createRelayGroup("Two", listOf(a.cid(b)))
        assertNotNull(gid)
        b.gm.pollAllControls()
        assertTrue(b.gm.acceptRelayGroupInvite(gid, b.cid(a)))
        repeat(3) { w.settle(gid); a.poll(gid); b.poll(gid) }
        // A goes to the background (session end); B writes; A comes back.
        a.gm.scrubInMemory()
        assertEquals(1, b.gm.sendGroupMessage(gid, "while A was away").delivered)
        val a2 = HookPhone(w, "A", a.vault).also { it.mm = a.mm; w.phones["A"] = it }
        a2.gm.relayGroupsAtUnlock()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val hang = AtomicBoolean(true)
        w.groupRelay.faults = { r ->
            if (hang.get() && r.op == "GET state") { entered.countDown(); release.await(30, TimeUnit.SECONDS) }
            null
        }
        val worker = Thread { try { a2.gm.runRelayGroupSweep() } catch (_: Throwable) { } }
        worker.start()
        try {
            assertTrue(entered.await(10, TimeUnit.SECONDS), "the background pass holds the group's lock in a relay call")
            val sweep = Thread { a2.gm.contactUnreadSweep() }
            sweep.start()
            sweep.join(5_000)
            assertFalse(sweep.isAlive, "the unread sweep must not wait for the group's lock")
            assertEquals(1, a2.gm.groupUnreadCounts()[gid] ?: 0, "a message waits and A is in the group: the row has its dot")
        } finally {
            hang.set(false)
            release.countDown()
            worker.join(30_000)
        }
        w.groupRelay.faults = { null }
        assertEquals(listOf("while A was away"), a2.texts(gid))
    }
}
