package com.vg.run

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The member list and the status line of a relay group are read by the screens while
// the group may be busy: an operation holds the group lock across its relay calls, and
// over Tor one call can hang for a minute and is repeated. Found on physical phones
// 2026-11-28: group info showed no members for minutes. Needs REAL threads, so it lives
// here and not in commonTest.
// ---------------------------------------------------------------------------
class GroupV2ScreenReadsDoNotWaitTest {

    private fun readsAnswerWhileTheRelayHangs(coldStart: Boolean) {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        // coldStart: a freshly unlocked phone, nothing about the group in RAM yet.
        if (coldStart) b.kill()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        w.relay.faults = { entered.countDown(); release.await(30, TimeUnit.SECONDS); null }
        val worker = Thread { try { b.mgr.refresh(gid) } catch (_: Throwable) { } }
        worker.start()
        try {
            assertTrue(entered.await(10, TimeUnit.SECONDS), "the operation reached the relay and now hangs there")
            val got = AtomicReference<Pair<Int, GroupV2StatusKind>?>()
            val reader = Thread { got.set(b.mgr.memberNames(gid).size to b.mgr.groupStatus(gid).kind) }
            reader.start()
            reader.join(5_000)
            assertFalse(reader.isAlive, "a screen read must not wait for the relay call to end")
            assertEquals(3 to GroupV2StatusKind.OK, got.get())
        } finally {
            release.countDown()
            worker.join(30_000)
        }
        // Afterwards the reads still follow the group: C leaves, B sees two members.
        w.relay.faults = { null }
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        w.settle(gid)
        assertEquals(2, b.mgr.memberNames(gid).size)
    }

    @Test
    fun memberListAndStatus_answerWhileARelayCallHangs() = readsAnswerWhileTheRelayHangs(coldStart = false)

    @Test
    fun memberListAndStatus_answerWhileARelayCallHangs_rightAfterUnlock() = readsAnswerWhileTheRelayHangs(coldStart = true)
}
