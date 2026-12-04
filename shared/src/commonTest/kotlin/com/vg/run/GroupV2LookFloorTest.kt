package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Review of 3390d13d (P2): the silent look reports whether it OPENED a message that is shown, and
// that is a floor of one under the count after a look. Before it, the count was inferred from the
// queue's growth alone: a quiet blob the peek counted that expired, while an earlier lease released
// one readable message, left the queue no longer than the peek saw it — and no wake was posted.
// ---------------------------------------------------------------------------
class GroupV2LookFloorTest {

    @Test
    fun theRule_aLookThatOpenedAShownMessage_countsOne_whateverThePeekSaid() {
        // The reviewed case: the peek saw one quiet blob (pending 1, loud 0); the look was served one
        // blob, took none, and opened it as a message.
        assertEquals(1, loudAfterLookCount(GroupV2Left(queued = 1, showable = 1, active = true, taken = 0, opened = true), pending = 1, loud = 0))
        // The same counts without an opened message stay 0 (a quiet blob behind a newer roster).
        assertEquals(0, loudAfterLookCount(GroupV2Left(queued = 1, showable = 1, active = true, taken = 0, opened = false), pending = 1, loud = 0))
        // The floor is one, not the queue: silent blobs behind the message are not counted.
        assertEquals(1, loudAfterLookCount(GroupV2Left(queued = 3, showable = 3, active = true, taken = 0, opened = true), pending = 3, loud = 0))
        // It never lowers a count, and never counts what cannot be shown.
        assertEquals(2, loudAfterLookCount(GroupV2Left(queued = 2, showable = 2, active = true, taken = 1, opened = true), pending = 3, loud = 2))
        assertEquals(0, loudAfterLookCount(GroupV2Left(queued = 1, showable = 0, active = false, taken = 0, opened = true), pending = 1, loud = 0))
        // Unchanged: a blob that arrived after the peek counts as loud; the loud count bounds the rest.
        assertEquals(1, loudAfterLookCount(GroupV2Left(queued = 2, showable = 2, active = true, taken = 0), pending = 1, loud = 0))
        assertEquals(1, loudAfterLookCount(GroupV2Left(queued = 2, showable = 2, active = true, taken = 0), pending = 2, loud = 1))
    }

    @Test
    fun theLook_saysWhetherItOpenedAShownMessage() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        w.settleTags(gid)
        // Only a silent blob queued: taken, nothing opened as shown.
        assertTrue(a.mgr.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
        val silent = b.mgr.absorbSilent(gid)
        assertNotNull(silent)
        assertFalse(silent.opened)
        assertEquals(0, silent.queued)
        // A text: left queued for the screen, and reported as opened.
        assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "hello").status)
        val shown = b.mgr.absorbSilent(gid)
        assertNotNull(shown)
        assertTrue(shown.opened)
        assertEquals(1, shown.queued)
        assertEquals(listOf("hello"), b.drain(gid))
        // Read: nothing is opened any more.
        val after = b.mgr.absorbSilent(gid)
        assertNotNull(after)
        assertFalse(after.opened)
    }
}
