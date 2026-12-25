package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Format-8 groups: the pure parts of the absence clock (when a check may
// remove, which deadlines a gap moves, and that a moved deadline is not moved
// again), and the group-record fields that carry them: a record written before
// they existed still reads, unchanged.
// ---------------------------------------------------------------------------

class GroupV3AbsenceClockTest {

    private val day = 24L * 60 * 60 * 1000

    @Test
    fun gate_decidesByTheTimeOfTheLastCheck() {
        val t = 1_000L * day
        assertEquals(GroupV3Absence.Gate.GAP, GroupV3Absence.gate(0L, t, null), "first check (no stored time)")
        assertEquals(GroupV3Absence.Gate.CLOCK_BEHIND, GroupV3Absence.gate(t + 1, t, null))
        assertEquals(GroupV3Absence.Gate.RUN, GroupV3Absence.gate(t, t, null))
        assertEquals(GroupV3Absence.Gate.RUN, GroupV3Absence.gate(t - GroupV3Absence.CHECK_GAP_MS, t, null), "exactly a day")
        assertEquals(GroupV3Absence.Gate.GAP, GroupV3Absence.gate(t - GroupV3Absence.CHECK_GAP_MS - 1, t, null))
        assertEquals(GroupV3Absence.Gate.GAP, GroupV3Absence.gate(t - 31 * day, t, null), "a jump ahead, or a month away")
        // The debug override skips the gate; a release build never has one.
        assertEquals(GroupV3Absence.Gate.RUN, GroupV3Absence.gate(0L, t, 0L))
        assertEquals(GroupV3Absence.Gate.RUN, GroupV3Absence.gate(t + 1, t, 1_000L))
        val release = GroupV3Absence.overrideFor(false, 1_000L)
        assertNull(release)
        assertEquals(GroupV3Absence.Gate.GAP, GroupV3Absence.gate(0L, t, release))
    }

    @Test
    fun postponed_movesOnlyWhatIsDueSoon_andNeverTheSameDeadlineTwice() {
        val now = 500L * day
        val g = GroupV3Absence.GRACE_MS
        val ds = listOf(
            GroupV3Deadline(1, now - 40 * day),          // long past
            GroupV3Deadline(2, now + g - 1),             // falls due inside the grace
            GroupV3Deadline(3, now + g),                 // exactly at its end: kept
            GroupV3Deadline(4, now + 10 * day),          // far away
            GroupV3Deadline(5, now - 1, graced = true),  // already had a grace
            GroupV3Deadline(6, now - 1),                 // not a member any more
        )
        assertEquals(mapOf(1 to now + g, 2 to now + g), GroupV3Absence.postponed(ds, listOf(1, 2, 3, 4, 5), now))
    }

    @Test
    fun recordFields_oldLayoutReads_newLayoutRoundTrips_strict() {
        // The layout a record had before the check time and the grace mark: flags = renewDue only,
        // one deadline (slot 1, until 1000). This build writes the very same bytes for it.
        val old = GroupV3Record(renewDue = true).also { it.absence.add(GroupV3Deadline(1, 1_000L)) }
        val oldBytes = GroupV3Record.encode(old)
        assertEquals("40" + "01" + "01" + "00000000000003e8", oldBytes.gv2ToHex())
        val back = assertNotNull(GroupV3Record.decode(GroupV2Wire.Reader(oldBytes)))
        assertEquals(0L, back.absenceCheckedAt, "an old record has never been checked: the first check is a gap")
        assertFalse(back.absence.single().graced)
        assertTrue(back.renewDue)
        // The new fields.
        val neu = GroupV3Record(renewDue = true, absenceCheckedAt = 7_000L).also {
            it.absence.add(GroupV3Deadline(1, 1_000L, graced = true)); it.absence.add(GroupV3Deadline(5, 2_000L))
        }
        val nb = GroupV3Record.encode(neu)
        assertEquals("c0" + "02" + "81" + "00000000000003e8" + "05" + "00000000000007d0" + "0000000000001b58", nb.gv2ToHex())
        val nr = assertNotNull(GroupV3Record.decode(GroupV2Wire.Reader(nb)))
        assertEquals(7_000L, nr.absenceCheckedAt)
        assertEquals(listOf(Triple(1, 1_000L, true), Triple(5, 2_000L, false)), nr.absence.map { Triple(it.slot, it.until, it.graced) })
        // Strict: a check time of 0 under its flag (never written), a cut field, a slot out of range with the mark.
        assertNull(GroupV3Record.decode(GroupV2Wire.Reader(nb.copyOf().also { for (i in nb.size - 8 until nb.size) it[i] = 0 })))
        assertNull(GroupV3Record.decode(GroupV2Wire.Reader(nb.copyOf(nb.size - 1))))
        assertNull(GroupV3Record.decode(GroupV2Wire.Reader(nb.copyOf().also { it[2] = 0xC1.toByte() })), "slot 65 is not a slot")
    }

    @Test
    fun wholeRecord_withTheNewFields_roundTripsThroughTheStore() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val st = (GroupV2Store(a.vault).readGroup(gid) as GroupV2Read.Present).state
        assertTrue(st.v3!!.absenceCheckedAt > 0L, "the admin's checks stored their time")
        st.v3!!.absence.first().graced = true
        val back = assertNotNull(GroupV2Store.decodeState(gid, GroupV2Store.encodeState(st)))
        assertEquals(st.v3!!.absenceCheckedAt, back.v3!!.absenceCheckedAt)
        assertTrue(back.v3!!.absence.first().graced)
    }
}
