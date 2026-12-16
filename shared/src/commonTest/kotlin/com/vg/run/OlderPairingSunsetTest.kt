package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Older-pairing sunset (owner order 2026-12-09, [OlderPairingSunset]): one deadline per vault,
 * established on read; once it has passed every OLDER contact is deleted through the manual
 * delete; nothing is deleted or rewritten on doubt.
 */
class OlderPairingSunsetTest {

    private val day = 86_400_000L
    private val now = 1_800_000_000_000L
    private val period = OlderPairingSunset.PERIOD_MS

    private fun older(id: String) = ContactRecord(id, ByteArray(32) { 3 }, 1, "o-$id", 0L)
    private fun current(id: String) = older(id).copy(alias = "c-$id", ratchetBootstrapV3 = true)

    private fun vaultWith(vararg c: ContactRecord): InMemoryVault =
        InMemoryVault().also { v -> c.forEach { v.insertContact(it) } }

    private fun deadlineOf(v: VaultDatabase) = v.getMeta(OlderPairingSunset.DEADLINE_META_KEY)

    /** A decorator whose reads can fail (a throw = a read error; Android shape) or answer null (iOS shape). */
    private class FlakyVault(val inner: InMemoryVault) : VaultDatabase by inner {
        var metaReadThrows: Set<String> = emptySet()
        var metaReadNull: Set<String> = emptySet()
        var keyScanFails = false
        var listThrows = false
        var contactReadThrows: Set<String> = emptySet()
        var contactReadAnswers: Map<String, ContactRecord?> = emptyMap()
        override fun getMeta(key: String): String? {
            if (key in metaReadThrows) throw IllegalStateException("read failed")
            if (key in metaReadNull) return null
            return inner.getMeta(key)
        }
        override fun metaKeysOrNull(): List<String>? = if (keyScanFails) null else inner.metaKeysOrNull()
        override fun getAllContacts(): List<ContactRecord> {
            if (listThrows) throw IllegalStateException("list failed")
            return inner.getAllContacts()
        }
        override fun getContact(contactId: String): ContactRecord? {
            if (contactId in contactReadThrows) throw IllegalStateException("read failed")
            if (contactId in contactReadAnswers) return contactReadAnswers[contactId]
            return inner.getContact(contactId)
        }
    }

    // --- establish-on-read --------------------------------------------------------------------

    @Test
    fun state_withAnOlderContact_establishesTheDeadline_once() {
        val v = vaultWith(older("a"), current("b"))
        assertEquals(OlderPairingSunset.State(1, 30), OlderPairingSunset.state(v, now))
        assertEquals((now + period).toString(), deadlineOf(v))
        // A later read keeps the stored deadline (never moved on).
        assertEquals(OlderPairingSunset.State(1, 20), OlderPairingSunset.state(v, now + 10 * day))
        assertEquals((now + period).toString(), deadlineOf(v))
    }

    @Test
    fun sweep_withNoDeadline_establishesIt_andDeletesNothing() {
        val v = vaultWith(older("a"))
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now))
        assertEquals((now + period).toString(), deadlineOf(v))
        assertNotNull(v.getContact("a"))
    }

    @Test
    fun noOlderContact_writesNoKey() {
        val v = vaultWith(current("b"))
        assertEquals(OlderPairingSunset.State(0, null), OlderPairingSunset.state(v, now))
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now))
        assertTrue(v.meta.isEmpty(), "nothing written: ${v.meta.keys}")
        val empty = InMemoryVault()
        assertEquals(OlderPairingSunset.State(0, null), OlderPairingSunset.state(empty, now))
        assertTrue(empty.meta.isEmpty())
    }

    @Test
    fun aStaleDeadlineWithNoOlderContactLeft_isDropped() {
        val v = vaultWith(current("b"))
        v.putMeta(OlderPairingSunset.DEADLINE_META_KEY, (now - day).toString())
        assertEquals(OlderPairingSunset.State(0, null), OlderPairingSunset.state(v, now))
        assertNull(deadlineOf(v), "a later older contact (a move import) gets its own 30 days")
    }

    // --- days left -----------------------------------------------------------------------------

    @Test
    fun daysLeft_isTheCeiling_andNeverBelowZero() {
        assertEquals(30, OlderPairingSunset.daysLeft(now + period, now))
        assertEquals(30, OlderPairingSunset.daysLeft(now + 29 * day + 1, now))
        assertEquals(29, OlderPairingSunset.daysLeft(now + 29 * day, now))
        assertEquals(1, OlderPairingSunset.daysLeft(now + 1, now))
        assertEquals(1, OlderPairingSunset.daysLeft(now + day, now))
        assertEquals(0, OlderPairingSunset.daysLeft(now, now))
        assertEquals(0, OlderPairingSunset.daysLeft(now - 5 * day, now))
        assertEquals(Int.MAX_VALUE, OlderPairingSunset.daysLeft(Long.MAX_VALUE, -1L))
    }

    @Test
    fun state_countsDown_toZeroAtTheDeadline() {
        val v = vaultWith(older("a"), older("b"))
        OlderPairingSunset.state(v, now)
        assertEquals(OlderPairingSunset.State(2, 1), OlderPairingSunset.state(v, now + period - 1))
        assertEquals(OlderPairingSunset.State(2, 0), OlderPairingSunset.state(v, now + period))
        assertEquals(OlderPairingSunset.State(2, 0), OlderPairingSunset.state(v, now + period + 3 * day))
    }

    // --- the sweep ------------------------------------------------------------------------------

    @Test
    fun notDue_deletesNothing() {
        val v = vaultWith(older("a"), current("b"))
        OlderPairingSunset.state(v, now)
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now + period - 1))
        assertNotNull(v.getContact("a")); assertNotNull(v.getContact("b"))
        assertEquals(0, OlderPairingSunset.removedCount(v))
        assertEquals((now + period).toString(), deadlineOf(v))
    }

    @Test
    fun due_deletesEveryOlderContact_onlyThem_clearsTheDeadline_andCountsThem() {
        val v = vaultWith(older("a"), older("b"), current("c"))
        v.insertInboxId(InboxIdRecord("A".repeat(32), "a", 1L, Long.MAX_VALUE, "inbound", "C".repeat(43)))
        v.putMeta(MessageManager.drOnKey("a"), "1")
        OlderPairingSunset.state(v, now)
        val hooked = mutableListOf<String>()
        assertEquals(2, OlderPairingSunset.sweep(v, null, null, now + period) { hooked += it })
        assertNull(v.getContact("a")); assertNull(v.getContact("b"))
        assertNotNull(v.getContact("c"), "a current contact is never touched")
        assertEquals(setOf("a", "b"), hooked.toSet(), "the local-delete hook fires per contact")
        // The ordinary full delete: inbox rows and ratchet meta go with the contact.
        assertTrue(v.inboxes.none { it.contactId == "a" })
        assertNull(v.getMeta(MessageManager.drOnKey("a")))
        assertNull(deadlineOf(v), "no older contact left: no deadline")
        assertEquals(2, OlderPairingSunset.removedCount(v))
        assertEquals(OlderPairingSunset.State(0, null), OlderPairingSunset.state(v, now + period))
    }

    @Test
    fun twoSweepsInARow_deleteOnce_andCountOnce() {
        val v = vaultWith(older("a"))
        OlderPairingSunset.state(v, now)
        assertEquals(1, OlderPairingSunset.sweep(v, null, null, now + period))
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now + period))
        assertEquals(1, OlderPairingSunset.removedCount(v))
        assertNull(deadlineOf(v))
    }

    @Test
    fun aSweepStartedWhileOneRuns_returnsZero_andTheScreensOnlyRead() {
        val v = vaultWith(older("a"), older("b"))
        OlderPairingSunset.state(v, now)
        var inner = -1
        var seen: OlderPairingSunset.State? = null
        val n = OlderPairingSunset.sweep(v, null, null, now + period) {
            if (inner < 0) {
                inner = OlderPairingSunset.sweep(v, null, null, now + period)
                seen = OlderPairingSunset.state(v, now + period)
            }
        }
        assertEquals(2, n)
        assertEquals(0, inner, "the second sweep does nothing while the first runs")
        assertEquals(1, assertNotNull(seen).olderCount, "state still reads while a sweep runs")
        assertEquals(2, OlderPairingSunset.removedCount(v), "counted once")
    }

    @Test
    fun aContactPairedAgain_survives() {
        // "a" was paired again before the deadline: the old contact is gone, the new one is current.
        val v = vaultWith(older("a"), older("b"))
        OlderPairingSunset.state(v, now)
        v.deleteContact("a")
        v.insertContact(current("a2"))
        assertEquals(1, OlderPairingSunset.sweep(v, null, null, now + period))
        assertNotNull(v.getContact("a2"))
        assertNull(v.getContact("b"))
        assertEquals(1, OlderPairingSunset.removedCount(v))
    }

    @Test
    fun aContactWhoseRecordNowReadsCurrent_isSkipped() {
        val inner = vaultWith(older("a"), older("b"))
        val v = FlakyVault(inner)
        OlderPairingSunset.state(v, now)
        v.contactReadAnswers = mapOf("a" to current("a"))
        assertEquals(1, OlderPairingSunset.sweep(v, null, null, now + period))
        assertNotNull(inner.getContact("a"))
        assertNull(inner.getContact("b"))
    }

    // --- never delete on doubt --------------------------------------------------------------------

    @Test
    fun anUnreadableDeadline_deletesNothing_andWritesNothing() {
        val inner = vaultWith(older("a"))
        inner.putMeta(OlderPairingSunset.DEADLINE_META_KEY, (now - day).toString())
        val v = FlakyVault(inner)
        v.metaReadThrows = setOf(OlderPairingSunset.DEADLINE_META_KEY)
        val before = inner.meta.toMap()
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now))
        assertEquals(OlderPairingSunset.State(1, null), OlderPairingSunset.state(v, now))
        assertNotNull(inner.getContact("a"))
        assertEquals(before, inner.meta, "nothing written")
    }

    @Test
    fun aNullReadOfAStoredDeadline_isNotAbsence_nothingRewritten() {
        // iOS answers null from getMeta on a read error: the key scan still lists the key.
        val inner = vaultWith(older("a"))
        inner.putMeta(OlderPairingSunset.DEADLINE_META_KEY, (now - day).toString())
        val v = FlakyVault(inner)
        v.metaReadNull = setOf(OlderPairingSunset.DEADLINE_META_KEY)
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now))
        assertEquals(OlderPairingSunset.State(1, null), OlderPairingSunset.state(v, now))
        assertEquals((now - day).toString(), inner.getMeta(OlderPairingSunset.DEADLINE_META_KEY), "not re-established")
        assertNotNull(inner.getContact("a"))
    }

    @Test
    fun aFailedKeyScan_establishesNothing() {
        val inner = vaultWith(older("a"))
        val v = FlakyVault(inner)
        v.keyScanFails = true
        assertEquals(OlderPairingSunset.State(1, null), OlderPairingSunset.state(v, now))
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now))
        assertNull(inner.getMeta(OlderPairingSunset.DEADLINE_META_KEY))
    }

    @Test
    fun aGarbageDeadline_deletesNothing_andIsNotRewritten() {
        for (garbage in listOf("abc", "", "-5", "0", "0123", "12x", "99999999999999999999", " 1800000000000")) {
            val v = vaultWith(older("a"))
            v.putMeta(OlderPairingSunset.DEADLINE_META_KEY, garbage)
            assertEquals(0, OlderPairingSunset.sweep(v, null, null, now + 400 * day), "'$garbage'")
            assertEquals(OlderPairingSunset.State(1, null), OlderPairingSunset.state(v, now + 400 * day), "'$garbage'")
            assertNotNull(v.getContact("a"), "'$garbage'")
            assertEquals(garbage, deadlineOf(v), "'$garbage' is left as it is")
        }
    }

    @Test
    fun aDeadlineTooFarAhead_isNotActedOn_andNotRewritten() {
        // The clock was set back after the deadline was stored (or the value is garbage).
        val v = vaultWith(older("a"))
        val far = now + OlderPairingSunset.MAX_AHEAD_MS + 1
        v.putMeta(OlderPairingSunset.DEADLINE_META_KEY, far.toString())
        assertEquals(OlderPairingSunset.State(1, null), OlderPairingSunset.state(v, now))
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now))
        assertEquals(far.toString(), deadlineOf(v))
        // Exactly 30 days + 1 day ahead is still trusted (and not due).
        val edge = now + OlderPairingSunset.MAX_AHEAD_MS
        v.putMeta(OlderPairingSunset.DEADLINE_META_KEY, edge.toString())
        assertEquals(OlderPairingSunset.State(1, 31), OlderPairingSunset.state(v, now))
        // Once the clock is right again, the stored deadline counts.
        assertEquals(1, OlderPairingSunset.sweep(v, null, null, edge))
    }

    @Test
    fun anUnreadableContactList_deletesNothing_andWritesNothing() {
        val inner = vaultWith(older("a"))
        inner.putMeta(OlderPairingSunset.DEADLINE_META_KEY, (now - day).toString())
        val v = FlakyVault(inner)
        v.listThrows = true
        val before = inner.meta.toMap()
        assertEquals(0, OlderPairingSunset.sweep(v, null, null, now))
        assertEquals(OlderPairingSunset.State(0, null), OlderPairingSunset.state(v, now))
        assertEquals(before, inner.meta)
        assertNotNull(inner.getContact("a"))
    }

    @Test
    fun aContactWhoseRecordReadFails_isSkipped_theOthersGo_andTheDeadlineStays() {
        val inner = vaultWith(older("a"), older("b"), older("c"))
        val v = FlakyVault(inner)
        OlderPairingSunset.state(v, now)
        v.contactReadThrows = setOf("a")
        v.contactReadAnswers = mapOf("b" to null)   // the iOS shape of a failed read
        assertEquals(1, OlderPairingSunset.sweep(v, null, null, now + period))
        assertNotNull(inner.getContact("a")); assertNotNull(inner.getContact("b"))
        assertNull(inner.getContact("c"))
        assertEquals((now + period).toString(), inner.getMeta(OlderPairingSunset.DEADLINE_META_KEY), "kept for the next sweep")
        assertEquals(1, OlderPairingSunset.removedCount(v))
        // The next sweep, with the reads working again, finishes the job.
        v.contactReadThrows = emptySet(); v.contactReadAnswers = emptyMap()
        assertEquals(2, OlderPairingSunset.sweep(v, null, null, now + period + day))
        assertNull(inner.getMeta(OlderPairingSunset.DEADLINE_META_KEY))
        assertEquals(3, OlderPairingSunset.removedCount(v))
    }

    @Test
    fun theUserMovingTheClockForward_makesItDue() {
        // Accepted limit (docs): the phone's clock is the only clock.
        val v = vaultWith(older("a"))
        OlderPairingSunset.state(v, now)
        assertEquals(1, OlderPairingSunset.sweep(v, null, null, now + 365 * day))
    }

    // --- the "removed" notice --------------------------------------------------------------------

    @Test
    fun acknowledge_clearsTheCount_andAGarbageOrUnreadableCountReadsZero() {
        val v = vaultWith(older("a"))
        OlderPairingSunset.state(v, now)
        OlderPairingSunset.sweep(v, null, null, now + period)
        assertEquals(1, OlderPairingSunset.removedCount(v))
        OlderPairingSunset.acknowledgeRemoved(v)
        assertEquals(0, OlderPairingSunset.removedCount(v))
        assertNull(v.getMeta(OlderPairingSunset.REMOVED_META_KEY))
        v.putMeta(OlderPairingSunset.REMOVED_META_KEY, "x1")
        assertEquals(0, OlderPairingSunset.removedCount(v))
        val f = FlakyVault(v)
        f.metaReadThrows = setOf(OlderPairingSunset.REMOVED_META_KEY)
        assertEquals(0, OlderPairingSunset.removedCount(f))
    }

    // --- the keys: singletons, never purged per contact, never moved, erased by a wipe ----------

    @Test
    fun theKeysAreVaultSingletons_unmatchedByEveryPurgeClassifier() {
        for (k in listOf(OlderPairingSunset.DEADLINE_META_KEY, OlderPairingSunset.REMOVED_META_KEY)) {
            for (id in listOf("c1", "", "older", "v1", "sunset")) {
                assertFalse(isGroupMetaResidueForGroup(k, id), "$k / $id")
                assertFalse(isGroupMetaResidueForContact(k, id), "$k / $id")
                assertFalse(isScreenshotNoticeResidueForGroup(k, id), "$k / $id")
                assertFalse(isScreenshotNoticeResidueForContact(k, id), "$k / $id")
                assertFalse(isGroupInviteResidueForContact(k, id), "$k / $id")
                assertFalse(isGroupV2ResidueForContact(k, id), "$k / $id")
                assertFalse(isGroupV2ResidueForGroup(k, id), "$k / $id")
                assertFalse(k in ratchetMetaKeysForContact(id), "$k / $id")
            }
            assertFalse(isReferralMetaKey(k))
            assertFalse(MoveMetaPolicy.isAllowedKey(k), "$k never travels in a move")
        }
        assertEquals("older_pairing_sunset_v1", OlderPairingSunset.DEADLINE_META_KEY)
        assertEquals("older_pairing_removed_v1", OlderPairingSunset.REMOVED_META_KEY)
    }

    @Test
    fun theKeysSurviveAManualContactDelete_andDieWithTheWipe() {
        val v = vaultWith(older("a"), older("b"))
        OlderPairingSunset.state(v, now)
        v.putMeta(OlderPairingSunset.REMOVED_META_KEY, "2")
        assertTrue(deleteContactAndPurgeRelay(v, null, "a"))
        assertEquals((now + period).toString(), deadlineOf(v), "a manual delete does not reset the clock")
        assertEquals("2", v.getMeta(OlderPairingSunset.REMOVED_META_KEY))
        v.wipeAllTables()
        assertNull(deadlineOf(v)); assertNull(v.getMeta(OlderPairingSunset.REMOVED_META_KEY))
    }
}
