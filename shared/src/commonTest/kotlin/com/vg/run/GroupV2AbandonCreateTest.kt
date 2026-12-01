package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// GroupV2Manager.createOrAbandon: a create that does not finish in the call leaves
// nothing behind that a later sweep could turn into a group.
class GroupV2AbandonCreateTest {
    private fun up() = aeadUp() && x25519Up()

    private fun GroupV2Phone.assertNothingLocal() {
        assertTrue(vault.metaKeys().none { isGroupV2MetaKey(it) }, "no v2 record, create op or abandon marker left")
        assertTrue(vault.getAllGroups().isEmpty(), "no group rows")
        assertTrue(mgr.deliveryInboxes().isEmpty())
    }

    @Test
    fun transportFailureBeforeTheRelayAppliedIt_leavesNothing() {
        if (!up()) return
        val w = GroupV2World(11)
        val (a, b) = w.phones("A", "B")
        w.relay.faults = { if (it.op == "POST create") FakeFault.FAIL_BEFORE else null }
        val r = a.mgr.createOrAbandon("G", listOf(a.contactOf(b)))
        assertEquals(GroupV2CreateStatus.RETRY_LATER, r.status)
        a.assertNothingLocal()
        assertTrue(w.relay.inboxes.isEmpty(), "the minted inbox was deleted")
        w.relay.faults = { null }
        a.mgr.resumePending(); a.mgr.sweepAll()
        a.assertNothingLocal()
        assertTrue(w.relay.groups.isEmpty())
        assertTrue(w.bus.isEmpty(), "no invite ever left")
    }

    @Test
    fun answerLostAfterTheRelayAppliedIt_leavesOnlyAnOrphanAtVersionZero() {
        if (!up()) return
        val w = GroupV2World(12)
        val (a, b) = w.phones("A", "B")
        w.relay.faults = { if (it.op == "POST create") FakeFault.DROP_RESPONSE else null }
        val r = a.mgr.createOrAbandon("G", listOf(a.contactOf(b)))
        assertEquals(GroupV2CreateStatus.RETRY_LATER, r.status)
        a.assertNothingLocal()
        assertTrue(w.relay.inboxes.isEmpty(), "the inbox (bound at the relay) was deleted")
        // RELAY_SPEC 3.27 (R-H2): deleting the inbox freed the group's only slot, so the relay
        // removed the orphan group at once (before 3.27 it stayed at version 0 until it expired).
        assertTrue(w.relay.groups.isEmpty(), "the orphan group went with its last slot")
        assertEquals(1, w.relay.groupsRemoved)
        w.relay.faults = { null }
        a.mgr.resumePending(); a.mgr.sweepAll()
        a.assertNothingLocal()
        assertTrue(w.bus.isEmpty())
    }

    @Test
    fun killBetweenTheAbandonsSteps_isFinishedByTheNextResume() {
        if (!up()) return
        for (point in listOf("abandon.marked", "abandon.removed", "abandon.inbox", "create.minted", "create.chosen")) {
            val w = GroupV2World(13)
            val (a, b) = w.phones("A", "B")
            w.relay.faults = { if (it.op == "POST create") FakeFault.FAIL_BEFORE else null }
            assertTrue(a.runKilledAt(point) { a.mgr.createOrAbandon("G", listOf(a.contactOf(b))) }, "died at $point")
            w.relay.faults = { null }   // the relay is fine again: still nothing may be created
            a.mgr.resumePending(); a.mgr.sweepAll()
            a.assertNothingLocal()
            assertTrue(w.relay.inboxes.isEmpty(), "inbox deleted after a kill at $point")
            assertTrue(w.relay.groups.isEmpty(), "no group after a kill at $point")
        }
    }

    @Test
    fun killAfterTheRecordWasWritten_keepsTheCompletedGroup() {
        if (!up()) return
        val w = GroupV2World(14)
        val (a, b) = w.phones("A", "B")
        assertTrue(a.runKilledAt("create.recorded") { a.mgr.createOrAbandon("G", listOf(a.contactOf(b))) })
        a.mgr.resumePending()
        val gid = w.relay.groups.keys.single()
        assertTrue(a.mgr.isV2(gid), "it did complete: kept")
        assertTrue(a.vault.metaKeys().none { it.startsWith(GroupV2MetaKeys.ABANDON_PREFIX) || it.startsWith(GroupV2MetaKeys.CREATE_PREFIX) })
        assertTrue(a.activeAt(gid), "its delivery inbox was not deleted")
    }

    @Test
    fun completedCreate_leavesNoMarker() {
        if (!up()) return
        val w = GroupV2World(15)
        val (a, b) = w.phones("A", "B")
        val r = a.mgr.createOrAbandon("G", listOf(a.contactOf(b)))
        assertEquals(GroupV2CreateStatus.CREATED, r.status)
        assertTrue(a.vault.metaKeys().none { it.startsWith(GroupV2MetaKeys.ABANDON_PREFIX) || it.startsWith(GroupV2MetaKeys.CREATE_PREFIX) })
    }
}
