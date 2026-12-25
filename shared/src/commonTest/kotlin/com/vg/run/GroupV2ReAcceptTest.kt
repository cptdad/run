package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Accepting a new invite to a group this phone was removed from (review 2026-11-30,
// findings 3 and 4). The accept replaces the removed identity and deletes its old
// delivery inbox, so it must first know that nothing the old identity can still
// show waits there:
//  * finding 3 (message loss): the step before the accept (absorbing never-shown blobs)
//    leases the whole inbox; when its acknowledgement or release is lost, the blobs stay
//    hidden from a peek for the lease, and the peek's 0 let the accept delete them;
//  * finding 4: an inbox holding only blobs the old identity can NEVER open (they need a
//    roster it can no longer fetch) must not make the accept wait for a screen drain.
// ---------------------------------------------------------------------------

private val ACCEPTED = setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING)

private fun GroupV2Phone.memberInbox(gid: String): String =
    mgr.deliveryInboxes().single { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId

private fun GroupV2Phone.slotOf(gid: String, other: GroupV2Phone, by: GroupV2Phone): Int =
    by.mgr.memberNames(gid).single { !it.isSelf && it.name == other.name }.slot

class GroupV2ReAcceptTest {

    /** A, B, C in a group, tags settled; [beforeRemoval] runs while C is still a member; then A removes C, C learns it, A invites C again. */
    private fun removedAndInvitedAgain(beforeRemoval: (GroupV2World, GroupV2Phone, GroupV2Phone, String) -> Unit): Triple<GroupV2World, GroupV2Phone, String> {
        val w = GroupV2World()
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        w.settleTags(gid)
        beforeRemoval(w, a, b, gid)
        assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, c.slotOf(gid, c, a)))
        assertEquals(GroupV2StatusKind.REMOVED, c.mgr.refresh(gid).kind)
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(c)))
        w.deliver()
        assertTrue(c.mgr.pendingInvites().single().replacesExisting)
        return Triple(w, c, gid)
    }

    private fun lostAckOrRelease(withAsk: Boolean) {
        if (!gv2Up()) return
        val (w, c, gid) = removedAndInvitedAgain { w, a, b, gid ->
            // A text C can still open (its version), and, for the ack case, an ask after it.
            assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "unread before the removal").status)
            if (withAsk) assertTrue(a.mgr.postSilentForTest(gid, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)))
            assertTrue(w.relay.queued(w.phone("C").memberInbox(gid)) >= 1)
        }
        val oldInbox = c.memberInbox(gid)
        // The acknowledgement / release of the accept's absorb step never reaches the relay.
        w.relay.faults = { if (it.op == "POST ack") FakeFault.FAIL_BEFORE else null }
        val r = c.mgr.acceptInvite(gid)
        w.relay.faults = { null }
        assertTrue(r == GroupV2OpResult.DRAIN_FIRST || r == GroupV2OpResult.RETRY_LATER, "not accepted over a hidden blob: $r")
        assertTrue(w.relay.inboxes.containsKey(oldInbox), "the old inbox was not deleted")
        // The lease lapses; the screen shows the text; then the accept goes through.
        w.now += maxOf(w.relay.leaseMs, GroupV2Manager.LEASE_UNKNOWN_MS) + 1
        assertEquals(listOf("unread before the removal"), c.drain(gid))
        assertTrue(c.mgr.acceptInvite(gid) in ACCEPTED)
    }

    /**
     * Review b6d61a4 (P1): `POST /ack` answers 200 even when the item failed (RELAY_SPEC 3.4). An
     * item answered 429 (not settled) must keep the "hidden by our lease" guard, as a lost answer does.
     */
    @Test
    fun anAckItemThatFailed_underAnHttp200_isNotASettledLease() {
        if (!gv2Up()) return
        val (w, c, gid) = removedAndInvitedAgain { _, _, b, gid ->
            assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "unread before the removal").status)
        }
        val oldInbox = c.memberInbox(gid)
        // The relay answers 200 but says the item was not processed (and does nothing).
        w.relay.faults = { if (it.op == "POST ack") FakeFault.RATE_LIMIT_ITEM else null }
        val r = c.mgr.acceptInvite(gid)
        w.relay.faults = { null }
        assertTrue(r == GroupV2OpResult.DRAIN_FIRST || r == GroupV2OpResult.RETRY_LATER, "not accepted over a hidden blob: $r")
        assertTrue(w.relay.inboxes.containsKey(oldInbox), "the old inbox was not deleted")
    }

    /**
     * Review b6d61a4 (P1): a SCREEN drain's live lease hides its blobs from a peek, like an absorb's.
     * A re-accept while the conversation holds them (or after the screen gave them back with a
     * release that went unanswered) must not delete the old inbox under them.
     */
    @Test
    fun aScreenDrainsLease_live_orAbandonedWithALostRelease_keepsTheOldInbox() {
        if (!gv2Up()) return
        val (w, c, gid) = removedAndInvitedAgain { _, _, b, gid ->
            assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "on the screen").status)
        }
        val oldInbox = c.memberInbox(gid)
        // The conversation is open: its drain holds the text (not committed yet).
        val p = c.mgr.drainPending(gid)
        assertEquals(listOf("on the screen"), p.result.messages.map { it.text })
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.acceptInvite(gid), "a live screen lease")
        assertTrue(w.relay.inboxes.containsKey(oldInbox))
        // The screen gives them back, but the release never reaches the relay.
        w.relay.faults = { if (it.op == "POST ack") FakeFault.FAIL_BEFORE else null }
        p.abandon()
        w.relay.faults = { null }
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.acceptInvite(gid), "an abandoned lease whose release was lost")
        assertTrue(w.relay.inboxes.containsKey(oldInbox))
        // The lease lapses; the screen shows and commits; then the accept goes through.
        w.now += maxOf(w.relay.leaseMs, GroupV2Manager.LEASE_UNKNOWN_MS) + 1
        assertEquals(listOf("on the screen"), c.drain(gid))
        assertTrue(c.mgr.acceptInvite(gid) in ACCEPTED)
    }

    /**
     * Review 7baa237 (P1): a lock clears the phone's RAM, not the relay's lease. A screen lease of
     * the removed identity whose release was lost survives the lock; after unlock the re-accept must
     * still wait.
     */
    @Test
    fun aLeaseFromBeforeTheLock_stillKeepsTheOldInbox() {
        if (!gv2Up()) return
        val (w, c, gid) = removedAndInvitedAgain { _, _, b, gid ->
            assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "before the lock").status)
        }
        val oldInbox = c.memberInbox(gid)
        val p = c.mgr.drainPending(gid)
        assertEquals(listOf("before the lock"), p.result.messages.map { it.text })
        w.relay.faults = { if (it.op == "POST ack") FakeFault.FAIL_BEFORE else null }
        p.abandon()
        w.relay.faults = { null }
        // Lock and unlock: RAM gone, the relay's lease is not.
        c.mgr.scrubInMemory()
        c.mgr.unlock()
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.acceptInvite(gid))
        assertTrue(w.relay.inboxes.containsKey(oldInbox))
        // Once the lease can no longer hold, the text is read and the accept goes through.
        w.now += GroupV2Manager.LEASE_UNKNOWN_MS + 1
        c.mgr.unlock()
        assertEquals(listOf("before the lock"), c.drain(gid))
        assertTrue(c.mgr.acceptInvite(gid) in ACCEPTED)
        assertTrue(c.vault.meta.keys.none { it.startsWith(GroupV2MetaKeys.LEASE_FENCE_PREFIX) }, "no fence left behind")
    }

    /**
     * Review 7baa237 (P1) set the re-accept's hold to the relay's longest lease (3 600 s, RELAY_SPEC
     * 3.3). Since 2026-12-24 the hold is LEASE_EVICT_GUARD_MS (both relays run the default 60 s
     * lease): inside it the re-accept waits. A relay configured with a longer lease is the stated
     * residual (docs/vault-relay-internals.md); not pinned here.
     */
    @Test
    fun aLostRelease_holdsTheReAccept_forTheDefaultLeasePlusMargin() {
        if (!gv2Up()) return
        val (w, c, gid) = removedAndInvitedAgain { _, _, b, gid ->
            assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "behind a lost release").status)
        }
        val oldInbox = c.memberInbox(gid)
        w.relay.faults = { if (it.op == "POST ack") FakeFault.FAIL_BEFORE else null }
        assertTrue(c.mgr.acceptInvite(gid) !in ACCEPTED)
        w.relay.faults = { null }
        w.now += 30_000L
        assertEquals(GroupV2OpResult.RETRY_LATER, c.mgr.acceptInvite(gid), "still inside the hold")
        assertTrue(w.relay.inboxes.containsKey(oldInbox))
    }

    @Test
    fun aLostRelease_beforeTheAccept_neverDeletesABlobTheOldIdentityCanShow() = lostAckOrRelease(withAsk = false)

    @Test
    fun aLostAck_beforeTheAccept_neverDeletesABlobTheOldIdentityCanShow() = lostAckOrRelease(withAsk = true)

    @Test
    fun onlyBlobsTheOldIdentityCanNeverOpen_theReAcceptNeedsNoDrain() {
        if (!gv2Up()) return
        val (w, c, gid) = removedAndInvitedAgain { _, a, b, gid ->
            // B is removed (a roster C will never fetch) and A writes under it.
            assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, b.slotOf(gid, b, a)))
            assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "under the newer roster").status)
        }
        assertTrue(w.relay.queued(c.memberInbox(gid)) >= 1)
        // No screen drain in between.
        assertTrue(c.mgr.acceptInvite(gid) in ACCEPTED, "nothing the old identity could show waits")
    }

    @Test
    fun aShowableBlobLeftBehind_stillMakesTheReAcceptWaitForTheScreen() {
        if (!gv2Up()) return
        val (_, c, gid) = removedAndInvitedAgain { _, a, b, gid ->
            assertEquals(GroupV2SendStatus.DELIVERED, b.mgr.sendDetailed(gid, "still readable").status)
            assertEquals(GroupV2OpResult.OK, a.mgr.removeMember(gid, b.slotOf(gid, b, a)))
            assertEquals(GroupV2SendStatus.DELIVERED, a.mgr.sendDetailed(gid, "under the newer roster").status)
        }
        assertEquals(GroupV2OpResult.DRAIN_FIRST, c.mgr.acceptInvite(gid))
        assertEquals(listOf("still readable"), c.drain(gid))
        assertTrue(c.mgr.acceptInvite(gid) in ACCEPTED)
    }
}
