package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Build spec 11.6: a leave obligation (`grp_v2l:<groupId>`) is retried for 7 days from the moment this
// build first saw it. Past that, the next call with a transport makes ONE last attempt and deletes it
// whatever the answer; when the relay half did not get through, its own inboxes go into the relay purge
// queue in the same write. One no such call ever reached is deleted at unlock 14 days after the stamp,
// its inboxes queued the same way. The stamp is a trailing part of the value
// ([GroupV2LeaveObligation.expiresAt]); a value 2.0.17 wrote has none and is stamped at first sight. A
// value that does not decode is deleted at first sight.
// ---------------------------------------------------------------------------

class GroupV2LeaveLifetimeTest {

    private companion object {
        const val DAY = 24L * 60 * 60 * 1000
        const val LIFE = GroupV2LeaveLifetime.LIFETIME_MS

        // Written by the released 2.0.17 encoder (d9bb8978): a member's leave with the relay down
        // (GroupV2World seed 1, `DELETE member` failing) and an admin's dissolve with the relay down
        // (seed 7, `DELETE group` failing); the stored `grp_v2l:` values, byte for byte.
        const val GID_2017_L = "TbvC1_IPSxUeNkP-VRQzgikqJWx4l0Pq"
        const val OB_2017_L = "L|2|2|L9MKlAwBsAZdVvEEBUDe11YpHEBZH2RSIeZKulEjUAQ|1|Ro8ekHp1YIc9nuUbxvz7cvZsMdZKOysf|" +
            "66tq4Ax75rndMR3rt4nKTwu8t86wPwY0mjaNjIVN7mM"
        const val GID_2017_D = "1usMsGWPmItFiMBPoXa80o2_uJY12RVZ"
        const val OB_2017_D = "D|1|Ly8LCwMKx_XLBw3eVOrr0DCmF-HmjGYNPngiZmBhU_0|1|fcXpE-wxE_yBZtypB0IZ_kjcJPhTMnCm|" +
            "IVbnd3UrpFeWfQZtky9qSpeH0FjTjnCcYqkX91b-EzQ"
        const val INBOX_2017_L = "Ro8ekHp1YIc9nuUbxvz7cvZsMdZKOysf"
    }

    private fun obOf(p: GroupV2Phone, gid: String): GroupV2LeaveObligation? =
        p.vault.meta[GroupV2MetaKeys.leaveKey(gid)]?.let { GroupV2LeaveObligation.decode(it) }

    /** The relay purge queue: inbox id to read capability. */
    private fun queued(p: GroupV2Phone): Map<String, String> =
        p.vault.meta.filterKeys { it.startsWith(RelayPurgeQueue.PREFIX) }
            .map { (k, v) -> k.removePrefix(RelayPurgeQueue.PREFIX) to v.substringAfter('|') }.toMap()

    /** The control sweep's run of the relay purge queue, over the same fake relay. */
    private fun purgeSweep(w: GroupV2World, p: GroupV2Phone): Int =
        MessageManager(p.vault, FakeGroupRelay.BASE, w.relay).runQueuedRelayPurges(w.now)

    private fun count(w: GroupV2World, op: String) = w.relay.log.count { it == op }

    /** C leaves while the relay leave call fails; returns (world, C, group id to C's member inbox). */
    private fun leftWithTheRelayDown(seed: Int = 1): Triple<GroupV2World, GroupV2Phone, Pair<String, String>> {
        val w = GroupV2World(seed)
        val (a, b, c) = w.phones("A", "B", "C")
        val gid = w.formGroup(a, listOf(b, c))
        val inbox = c.mgr.deliveryInboxes().first { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId
        w.relay.faults = { if (it.op == "DELETE member") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.OK, c.mgr.leave(gid))
        return Triple(w, c, gid to inbox)
    }

    // ------------------------------------------------------------ codec

    @Test
    fun codec_aStampRoundTrips_a2017ValueDecodesWithoutOne_andReEncodesByteForByte() {
        val ob = GroupV2LeaveObligation(GroupV2LeaveObligation.LEAVE, listOf("3", "c"), listOf("i" to "r"), expiresAt = 1_234L)
        assertEquals("L|2|3|c|1|i|r|e1234", ob.encode())
        val back = GroupV2LeaveObligation.decode(ob.encode())!!
        assertEquals(1_234L, back.expiresAt); assertEquals(ob.args, back.args); assertEquals(ob.inboxes, back.inboxes)
        for (v in listOf(OB_2017_L, OB_2017_D)) {
            val old = GroupV2LeaveObligation.decode(v)
            assertNotNull(old, "a 2.0.17 value still decodes")
            assertNull(old.expiresAt, "and carries no stamp")
            assertEquals(v, old.encode(), "unstamped, it encodes exactly as 2.0.17 wrote it")
            assertEquals("$v|e99", old.withExpiry(99).encode())
        }
        assertEquals(listOf(INBOX_2017_L), GroupV2LeaveObligation.decode(OB_2017_L)!!.inboxes.map { it.first })
        for (junk in listOf("L|0|0|e", "L|0|0|e-1", "L|0|0|x5", "L|0|0|e1|e2", "L|0|0|e1x", "L|0|0|E5", "L|0|0|e1234567890123456789")) {
            assertNull(GroupV2LeaveObligation.decode(junk), junk)
        }
    }

    // ------------------------------------------------------------ the ceiling

    @Test
    fun aFailingRelay_isRetriedAndKeptInsideTheLifetime_thenGetsOneLastAttempt_andIsDeletedWithItsInboxQueued() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val (gid, inbox) = g
        val t0 = w.now
        assertEquals(t0 + LIFE, obOf(c, gid)!!.expiresAt, "the encoder stamps a new obligation")
        val cap = obOf(c, gid)!!.inboxes.single { it.first == inbox }.second
        // Just inside the lifetime: tried again, kept, still on the push surface and still holding back a re-join.
        w.now = t0 + LIFE - 1
        c.kill()
        val before = w.relay.requests
        c.mgr.resumePending()
        assertTrue(w.relay.requests > before, "the relay half is tried again")
        assertNotNull(obOf(c, gid))
        assertEquals(t0 + LIFE, obOf(c, gid)!!.expiresAt, "a retry does not renew the stamp")
        assertTrue(groupV2InboundInboxes(c.vault).any { it.inboxId == inbox })
        // The lifetime has passed: still owed until its last attempt, so still on the push surface.
        w.now = t0 + LIFE
        assertTrue(groupV2InboundInboxes(c.vault).any { it.inboxId == inbox }, "an expired, unsettled obligation still counts")
        assertTrue(allPushableInboxes(c.vault).any { it.inboxId == inbox && it.readCap == cap }, "and is on the push-removal list")
        w.relay.log.clear()
        c.mgr.resumePending()
        assertTrue(count(w, "DELETE member") > 0, "one last attempt")
        assertEquals(0, count(w, "DELETE inbox"), "no inbox delete without an answer to the leave: the queue sends it")
        assertNull(c.vault.meta[GroupV2MetaKeys.leaveKey(gid)], "deleted after the last attempt, whatever the answer")
        assertEquals(mapOf(inbox to cap), queued(c), "its own inbox is queued with its read capability")
        assertTrue(c.vault.meta.keys.none { gid in it }, "nothing names the group any more")
        assertTrue(groupV2InboundInboxes(c.vault).none { it.inboxId == inbox })
        // The control sweep runs the queue: the inbox is deleted at the relay, which frees the slot.
        assertTrue(w.relay.inboxes.containsKey(inbox), "still alive at the relay before the purge sweep")
        assertEquals(1, purgeSweep(w, c))
        assertFalse(w.relay.inboxes.containsKey(inbox), "the purge sweep issued the delete")
        assertTrue(w.relay.state(gid)?.slots?.none { it.inboxId == inbox } != false, "the slot went with the inbox")
        assertTrue(queued(c).isEmpty())
    }

    @Test
    fun anExpiredLeave_theRelayAnswers_oneAttempt_recordGone_nothingQueued() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val (gid, inbox) = g
        w.now += LIFE + DAY
        w.relay.faults = { null }
        c.kill()
        c.mgr.unlock()
        assertNotNull(obOf(c, gid), "expired, not overdue: unlock leaves it to the connected sweep")
        w.relay.log.clear()
        c.mgr.resumePending()
        assertEquals(1, count(w, "DELETE member"), "exactly one attempt, and it got through")
        assertEquals(1, count(w, "DELETE inbox"))
        assertNull(c.vault.meta[GroupV2MetaKeys.leaveKey(gid)])
        assertTrue(queued(c).isEmpty(), "nothing queued after a successful last attempt")
        assertFalse(w.relay.inboxes.containsKey(inbox))
        assertTrue(w.relay.state(gid)?.slots?.none { it.state == "ACTIVE" && it.inboxId == inbox } != false, "the slot is freed")
    }

    @Test
    fun noRetryLoop_aSecondSweepAfterTheLastAttemptMakesNoRelayCall() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val gid = g.first
        w.now += LIFE
        c.mgr.resumePending()
        assertNull(obOf(c, gid))
        w.relay.log.clear()
        val before = w.relay.requests
        c.mgr.resumePending()
        c.kill(); c.mgr.unlock(); c.mgr.resumePending()
        assertEquals(before, w.relay.requests, "nothing left to try: no relay call")
        assertEquals(0, count(w, "DELETE member"))
    }

    @Test
    fun aLeaveTheRelayAnswers_behavesAsBefore() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val (gid, inbox) = g
        w.relay.faults = { null }
        w.now += 3 * DAY
        c.mgr.resumePending()
        assertNull(c.vault.meta[GroupV2MetaKeys.leaveKey(gid)])
        assertTrue("DELETE member" in w.relay.log)
        assertTrue(w.relay.state(gid)?.slots?.none { it.state == "ACTIVE" && it.inboxId == inbox } != false, "the slot is freed")
    }

    // ------------------------------------------------------------ a value 2.0.17 wrote

    @Test
    fun a2017Leave_isStampedAtFirstSight_andExecutedWhenTheRelayAnswers() {
        if (!gv2Up()) return
        for ((gid, v, op) in listOf(Triple(GID_2017_L, OB_2017_L, "DELETE member"), Triple(GID_2017_D, OB_2017_D, "DELETE group"))) {
            val w = GroupV2World()
            val p = w.phone("N")
            p.vault.meta[GroupV2MetaKeys.leaveKey(gid)] = v
            val t0 = w.now
            w.relay.faults = { FakeFault.FAIL_BEFORE }
            p.mgr.resumePending()
            assertEquals("$v|e${t0 + LIFE}", p.vault.meta[GroupV2MetaKeys.leaveKey(gid)], "stamped at first sight, nothing else changed")
            // Two days later the relay answers (it knows no such group any more: rejected = done).
            w.now = t0 + 2 * DAY
            w.relay.faults = { null }
            w.relay.log.clear()
            p.mgr.resumePending()
            assertTrue(op in w.relay.log, "the relay half ran ($op)")
            assertNull(p.vault.meta[GroupV2MetaKeys.leaveKey(gid)])
        }
    }

    @Test
    fun a2017Leave_withTheRelayNeverAnswering_getsItsLastAttempt7DaysAfterFirstSight_notAtOnce() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val p = w.phone("N")
        val key = GroupV2MetaKeys.leaveKey(GID_2017_L)
        p.vault.meta[key] = OB_2017_L
        w.relay.faults = { FakeFault.FAIL_BEFORE }
        assertTrue(groupV2InboundInboxes(p.vault).any { it.inboxId == INBOX_2017_L }, "unstamped counts")
        val t0 = w.now
        p.mgr.resumePending()
        assertNotNull(p.vault.meta[key], "carried over from 2.0: not expired at once")
        w.now = t0 + LIFE - 1
        p.mgr.resumePending()
        assertNotNull(p.vault.meta[key])
        w.now = t0 + LIFE
        val before = w.relay.requests
        p.mgr.resumePending()
        assertTrue(w.relay.requests > before, "one last attempt")
        assertNull(p.vault.meta[key])
        assertEquals(setOf(INBOX_2017_L), queued(p).keys, "the 2.0 obligation's inbox is queued for the relay delete")
        assertTrue(groupV2InboundInboxes(p.vault).isEmpty())
    }

    // ------------------------------------------------------------ a value that does not decode

    @Test
    fun anUndecodableObligation_isDeletedAtFirstSight_withNoRelayCall() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val p = w.phone("N")
        val key = GroupV2MetaKeys.leaveKey(GID_2017_L)
        p.vault.meta[key] = "L|2|2|cap|9"
        val before = w.relay.requests
        p.mgr.resumePending()
        assertEquals(before, w.relay.requests)
        assertNull(p.vault.meta[key])
    }

    // ------------------------------------------------------------ clock jumps

    @Test
    fun clockBackwards_neverExpiresEarly_andTheLifetimeRunsAtMost7DaysFromTheJump() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val gid = g.first
        val t0 = w.now
        // The clock is set back 30 days (before the stamp was written).
        w.now = t0 - 30 * DAY
        c.mgr.resumePending()
        assertNotNull(obOf(c, gid), "a backward jump does not end it")
        assertEquals(w.now + LIFE, obOf(c, gid)!!.expiresAt, "lowered to 7 days from the jump, not kept 37 days ahead")
        w.now = t0 - 30 * DAY + LIFE - 1
        c.mgr.resumePending()
        assertNotNull(obOf(c, gid))
        w.now = t0 - 30 * DAY + LIFE
        c.mgr.resumePending()
        assertNull(obOf(c, gid), "gone 7 days after the jump (the old stamp alone would have kept it 30 days longer)")
    }

    @Test
    fun clockBackwards_aLittle_keepsItAtLeast7DaysOfRealTime() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val gid = g.first
        val t0 = w.now
        w.now = t0 + DAY
        c.mgr.resumePending()
        assertEquals(t0 + LIFE, obOf(c, gid)!!.expiresAt, "inside the lifetime: untouched")
        // One day later in real time the clock steps back an hour: the stamp moves to 7 days from now.
        w.now = t0 - 60 * 60 * 1000L
        c.mgr.resumePending()
        assertEquals(w.now + LIFE, obOf(c, gid)!!.expiresAt)
    }

    @Test
    fun clockForwards_rightAfterTheWrite_theLeaveIsStillAttemptedOnce() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val (gid, inbox) = g
        // A forward correction of 8 days right after the write: the obligation is past its lifetime
        // before any retry ran. Unlock keeps it (not overdue); the first connected sweep tries it.
        w.now += LIFE + DAY
        c.kill()
        c.mgr.unlock()
        assertNotNull(obOf(c, gid))
        w.relay.faults = { null }
        w.relay.log.clear()
        c.mgr.resumePending()
        assertEquals(1, count(w, "DELETE member"), "attempted once")
        assertNull(obOf(c, gid))
        assertTrue(queued(c).isEmpty())
        assertTrue(w.relay.state(gid)?.slots?.none { it.state == "ACTIVE" && it.inboxId == inbox } != false)
    }

    @Test
    fun clockForwards_pastTwiceTheLifetime_unlockDeletesIt_withNoRelayCall_andQueuesTheInbox() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val (gid, inbox) = g
        w.now += 400 * DAY
        c.kill()
        val before = w.relay.requests
        c.mgr.unlock()
        assertEquals(before, w.relay.requests)
        assertNull(obOf(c, gid))
        assertEquals(setOf(inbox), queued(c).keys, "only the queued inbox delete is left")
    }

    @Test
    fun overdueAtUnlock_isDeletedWithoutAnAttempt_inOneWriteWithItsQueuedInbox() {
        if (!gv2Up()) return
        val (w, c, g) = leftWithTheRelayDown()
        val (gid, inbox) = g
        val t0 = w.now
        val key = GroupV2MetaKeys.leaveKey(gid)
        val stored = c.vault.meta.getValue(key)
        val cap = obOf(c, gid)!!.inboxes.single().second
        w.now = t0 + LIFE + LIFE - 1
        c.kill(); c.mgr.unlock()
        assertEquals(stored, c.vault.meta[key], "one ms short of twice the lifetime: kept for the connected sweep")
        w.now = t0 + 2 * LIFE
        // A write that fails: the delete of the obligation throws inside the transaction, so the queued
        // entry written before it in the same write is rolled back. Neither happens.
        c.vault.transactional = true
        c.vault.failDelete = { it == key }
        val before = w.relay.requests
        c.kill(); c.mgr.unlock()
        assertEquals(stored, c.vault.meta[key], "kept unchanged")
        assertTrue(queued(c).isEmpty(), "and nothing queued")
        // The write goes through: both at once, and still no relay call.
        c.vault.failDelete = { false }
        c.kill(); c.mgr.unlock()
        assertEquals(before, w.relay.requests, "no attempt for an overdue obligation")
        assertNull(c.vault.meta[key])
        assertEquals(mapOf(inbox to cap), queued(c))
        val entry = c.vault.meta.getValue(RelayPurgeQueue.key(inbox))
        assertEquals(w.now + RelayPurgeQueue.LIFETIME_MS, entry.substringBefore('|').toLong(), "the queue's own 7 days from now")
    }

    @Test
    fun lifetimeVerdicts_arePinned() {
        val ob = GroupV2LeaveObligation(GroupV2LeaveObligation.LEAVE, listOf("-1", "m"), emptyList(), expiresAt = 1_000L + LIFE)
        assertEquals(GroupV2LeaveLifetime.Verdict.STAMP, GroupV2LeaveLifetime.verdict(GroupV2LeaveObligation(ob.kind, ob.args, ob.inboxes), 5L))
        assertEquals(GroupV2LeaveLifetime.Verdict.LIVE, GroupV2LeaveLifetime.verdict(ob, 1_000L))
        assertEquals(GroupV2LeaveLifetime.Verdict.CLAMP, GroupV2LeaveLifetime.verdict(ob, 999L))
        assertEquals(GroupV2LeaveLifetime.Verdict.LIVE, GroupV2LeaveLifetime.verdict(ob, 1_000L + LIFE - 1))
        assertEquals(GroupV2LeaveLifetime.Verdict.EXPIRED, GroupV2LeaveLifetime.verdict(ob, 1_000L + LIFE))
        assertEquals(GroupV2LeaveLifetime.Verdict.EXPIRED, GroupV2LeaveLifetime.verdict(ob, 1_000L + 2 * LIFE - 1))
        assertEquals(GroupV2LeaveLifetime.Verdict.OVERDUE, GroupV2LeaveLifetime.verdict(ob, 1_000L + 2 * LIFE))
        assertEquals(GroupV2LeaveLifetime.Verdict.OVERDUE, GroupV2LeaveLifetime.verdict(ob, Long.MAX_VALUE))
        assertEquals(GroupV2LeaveLifetime.Verdict.STAMP, GroupV2LeaveLifetime.verdict(GroupV2LeaveObligation(ob.kind, ob.args, ob.inboxes), Long.MAX_VALUE))
        assertTrue(GroupV2LeaveLifetime.isFinal(GroupV2LeaveLifetime.Verdict.EXPIRED))
        assertTrue(GroupV2LeaveLifetime.isFinal(GroupV2LeaveLifetime.Verdict.OVERDUE))
        for (v in listOf(GroupV2LeaveLifetime.Verdict.LIVE, GroupV2LeaveLifetime.Verdict.STAMP, GroupV2LeaveLifetime.Verdict.CLAMP)) {
            assertFalse(GroupV2LeaveLifetime.isFinal(v))
        }
        assertEquals(RelayPurgeQueue.LIFETIME_MS, LIFE)
        assertEquals(7 * DAY, LIFE)
    }

    // ------------------------------------------------------------ re-join

    @Test
    fun aReJoin_isHeldBackInsideTheLifetime_andGoesAheadOnceItExpired() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, d) = w.phones("A", "B", "D")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        // D owes the relay half of an earlier membership, first seen almost 7 days ago; the relay refuses the leave.
        val key = GroupV2MetaKeys.leaveKey(gid)
        val slotCap = "L9MKlAwBsAZdVvEEBUDe11YpHEBZH2RSIeZKulEjUAQ"
        d.vault.meta[key] = GroupV2LeaveObligation(GroupV2LeaveObligation.LEAVE, listOf("5", slotCap), emptyList(), expiresAt = w.now + 60_000L).encode()
        w.relay.faults = { if (it.op == "DELETE member") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.RETRY_LATER, d.mgr.acceptInvite(gid))
        assertNotNull(d.vault.meta[key])
        w.now += 60_000L
        w.relay.log.clear()
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid), "the expired obligation gets its last attempt and no longer holds the accept back")
        assertTrue("DELETE member" in w.relay.log, "the last attempt was made")
        assertNull(d.vault.meta[key])
    }

    @Test
    fun aReJoin_overAnUndecodableObligation_goesAhead() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, d) = w.phones("A", "B", "D")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        d.vault.meta[GroupV2MetaKeys.leaveKey(gid)] = "junk"
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid))
        assertNull(d.vault.meta[GroupV2MetaKeys.leaveKey(gid)])
    }

    // ------------------------------------------------------------ device move

    @Test
    fun aMovedObligation_keepsItsStamp_andAnUnstampedOneIsStampedOnTheNewPhone() {
        if (!gv2Up()) return
        // Another seed than the 2.0.17 fixture's world, so the two group ids differ.
        val (w, c, g) = leftWithTheRelayDown(seed = 3)
        val gid = g.first
        check(gid != GID_2017_L)
        val stamped = c.vault.meta.getValue(GroupV2MetaKeys.leaveKey(gid))
        val t0 = w.now
        // The `_meta` part of a move bundle (what VaultSnapshotIo.export carries): the obligation is on it.
        val bundleMeta = c.vault.meta.filterKeys { MoveMetaPolicy.isAllowedKey(it) }
        assertEquals(stamped, bundleMeta[GroupV2MetaKeys.leaveKey(gid)], "carried by the move bundle")
        val fresh = w.phone("New")
        val withOld = VaultSnapshot(emptyList(), emptyList(), emptyList(), emptyList(), bundleMeta + (GroupV2MetaKeys.leaveKey(GID_2017_L) to OB_2017_L))
        w.now = t0 + 2 * DAY
        VaultSnapshotIo.import(fresh.vault, withOld, counterJump = 0L, bundleId = "bundle-1")
        fresh.kill()
        assertEquals(stamped, fresh.vault.meta[GroupV2MetaKeys.leaveKey(gid)], "imported verbatim")
        fresh.mgr.resumePending()
        assertEquals(t0 + LIFE, obOf(fresh, gid)!!.expiresAt, "the original stamp: no new 7 days for a moved obligation")
        assertEquals(w.now + LIFE, obOf(fresh, GID_2017_L)!!.expiresAt, "a 2.0 one is stamped at first sight on the new phone")
        w.now = t0 + LIFE
        fresh.mgr.resumePending()
        assertNull(obOf(fresh, gid))
        assertNotNull(obOf(fresh, GID_2017_L))
        w.now = t0 + 2 * DAY + LIFE
        fresh.mgr.resumePending()
        assertNull(obOf(fresh, GID_2017_L))
    }

    // ------------------------------------------------------------ dissolve past its lifetime

    private class Dissolved(val w: GroupV2World, val a: GroupV2Phone, val gid: String, val inbox: String)

    /** Admin A ends the group (B is the other member) while `DELETE group` fails. */
    private fun dissolvedWithTheRelayDown(): Dissolved {
        val w = GroupV2World()
        val (a, b) = w.phones("A", "B")
        val gid = w.formGroup(a, listOf(b))
        val inbox = a.mgr.deliveryInboxes().first { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }.inboxId
        w.relay.faults = { if (it.op == "DELETE group") FakeFault.FAIL_BEFORE else null }
        assertEquals(GroupV2OpResult.OK, a.mgr.dissolve(gid))
        assertEquals(GroupV2LeaveObligation.DISSOLVE, obOf(a, gid)!!.kind)
        return Dissolved(w, a, gid, inbox)
    }

    @Test
    fun anExpiredDissolve_theRelayAnswers_endsTheGroup_nothingQueued() {
        if (!gv2Up()) return
        val x = dissolvedWithTheRelayDown()
        val w = x.w; val a = x.a; val gid = x.gid
        w.now += LIFE
        w.relay.faults = { null }
        w.relay.log.clear()
        a.mgr.resumePending()
        assertEquals(1, count(w, "DELETE group"), "one last attempt")
        assertNull(w.relay.state(gid), "the group is ended at the relay")
        assertNull(obOf(a, gid))
        assertTrue(queued(a).isEmpty())
    }

    @Test
    fun anExpiredDissolve_theAttemptFails_recordGone_adminInboxQueued_andThePurgeDeletesIt() {
        if (!gv2Up()) return
        val x = dissolvedWithTheRelayDown()
        val w = x.w; val a = x.a; val gid = x.gid; val inbox = x.inbox
        val cap = obOf(a, gid)!!.inboxes.single { it.first == inbox }.second
        w.now += LIFE
        w.relay.log.clear()
        a.mgr.resumePending()
        assertTrue(count(w, "DELETE group") > 0, "one last attempt")
        assertNull(obOf(a, gid), "deleted whatever the answer")
        assertEquals(mapOf(inbox to cap), queued(a))
        w.relay.log.clear()
        a.mgr.resumePending()
        assertEquals(0, count(w, "DELETE group"), "never again")
        assertEquals(1, purgeSweep(w, a))
        assertFalse(w.relay.inboxes.containsKey(inbox), "the admin's own delivery inbox is deleted at the relay")
    }

    // ------------------------------------------------------------ failing writes

    @Test
    fun aFailingStampWrite_stillRunsTheRelayHalf_andTheNextSightStampsIt() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val p = w.phone("N")
        val key = GroupV2MetaKeys.leaveKey(GID_2017_L)
        p.vault.meta[key] = OB_2017_L
        w.relay.faults = { FakeFault.FAIL_BEFORE }
        p.vault.failPuts = 1
        w.relay.log.clear()
        p.mgr.resumePending()
        assertTrue("DELETE member" in w.relay.log, "the relay half runs although the stamp could not be written")
        assertEquals(OB_2017_L, p.vault.meta[key], "unchanged: still unstamped")
        val t1 = w.now + DAY
        w.now = t1
        p.mgr.resumePending()
        assertEquals("$OB_2017_L|e${t1 + LIFE}", p.vault.meta[key], "stamped at the next sight, from then")
    }

    @Test
    fun aFailingDeleteAtExpiry_keepsTheObligation_andTheAcceptReCheckHoldsTheReJoinBack() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val (a, b, d) = w.phones("A", "B", "D")
        val gid = w.formGroup(a, listOf(b))
        assertEquals(GroupV2OpResult.OK, a.mgr.invite(gid, a.contactOf(d))); w.deliver()
        val key = GroupV2MetaKeys.leaveKey(gid)
        val old = w.relay.mintInbox()
        val slotCap = "L9MKlAwBsAZdVvEEBUDe11YpHEBZH2RSIeZKulEjUAQ"
        val stored = GroupV2LeaveObligation(GroupV2LeaveObligation.LEAVE, listOf("5", slotCap), listOf(old.inboxId to old.readCap), expiresAt = w.now).encode()
        d.vault.meta[key] = stored
        w.relay.faults = { if (it.op == "DELETE member") FakeFault.FAIL_BEFORE else null }
        d.vault.transactional = true
        d.vault.failDelete = { it == key }
        assertEquals(GroupV2OpResult.RETRY_LATER, d.mgr.acceptInvite(gid), "the obligation could not be deleted: the re-check holds the accept back")
        assertEquals(stored, d.vault.meta[key])
        assertTrue(queued(d).isEmpty(), "the queue entry went back with the failed write")
        d.vault.failDelete = { false }
        assertEquals(GroupV2OpResult.OK, d.mgr.acceptInvite(gid))
        assertNull(d.vault.meta[key])
        assertEquals(mapOf(old.inboxId to old.readCap), queued(d))
    }

    @Test
    fun aValueWithAnExtraFuturePart_doesNotDecode_andIsDeletedAtFirstSight() {
        if (!gv2Up()) return
        val w = GroupV2World()
        val p = w.phone("N")
        val key = GroupV2MetaKeys.leaveKey(GID_2017_L)
        val future = "$OB_2017_L|e${w.now + LIFE}|f1"
        assertNull(GroupV2LeaveObligation.decode(future))
        assertNull(GroupV2LeaveObligation.decode("$OB_2017_L|f1"))
        p.vault.meta[key] = future
        assertTrue(groupV2InboundInboxes(p.vault).isEmpty(), "names nothing this build can read")
        val before = w.relay.requests
        p.mgr.resumePending()
        assertEquals(before, w.relay.requests)
        assertNull(p.vault.meta[key])
        assertTrue(queued(p).isEmpty())
    }
}
