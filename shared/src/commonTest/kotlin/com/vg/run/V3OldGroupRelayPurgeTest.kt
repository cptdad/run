package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The first unlock of 3.0 removes every relay group of an old format (below 8). Pinned here:
 * the relay delete of every delivery inbox THIS phone owns for such a group (member inbox,
 * heal inbox; read from the 2.0 record, [V3OldData.oldStateOwnInboxes]) is queued in the
 * relay purge list ([RelayPurgeQueue]) in the commit of the removal list, the control sweep
 * runs it once, and nothing of it ever keeps an old group or fails the unlock. Same for a
 * 2.0 move bundle ([V3FirstUnlock.filterSnapshot]).
 *
 * The 2.0 records are built here by hand with 2.0.17's layout (GroupV2Store.encodeState
 * before format 8 was the only one), and cross-checked once against today's encoder: a
 * format-8 record with its format-8 block cut out IS a format-7 record. Records written by
 * the released 2.0.17 code itself are in [V3OldRecordFixtures20Test].
 */
class V3OldGroupRelayPurgeTest {

    private val gid = "M".repeat(32)
    private val inbox = "J".repeat(32)
    private val healInbox = "H".repeat(32)
    private val cap = cap(1)
    private val healCap = cap(2)

    private fun cap(seed: Int): String = encodeBase64Url(ByteArray(32) { (it * 7 + seed).toByte() })

    /** A 2.0 relay-group record of format [fmt] (4 to 7) with every list holding one item. */
    private fun oldRecord(
        fmt: Int = 7,
        groupId: String = gid,
        member: Pair<String?, String?> = inbox to cap,
        heal: Pair<String?, String?>? = null,
        admin: Boolean = false,
    ): String {
        val w = GroupV2Wire.Writer()
        fun str(s: String) { val b = s.encodeToByteArray(); w.u16(b.size); w.bytes(b) }
        fun opt(s: String?) { if (s == null) w.u8(0) else { w.u8(1); str(s) } }
        fun k(b: Int) = ByteArray(32) { b.toByte() }
        w.bytes("RG2G".encodeToByteArray()); w.u8(fmt)
        str(groupId); w.u8(GroupV2Status.ACTIVE.code); w.u8(if (admin) 0 else 1)
        w.bytes(k(1)); w.bytes(k(2))
        str(cap(9))
        opt(member.first); opt(member.second)
        w.u8(0); w.bytes(k(3))
        opt(if (admin) cap(10) else null); opt(null); opt(null)
        str("Old group")
        w.u32(2)
        w.u8(2); w.u8(0); w.bytes(k(4)); w.u8(1); w.bytes(k(5))
        w.u8(1); w.u32(2); w.u8(0); w.bytes(k(4)); w.u8(1); w.bytes(k(5)); w.u8(1); w.u8(1); w.bytes(ByteArray(16) { 6 })
        opt("c-inviter-0001")
        w.u64(1_000); w.u64(2_000)
        opt(null); w.u8(2)
        w.u8(1); str("c-invitee-0001"); str(cap(11)); w.u8(3); w.u8(3); w.u8(1); w.bytes(k(7)); w.u64(5); w.u64(6)
        w.u8(1); w.u32(3); w.u8(2); w.u8(0); w.u8(1); w.u32(4); w.bytes(byteArrayOf(1, 2, 3, 4)); w.u8(0)
        w.u8(0)
        w.u8(1); w.bytes(k(8)); w.u8(5)
        w.u8(1); w.bytes(k(9)); str("c-link-0001")
        if (heal == null) w.u8(0) else {
            w.u8(1); w.u8(1); str(cap(12)); str(cap(13)); opt(heal.first); opt(heal.second); w.u8(4)
        }
        w.u8(0); w.u8(0); w.u64(7)
        w.u8(1); w.bytes(k(10))
        w.u8(0)
        w.u8(0)
        w.u8(1); w.bytes(k(11))
        w.u8(0)
        w.u64(0); w.u8(0); w.u64(0); w.u64(0)
        w.u8(0)
        w.u8(1)
        if (fmt >= 5) w.u8(0)
        if (fmt >= 6) {
            w.u8(1); w.bytes(k(12)); w.bytes(k(13)); w.u64(9)
            w.u64(0)
            w.u8(1); w.bytes(k(14)); w.bytes(k(15))
            w.u8(1); w.bytes(k(16)); w.bytes(k(17)); w.u8(1)
            w.u8(1); w.bytes(k(18)); str("c-req-0001"); w.u64(1); w.u64(2); w.u8(1); w.bytes(k(19)); w.u64(3); w.u8(0)
            w.u8(1); w.u64(10)
        }
        if (fmt == 7) {
            w.u8(1); w.bytes(k(20)); w.u8(1); w.bytes(k(21)); w.u8(1); w.bytes(k(22)); w.bytes(k(23))
        }
        w.u32(5); w.bytes(byteArrayOf(9, 9, 9, 9, 9))
        return encodeBase64(w.toByteArray())
    }

    private fun createOp(opId: String, minted: String?, mintedCap: String?): String = GroupV2Store.encodeCreate(
        GroupV2CreateOp(opId, "Made", listOf("c-x-0001"), ByteArray(32) { 1 }, ByteArray(32) { 2 }, cap(20), cap(21), minted, mintedCap, 1L),
    )

    private fun vaultWithOldGroup(record: String = oldRecord(), v: V3TestVault = V3TestVault()): V3TestVault {
        v.putMeta(GroupV2MetaKeys.stateKey(gid), record)
        v.insertGroup(GroupRecord(gid, "Old relay", 1, "a".repeat(16), "b".repeat(16), 1L))
        return v
    }

    private fun assertRemovedAndProven(v: V3TestVault, out: V3FirstUnlock.Outcome) {
        assertTrue(out.proven, "the unlock is proven")
        assertEquals(1, out.removedGroups)
        assertNull(v.inner.groups[gid])
        assertNull(v.inner.meta[GroupV2MetaKeys.stateKey(gid)])
        assertNull(v.inner.meta[V3FirstUnlock.REMOVING_KEY])
    }

    private fun queued(v: V3TestVault): Map<String, String> =
        v.inner.meta.filterKeys { it.startsWith(RelayPurgeQueue.PREFIX) }
            .map { (k, value) -> k.removePrefix(RelayPurgeQueue.PREFIX) to value.substringAfter('|') }.toMap()

    /** A relay with live inboxes: a DELETE with the right capability answers 204 once, then 404. */
    private class InboxRelay(vararg live: Pair<String, String>) : RelayHttp {
        val inboxes = HashMap(live.toMap())
        val deletes = mutableListOf<Pair<String, Int>>()
        var slotHeld = true
        val leaves = mutableListOf<Int>()
        private fun r(code: Int) = HttpResult(code, if (code in 200..299) "{}" else "", code in 200..299)
        override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            if ("/inbox/" in url) {
                val id = url.substringAfter("/inbox/").substringBefore('/').substringBefore('?')
                val c = inboxes[id]
                val code = if (c != null && c in headers.values) { inboxes.remove(id); slotHeld = false; 204 } else 404
                deletes.add(id to code)
                return r(code)
            }
            if ("/member/" in url) {
                val code = if (slotHeld) { slotHeld = false; 204 } else 404
                leaves.add(code)
                return r(code)
            }
            return r(404)
        }
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = r(404)
        override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = r(404)
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int) = r(404)
    }

    private fun sweep(v: VaultDatabase, relay: RelayHttp): Int = MessageManager(v, "http://relay.test", relay).runQueuedRelayPurges()

    // --- the 2.0 record reader -----------------------------------------------------------

    @Test
    fun theOldRecordReader_findsTheMemberAndHealInbox_inEveryFormatFourToSeven() {
        for (f in 4..7) {
            val own = assertNotNull(V3OldData.oldStateOwnInboxes(gid, oldRecord(f, heal = healInbox to healCap)), "format $f decodes")
            assertEquals(inbox to cap, own.member)
            assertEquals(healInbox to healCap, own.heal)
            val bare = assertNotNull(V3OldData.oldStateOwnInboxes(gid, oldRecord(f, member = null to null)))
            assertNull(bare.member); assertNull(bare.heal)
        }
    }

    @Test
    fun theOldRecordReader_refusesFormat8_anotherGroup_aTruncatedOrPaddedRecord_andGarbage() {
        val bytes = decodeBase64(oldRecord(7))
        val as8 = bytes.copyOf().also { it[4] = 8 }
        assertNull(V3OldData.oldStateOwnInboxes(gid, encodeBase64(as8)), "format 8 is never read as old")
        assertNull(V3OldData.oldStateOwnInboxes(gid, oldRecord(3)), "2.0 never read below 4 either")
        assertNull(V3OldData.oldStateOwnInboxes("N".repeat(32), oldRecord(7)), "another group's record")
        assertNull(V3OldData.oldStateOwnInboxes(gid, encodeBase64(bytes.copyOf(bytes.size - 1))), "truncated")
        assertNull(V3OldData.oldStateOwnInboxes(gid, encodeBase64(bytes + byteArrayOf(0))), "a trailing byte")
        assertNull(V3OldData.oldStateOwnInboxes(gid, oldRecord(6).let { encodeBase64(decodeBase64(it).also { b -> b[4] = 7 }) }), "format 6 bytes said to be 7")
        assertNull(V3OldData.oldStateOwnInboxes(gid, "not base64 !"))
        assertNull(V3OldData.oldStateOwnInboxes(gid, encodeBase64("RG2G".encodeToByteArray() + byteArrayOf(7) + ByteArray(180) { (it * 31).toByte() })))
    }

    /** The layout cross-check: today's format-8 record of a real group, its format-8 block cut out, reads as format 7. */
    @Test
    fun aRealRecordWrittenByTheStore_withItsFormat8BlockCutOut_readsAsFormat7WithTheSameInbox() {
        if (!gv2Up()) return
        val w = GroupV2World(3)
        val (a, b) = w.phones("a", "b")
        val g = w.formGroup(a, listOf(b))
        for (p in listOf(a, b)) {
            val raw = p.vault.getMeta(GroupV2MetaKeys.stateKey(g))!!
            val st = (GroupV2Store(p.vault).readGroup(g) as GroupV2Read.Present).state
            val v3 = GroupV3Record.encode(st.v3!!)
            val bytes = decodeBase64(raw)
            val end = bytes.size - 4 - st.chains.size
            val cut = bytes.copyOfRange(0, end - v3.size) + bytes.copyOfRange(end, bytes.size)
            cut[4] = 7
            val own = assertNotNull(V3OldData.oldStateOwnInboxes(g, encodeBase64(cut)), "${p.name}: the layout matches")
            assertEquals(st.inboxId!! to st.readCap!!, own.member)
            assertNull(V3OldData.oldStateOwnInboxes(g, raw), "${p.name}: the format-8 record itself is not old")
        }
    }

    // --- the first unlock ----------------------------------------------------------------

    @Test
    fun anOldRelayGroupAsMember_isRemoved_itsInboxQueuedWithItsCap_andOneDeleteSettlesIt_on2xxAndOn404() {
        for (answer in listOf(204, 404)) {
            val v = vaultWithOldGroup()
            assertRemovedAndProven(v, V3FirstUnlock.run(v))
            assertEquals(mapOf(inbox to cap), queued(v))
            val relay = RecordingRelayHttp().apply { script(HttpResult(answer, "", answer in 200..299)) }
            assertEquals(1, sweep(v, relay), "settled on $answer")
            val deletes = relay.calls.filter { it.method == "DELETE" }
            assertEquals(1, deletes.size)
            assertTrue("/inbox/$inbox" in deletes.single().url)
            assertTrue(cap in deletes.single().headers.values, "sent with the read capability")
            assertTrue(queued(v).isEmpty(), "the entry is gone")
            assertEquals(0, sweep(v, relay)); assertEquals(1, relay.calls.size, "nothing sent again")
        }
    }

    @Test
    fun anOldGroupThisPhoneAdministers_queuesOnlyItsOwnInbox_andSendsNoDissolve() {
        val v = vaultWithOldGroup(oldRecord(admin = true))
        assertRemovedAndProven(v, V3FirstUnlock.run(v))
        assertEquals(mapOf(inbox to cap), queued(v))
        val log = UrlLogRelay(InboxRelay(inbox to cap))
        assertEquals(1, sweep(v, log))
        assertEquals(listOf("DELETE"), log.calls.map { it.method })
        assertTrue(log.calls.none { "/group/" in it.url }, "no group call at all")
    }

    @Test
    fun aHealInbox_isQueuedToo_andACreateThatBecameTheGroupGoes_butAnUnrelatedPendingCreateStays() {
        val v = vaultWithOldGroup(oldRecord(heal = healInbox to healCap))
        val done = GroupV2MetaKeys.createKey("0123456789abcdef")
        val pending = GroupV2MetaKeys.createKey("fedcba9876543210")
        v.putMeta(done, createOp("0123456789abcdef", inbox, cap))
        val otherInbox = "P".repeat(32)
        val pendingValue = createOp("fedcba9876543210", otherInbox, cap(30))
        v.putMeta(pending, pendingValue)
        assertRemovedAndProven(v, V3FirstUnlock.run(v))
        assertEquals(mapOf(inbox to cap, healInbox to healCap), queued(v))
        assertNull(v.inner.meta[done], "the create completed into the removed group: it is not finished again")
        assertEquals(pendingValue, v.inner.meta[pending], "a create of no old group is 3.0's to finish as a format-8 group")
        val relay = InboxRelay(inbox to cap, healInbox to healCap)
        assertEquals(2, sweep(v, relay))
        assertEquals(setOf(inbox to 204, healInbox to 204), relay.deletes.toSet())
        assertTrue(queued(v).isEmpty())
    }

    @Test
    fun aRecordThatDoesNotDecode_queuesNothing_theGroupIsStillRemoved_andTheUnlockProven() {
        val bytes = decodeBase64(oldRecord(7))
        val v = vaultWithOldGroup(encodeBase64(bytes.copyOf(bytes.size - 3)))
        assertRemovedAndProven(v, V3FirstUnlock.run(v))
        assertTrue(queued(v).isEmpty())
    }

    @Test
    fun aMalformedCapabilityOrInboxId_queuesNothing_theGroupIsStillRemoved_andTheUnlockProven() {
        for (member in listOf(inbox to "not a capability", inbox to cap.dropLast(1), "short-id" to cap, "J".repeat(31) + "!" to cap)) {
            val record = oldRecord(member = member)
            assertNotNull(V3OldData.oldStateOwnInboxes(gid, record), "precondition: the record decodes")
            val v = vaultWithOldGroup(record)
            assertRemovedAndProven(v, V3FirstUnlock.run(v))
            assertTrue(queued(v).isEmpty(), "nothing queued for ${member.second.length}-char capability")
        }
        // A malformed heal half alone: the member inbox is still queued, the heal one is not.
        val v = vaultWithOldGroup(oldRecord(heal = healInbox to "bad"))
        assertRemovedAndProven(v, V3FirstUnlock.run(v))
        assertEquals(mapOf(inbox to cap), queued(v))
    }

    @Test
    fun aFormat8Group_isUntouched_andNothingIsQueuedForIt() {
        // A format-8 record laid out like a 2.0 one (the old reader would find an inbox in it
        // if the format byte were ignored), alone and next to an old group that is removed.
        val keep = "K".repeat(32)
        val keepInbox = "Q".repeat(32)
        val as8 = decodeBase64(oldRecord(7, groupId = keep, member = keepInbox to cap(40))).also { it[4] = 8 }.let { encodeBase64(it) }
        for (withOld in listOf(false, true)) {
            val v = if (withOld) vaultWithOldGroup() else V3TestVault()
            v.putMeta(GroupV2MetaKeys.stateKey(keep), as8)
            v.insertGroup(GroupRecord(keep, "Kept", 1, "a".repeat(16), "b".repeat(16), 1L))
            val out = V3FirstUnlock.run(v)
            assertTrue(out.proven)
            assertEquals(if (withOld) 1 else 0, out.removedGroups)
            assertEquals(as8, v.inner.meta[GroupV2MetaKeys.stateKey(keep)])
            assertNotNull(v.inner.groups[keep])
            assertEquals(if (withOld) mapOf(inbox to cap) else emptyMap(), queued(v), "nothing for the format-8 group (old group present: $withOld)")
        }
    }

    @Test
    fun aLeaveObligationForTheSameInbox_staysAsItIs_andBothMechanismsEndWithTheInboxDeletedOnce_inEitherOrder() {
        for (queueFirst in listOf(true, false)) {
            val v = vaultWithOldGroup(oldRecord(heal = healInbox to healCap))
            val obKey = GroupV2MetaKeys.leaveKey(gid)
            val ob = GroupV2LeaveObligation(GroupV2LeaveObligation.LEAVE, listOf("1", cap(9)), listOf(inbox to cap, healInbox to healCap)).encode()
            v.putMeta(obKey, ob)
            assertRemovedAndProven(v, V3FirstUnlock.run(v))
            assertEquals(ob, v.inner.meta[obKey], "the obligation is left exactly as it was")
            assertEquals(mapOf(inbox to cap, healInbox to healCap), queued(v))
            val relay = InboxRelay(inbox to cap, healInbox to healCap)
            val api = RelayGroupApi(relay) { "http://relay.test" }
            val host = object : GroupV2Host {
                override fun mintDeliveryInbox(): GroupV2MintedInbox? = null
                override fun sendControl(contactId: String, groupId: String, kind: String, body: String) = false
                override fun now(): Long = 1L
            }
            val obligations = { GroupV2Manager(v, api, host).resumePending() }
            if (queueFirst) { sweep(v, relay); obligations() } else { obligations(); sweep(v, relay) }
            for (id in listOf(inbox, healInbox)) {
                assertEquals(1, relay.deletes.count { it.first == id && it.second == 204 }, "deleted once (queue first: $queueFirst)")
            }
            assertTrue(relay.deletes.all { it.second == 204 || it.second == 404 })
            assertTrue(relay.inboxes.isEmpty())
            assertTrue(queued(v).isEmpty(), "no queue entry left (queue first: $queueFirst)")
            assertNull(v.inner.meta[obKey], "the obligation is done (queue first: $queueFirst)")
            assertEquals(1, relay.leaves.size, "one leave call, answered whatever the order")
        }
    }

    /** A vault whose transaction rolls back on a throw and whose relay-purge writes fail. */
    private class PurgeWriteFails(val base: V3TestVault) : VaultDatabase by base {
        override fun putMeta(key: String, value: String) {
            if (key.startsWith(RelayPurgeQueue.PREFIX)) throw IllegalStateException("write refused")
            base.putMeta(key, value)
        }
        override fun withTransaction(block: () -> Unit) {
            val i = base.inner
            val meta = HashMap(i.meta); val groups = HashMap(i.groups); val members = ArrayList(i.groupMembers)
            try { block() } catch (t: Throwable) {
                i.meta.clear(); i.meta.putAll(meta); i.groups.clear(); i.groups.putAll(groups)
                i.groupMembers.clear(); i.groupMembers.addAll(members)
                throw t
            }
        }
    }

    @Test
    fun aFailingPurgeWrite_rollsBackOnlyTheQueue_theGroupIsStillRemoved_theUnlockProven_andNothingIsQueued() {
        val v = vaultWithOldGroup(oldRecord(heal = healInbox to healCap))
        val done = GroupV2MetaKeys.createKey("0123456789abcdef")
        v.putMeta(done, createOp("0123456789abcdef", inbox, cap))
        val out = V3FirstUnlock.run(PurgeWriteFails(v))
        assertRemovedAndProven(v, out)
        assertTrue(queued(v).isEmpty(), "nothing queued: the relay keeps those inboxes until it expires them")
        assertEquals(V3FirstUnlock.MARKER_DONE, v.inner.meta[V3FirstUnlock.MARKER_KEY])
        assertNotNull(v.inner.meta[done], "the create op is rolled back with the queue (3.0's create path handles it as before)")
        assertEquals(0, sweep(v, RecordingRelayHttp()))
    }

    @Test
    fun aCrashAfterTheQueueCommit_leavesTheQueueForAGroupTheResumedRunRemoves() {
        val v = vaultWithOldGroup()
        // The first group delete "crashes" the run (thrown out of deleteGroup every time).
        val crashing = object : VaultDatabase by v {
            override fun deleteGroup(groupId: String) = throw IllegalStateException("killed")
        }
        val first = V3FirstUnlock.run(crashing)
        assertTrue(!first.proven)
        assertEquals(mapOf(inbox to cap), queued(v), "queued in the commit of the removal list, before any delete")
        assertNotNull(v.inner.meta[V3FirstUnlock.REMOVING_KEY])
        assertRemovedAndProven(v, V3FirstUnlock.run(v))
        assertEquals(mapOf(inbox to cap), queued(v), "still owed, once")
    }

    // --- a read-capability rotation 2.0 left pending after a move (spec 5.1: mig_g2rot, mig_g2rc:) ---

    private val newCap = cap(50)
    private val otherEntry = "N".repeat(32) + "|" + "O".repeat(32)
    private val markerKey = GroupV2MoveRotation.PEND_PREFIX + inbox

    /** 2.0's rotation list naming the old group's inbox and another group's, with [marker] for the old group's inbox. */
    private fun withRotation(v: V3TestVault, marker: String?, alone: Boolean = false): V3TestVault {
        v.putMeta(GroupV2MoveRotation.LIST_KEY, if (alone) "$gid|$inbox" else "$gid|$inbox,$otherEntry")
        if (marker != null) v.putMeta(markerKey, marker)
        return v
    }

    @Test
    fun aRotationPendingForARemovedGroup_isRemoved_andItsInboxQueuedWithBothCapabilities_whicheverTheRelayHolds() {
        for (relayHoldsNew in listOf(true, false)) {
            val v = withRotation(vaultWithOldGroup(), "$cap|$newCap|1000")
            assertRemovedAndProven(v, V3FirstUnlock.run(v))
            assertEquals(otherEntry, v.inner.meta[GroupV2MoveRotation.LIST_KEY], "another group's entry stays")
            assertNull(v.inner.meta[markerKey], "the marker is gone")
            assertEquals(mapOf(inbox to "$cap|$newCap"), queued(v), "the record's capability first, then the new one")
            val relay = InboxRelay(inbox to if (relayHoldsNew) newCap else cap)
            assertEquals(1, sweep(v, relay), "settled (relay holds the new one: $relayHoldsNew)")
            assertEquals(if (relayHoldsNew) listOf(inbox to 404, inbox to 204) else listOf(inbox to 204), relay.deletes)
            assertTrue(relay.inboxes.isEmpty(), "the inbox is deleted at the relay")
            assertTrue(queued(v).isEmpty())
        }
    }

    @Test
    fun aRotationWhoseWriteBackCommitted_queuesOnlyTheNewCapability_andAnEntryWithoutMarker_theRecordsOne() {
        // The record already holds the new capability: only the clean-up was lost.
        val v = withRotation(vaultWithOldGroup(oldRecord(member = inbox to newCap)), "$cap|$newCap|1000", alone = true)
        assertRemovedAndProven(v, V3FirstUnlock.run(v))
        assertNull(v.inner.meta[GroupV2MoveRotation.LIST_KEY], "the list held only this entry: deleted")
        assertNull(v.inner.meta[markerKey])
        assertEquals(mapOf(inbox to newCap), queued(v))
        // No marker: nothing was in flight, the record's capability is the relay's.
        val w = withRotation(vaultWithOldGroup(), marker = null)
        assertRemovedAndProven(w, V3FirstUnlock.run(w))
        assertEquals(otherEntry, w.inner.meta[GroupV2MoveRotation.LIST_KEY])
        assertEquals(mapOf(inbox to cap), queued(w))
    }

    /** A relay-group API host that is never asked for anything here. */
    private val idleHost = object : GroupV2Host {
        override fun mintDeliveryInbox(): GroupV2MintedInbox? = null
        override fun sendControl(contactId: String, groupId: String, kind: String, body: String) = false
        override fun now(): Long = 1L
    }

    /**
     * A failed read of a rotation marker (iOS: null; Android: a throw) never stops or fails the
     * first unlock: the group is removed and its record's inbox queued as without a rotation,
     * the unproven entry and marker stay, and the rotation pass later queues the delete with
     * the marker's capabilities and drops them once the group record is positively gone.
     */
    @Test
    fun aRotationMarkerThatCannotBeRead_neverFailsTheUnlock_andTheRotationPassSettlesItLater() {
        for (throwing in listOf(false, true)) {
            val v = withRotation(vaultWithOldGroup(), "$cap|$newCap|1000")
            v.hookedKey = markerKey
            v.hook = { if (throwing) throw IllegalStateException("read failed") else null }
            assertRemovedAndProven(v, V3FirstUnlock.run(v))
            assertEquals("$gid|$inbox,$otherEntry", v.inner.meta[GroupV2MoveRotation.LIST_KEY], "the unproven entry stays (throwing: $throwing)")
            assertEquals("$cap|$newCap|1000", v.inner.meta[markerKey])
            assertEquals(mapOf(inbox to cap), queued(v), "the record's inbox is queued all the same")
            // The rotation pass, with the marker readable again.
            v.hook = null
            v.putMeta(MoveMetaKeys.IMPORTED, "bundle-20"); v.putMeta(GroupV2MoveRotation.DONE_KEY, "bundle-20")
            val relay = RecordingRelayHttp()
            val api = RelayGroupApi(relay) { "http://relay.test" }
            GroupV2MoveRotation.runPass(v, GroupV2Manager(v, api, idleHost), api, relay, { "http://relay.test" })
            assertNull(v.inner.meta[markerKey], "settled (throwing: $throwing)")
            // The other entry names a group with no record and no marker either: the pass drops it too.
            assertNull(v.inner.meta[GroupV2MoveRotation.LIST_KEY])
            assertEquals(mapOf(inbox to "$cap|$newCap"), queued(v), "now every capability the relay may hold")
            assertTrue(relay.calls.none { "/inbox/$inbox" in it.url }, "no probe of the gone group's inbox")
        }
    }

    @Test
    fun aRecordHoldingNeitherMarkerValue_isTriedFirst_thenTheMarkersOldAndNew() {
        val other = cap(60)
        val v = withRotation(vaultWithOldGroup(oldRecord(member = inbox to other)), "$cap|$newCap|1000")
        assertRemovedAndProven(v, V3FirstUnlock.run(v))
        assertEquals(mapOf(inbox to "$other|$cap|$newCap"), queued(v))
        val relay = InboxRelay(inbox to newCap)
        assertEquals(1, sweep(v, relay))
        assertEquals(listOf(inbox to 404, inbox to 404, inbox to 204), relay.deletes)
        assertTrue(queued(v).isEmpty())
    }

    // --- the queue runner with several capabilities ----------------------------------------

    private class ScriptedDeletes(vararg val answers: Int?) : RelayHttp {
        val tried = mutableListOf<String>()
        private fun r(code: Int) = HttpResult(code, "", code in 200..299)
        override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            val i = tried.size
            tried.add(headers.values.first())
            val a = answers.getOrNull(i) ?: throw IllegalStateException("no answer")
            return r(a)
        }
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = r(404)
        override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = r(404)
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int) = r(404)
    }

    @Test
    fun aQueuedEntryWithTwoCapabilities_triesTheSecondOnlyAfterA404_andKeepsTheEntryOnNoAnswer() {
        val entry = RelayPurgeQueue.key(inbox)
        // No answer on the first capability: the second is not tried, the entry stays.
        val v = V3TestVault(); v.putMeta(entry, "${Long.MAX_VALUE}|$cap|$newCap")
        val silent = ScriptedDeletes(null)
        assertEquals(0, sweep(v, silent))
        assertEquals(listOf(cap), silent.tried)
        assertNotNull(v.inner.meta[entry])
        // A 404 on the first: the second is tried and settles it.
        val found = ScriptedDeletes(404, 204)
        assertEquals(1, sweep(v, found))
        assertEquals(listOf(cap, newCap), found.tried)
        assertNull(v.inner.meta[entry])
        // A 404 then no answer: kept, both tried again next time.
        v.putMeta(entry, "${Long.MAX_VALUE}|$cap|$newCap")
        assertEquals(0, sweep(v, ScriptedDeletes(404, null)))
        assertNotNull(v.inner.meta[entry])
        // A 2xx on the first never tries the second.
        val first = ScriptedDeletes(204)
        assertEquals(1, sweep(v, first))
        assertEquals(listOf(cap), first.tried)
    }

    @Test
    fun aThreePointOhBundleCarryingAFanOutObligation_losesItAtTheFirstUnlockTheImportReArms() {
        val ob = GroupMetaKeys.CTL_PEND_PREFIX + "L".repeat(32) + ":c-member-0001"
        val snap = VaultSnapshot(emptyList(), emptyList(), emptyList(), emptyList(), mapOf(ob to "leave|1|x|1|1725000000000"))
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, snap, MoveConstants.COUNTER_JUMP, "bundle-30-ob")
        assertNotNull(fresh.inner.meta[ob], "precondition: a 3.0 bundle is not filtered")
        assertEquals(V3FirstUnlock.MARKER_STARTED, fresh.inner.meta[V3FirstUnlock.MARKER_KEY])
        assertTrue(V3FirstUnlock.run(fresh).proven)
        assertNull(fresh.inner.meta[ob])
    }

    @Test
    fun aFailingPurgeWrite_stillRemovesTheRotationOfTheRemovedGroup() {
        val v = withRotation(vaultWithOldGroup(), "$cap|$newCap|1000")
        assertRemovedAndProven(v, V3FirstUnlock.run(PurgeWriteFails(v)))
        assertTrue(queued(v).isEmpty())
        assertEquals(otherEntry, v.inner.meta[GroupV2MoveRotation.LIST_KEY])
        assertNull(v.inner.meta[markerKey], "no marker left to keep probing the inbox")
    }

    @Test
    fun aRotationOfAFormat8Group_isLeftAlone() {
        val keep = "K".repeat(32)
        val keepInbox = "Q".repeat(32)
        val as8 = decodeBase64(oldRecord(7, groupId = keep, member = keepInbox to cap(40))).also { it[4] = 8 }.let { encodeBase64(it) }
        val v = vaultWithOldGroup()
        v.putMeta(GroupV2MetaKeys.stateKey(keep), as8)
        v.insertGroup(GroupRecord(keep, "Kept", 1, "a".repeat(16), "b".repeat(16), 1L))
        v.putMeta(GroupV2MoveRotation.LIST_KEY, "$keep|$keepInbox")
        val keepMarker = GroupV2MoveRotation.PEND_PREFIX + keepInbox
        v.putMeta(keepMarker, "${cap(40)}|$newCap|1000")
        assertTrue(V3FirstUnlock.run(v).proven)
        assertEquals("$keep|$keepInbox", v.inner.meta[GroupV2MoveRotation.LIST_KEY])
        assertEquals("${cap(40)}|$newCap|1000", v.inner.meta[keepMarker])
        assertEquals(mapOf(inbox to cap), queued(v))
    }

    // --- 2.0's fan-out leave obligations (grp_ctl_pend:) ---------------------------------

    @Test
    fun everyFanOutObligation_isDeletedByTheFirstUnlock_whateverGroupItNames_alsoWithNoGroupLeft() {
        val ofAGroupLeftLongAgo = GroupMetaKeys.CTL_PEND_PREFIX + "L".repeat(32) + ":c-member-0001"
        val ofTheRemovedGroup = GroupMetaKeys.CTL_PEND_PREFIX + gid + ":c-member-0002"
        for (withOldGroup in listOf(true, false)) {
            val v = if (withOldGroup) vaultWithOldGroup() else V3TestVault()
            v.putMeta(ofAGroupLeftLongAgo, "leave|1|x|1|1725000000000")
            v.putMeta(ofTheRemovedGroup, "leave|1|x|1|1725000000000")
            val out = V3FirstUnlock.run(v)
            assertTrue(out.proven, "with an old group: $withOldGroup")
            assertTrue(v.inner.meta.keys.none { it.startsWith(GroupMetaKeys.CTL_PEND_PREFIX) }, "with an old group: $withOldGroup")
            assertEquals(V3FirstUnlock.MARKER_DONE, v.inner.meta[V3FirstUnlock.MARKER_KEY])
        }
    }

    @Test
    fun aFanOutObligationThatCannotBeDeleted_neverFailsTheUnlock() {
        val key = GroupMetaKeys.CTL_PEND_PREFIX + "L".repeat(32) + ":c-member-0001"
        val v = vaultWithOldGroup()
        v.putMeta(key, "leave|1|x|1|1725000000000")
        val refusing = object : VaultDatabase by v {
            override fun deleteMeta(key: String) {
                if (key.startsWith(GroupMetaKeys.CTL_PEND_PREFIX)) throw IllegalStateException("refused")
                v.deleteMeta(key)
            }
        }
        assertRemovedAndProven(v, V3FirstUnlock.run(refusing))
        assertNotNull(v.inner.meta[key], "left for the contact delete")
    }

    @Test
    fun a20MoveBundle_doesNotImportFanOutObligations() {
        val ob = GroupMetaKeys.CTL_PEND_PREFIX + "L".repeat(32) + ":c-member-0001"
        val snap = VaultSnapshot(emptyList(), emptyList(), emptyList(), emptyList(), mapOf(ob to "leave|1|x|1|1725000000000", "grp_v2tw" to "5"))
        val f = V3FirstUnlock.filterSnapshot(snap)
        assertNull(f.snapshot.meta[ob])
        assertEquals("5", f.snapshot.meta["grp_v2tw"], "other grp_ keys are carried")
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, snap, MoveConstants.COUNTER_JUMP, "bundle-ob", firstUnlockWork = true)
        assertNull(fresh.inner.meta[ob])
    }

    // --- a 2.0 move bundle ---------------------------------------------------------------

    @Test
    fun a20MoveBundle_withAnOldRelayGroup_queuesItsInboxesInsideTheImportTransaction() {
        val done = GroupV2MetaKeys.createKey("0123456789abcdef")
        val keep = "K".repeat(32)
        val as8 = decodeBase64(oldRecord(7, groupId = keep, member = "Q".repeat(32) to cap(40))).also { it[4] = 8 }.let { encodeBase64(it) }
        val snap = VaultSnapshot(
            contacts = emptyList(),
            inboxes = emptyList(),
            groups = listOf(GroupRecord(gid, "Old relay", 1, "a".repeat(16), "b".repeat(16), 1L)),
            members = emptyList(),
            meta = mapOf(
                GroupV2MetaKeys.stateKey(gid) to oldRecord(5, heal = healInbox to healCap),
                GroupV2MetaKeys.stateKey(keep) to as8,
                done to createOp("0123456789abcdef", inbox, cap),
            ),
        )
        val f = V3FirstUnlock.filterSnapshot(snap)
        assertEquals(1, f.removedGroups)
        assertEquals(setOf(inbox to cap, healInbox to healCap), f.groupInboxPurges.toSet())
        assertNull(f.snapshot.meta[done], "the create that became the dropped group is not imported")
        assertEquals(as8, f.snapshot.meta[GroupV2MetaKeys.stateKey(keep)], "format 8 is carried")

        val fresh = V3TestVault()
        var depth = 0
        val purgeWritesInTx = mutableListOf<Boolean>()
        val db = object : VaultDatabase by fresh {
            override fun withTransaction(block: () -> Unit) { depth++; try { fresh.withTransaction(block) } finally { depth-- } }
            override fun putMeta(key: String, value: String) {
                if (key.startsWith(RelayPurgeQueue.PREFIX)) purgeWritesInTx.add(depth > 0)
                fresh.putMeta(key, value)
            }
        }
        VaultSnapshotIo.import(db, snap, MoveConstants.COUNTER_JUMP, "bundle-old-group", firstUnlockWork = true)
        assertEquals(mapOf(inbox to cap, healInbox to healCap), queued(fresh))
        assertEquals(listOf(true, true), purgeWritesInTx, "written inside the import transaction")
        assertNull(fresh.inner.groups[gid]); assertNull(fresh.inner.meta[GroupV2MetaKeys.stateKey(gid)])
        assertNull(fresh.inner.meta[done])
        assertTrue(V3FirstUnlock.run(fresh).proven)
        val relay = InboxRelay(inbox to cap, healInbox to healCap)
        assertEquals(2, sweep(fresh, relay))
        assertTrue(queued(fresh).isEmpty())
    }
}
