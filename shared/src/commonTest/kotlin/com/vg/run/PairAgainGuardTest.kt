package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// "Pair again" and relay groups (owner order 2026-12-05): nothing is moved — the
// membership does not depend on a pairing and contact tags re-link the person — but
// the old contact's delete must never withdraw a relay-group invite that is still in
// flight between the two phones (forgetContact withdraws an open invite, also one
// already answered, which takes the joiner back out). Pinned here:
//  - the guard is true in each unfinished-invite state and false otherwise;
//  - PairAgain.retire keeps the old contact (and the invite record) while it holds,
//    and otherwise runs the ordinary full delete.
// ---------------------------------------------------------------------------

private const val GD_OLD = "c-old"
private val GD_CAP = encodeBase64Url(ByteArray(32) { 7 })
private val GD_GID = "B".repeat(32)

class PairAgainGuardTest {

    private fun state(status: GroupV2Status, inviter: String?, invites: MutableList<GroupV2InviteRec>) = GroupV2State(
        GD_GID, status, 3, ByteArray(32) { 1 }, ByteArray(32) { 2 }, GD_CAP, "C".repeat(32), GD_CAP, 0, ByteArray(32) { 4 },
        if (status == GroupV2Status.ACTIVE) GD_CAP else null, null, null, "relay", 0, emptyList(), emptyList(), inviter, 5L, 0L,
        if (status == GroupV2Status.JOINING) GD_CAP else null,
        if (status == GroupV2Status.JOINING) GroupV2State.JOIN_JOINED else GroupV2State.JOIN_ANNOUNCED,
        invites, null, ArrayList(), ArrayList(), null, 0, false, GroupV2ChainState.empty(3)!!.serialize(),
        v3 = GroupV3Record(),
    )

    private fun put(v: VaultDatabase, st: GroupV2State) {
        val enc = GroupV2Store.encodeState(st)
        assertNotNull(GroupV2Store.decodeState(st.groupId, enc), "the test record is well-formed")
        GroupV2Store(v).putGroup(st)
    }

    private fun vault() = InMemoryVault().also {
        it.insertContact(ContactRecord(GD_OLD, ByteArray(32) { 5 }, 1, "Quiet Fox", 0L))
        it.insertInboxId(InboxIdRecord("gdin".padEnd(32, 'A'), GD_OLD, 1L, Long.MAX_VALUE, "inbound", "A".repeat(43)))
    }

    private fun sent(stage: Int) = GroupV2InviteRec(GD_OLD, GD_CAP, 4, stage, if (stage == GroupV2InviteRec.STAGE_REPORTED) ByteArray(32) { 9 } else null, 6L)

    @Test
    fun freeWhenNothingIsInFlight_evenWithAnActiveMembershipThroughThem() {
        val v = vault()
        assertFalse(PairAgain.blockedByGroupInvite(v, GD_OLD), "no relay group at all")
        put(v, state(GroupV2Status.ACTIVE, GD_OLD, ArrayList()))
        assertFalse(PairAgain.blockedByGroupInvite(v, GD_OLD), "a finished join through them is not in flight")
        assertFalse(GroupManager(v) { null }.pairAgainBlockedByGroupInvite(GD_OLD))
    }

    @Test
    fun blocked_byAnOpenInviteISentThem_inEveryStateButWithdrawing() {
        for (stage in listOf(GroupV2InviteRec.STAGE_SENT, GroupV2InviteRec.STAGE_REPORTED)) {
            val v = vault()
            put(v, state(GroupV2Status.ACTIVE, null, mutableListOf(sent(stage))))
            assertTrue(PairAgain.blockedByGroupInvite(v, GD_OLD), "open invite, stage $stage")
            assertTrue(GroupManager(v) { null }.pairAgainBlockedByGroupInvite(GD_OLD))
            assertFalse(PairAgain.blockedByGroupInvite(v, "c-other"), "only for that contact")
        }
        val w = vault()
        put(w, state(GroupV2Status.ACTIVE, null, mutableListOf(sent(GroupV2InviteRec.STAGE_WITHDRAWING))))
        assertFalse(PairAgain.blockedByGroupInvite(w, GD_OLD), "an invite already being withdrawn is not in flight")
    }

    @Test
    fun blocked_byAnInviteFromThemParkedForMyAnswer() {
        val v = vault()
        assertTrue(GroupV2Store(v).putInvite(
            GroupV2ReceivedInvite("D".repeat(32), GD_OLD, "relay", 2, GD_CAP, 0, ByteArray(32) { 3 }, 3, currentTimeMillis())))
        assertTrue(PairAgain.blockedByGroupInvite(v, GD_OLD))
        assertFalse(PairAgain.blockedByGroupInvite(v, "c-other"))
    }

    @Test
    fun blocked_byMyOwnJoinThroughThem_notYetInARoster() {
        val v = vault()
        put(v, state(GroupV2Status.JOINING, GD_OLD, ArrayList()))
        assertTrue(PairAgain.blockedByGroupInvite(v, GD_OLD))
        assertFalse(PairAgain.blockedByGroupInvite(v, "c-other"))
    }

    @Test
    fun anUnreadableRecordCountsAsUnfinished_aCorruptOneDoesNot() {
        val corrupt = vault()
        corrupt.putMeta(GroupV2MetaKeys.stateKey(GD_GID), "not a record")
        assertFalse(PairAgain.blockedByGroupInvite(corrupt, GD_OLD))
        val unreadable = object : InMemoryVault() {
            override fun getMeta(key: String): String? =
                if (key.startsWith(GroupV2MetaKeys.STATE_PREFIX)) throw RuntimeException("read failed") else super.getMeta(key)
        }
        unreadable.putMeta(GroupV2MetaKeys.stateKey(GD_GID), "x")
        assertTrue(PairAgain.blockedByGroupInvite(unreadable, GD_OLD))
    }

    @Test
    fun aCheckThatCouldNotBeMade_countsAsUnfinished() {
        // The key scan itself fails: the store's own listings answer "none" then, the guard must not.
        val noScan = object : InMemoryVault() {
            override fun metaKeys(): List<String> = throw RuntimeException("scan failed")
        }
        assertTrue(PairAgain.blockedByGroupInvite(noScan, GD_OLD), "a failed key scan is not 'nothing in flight'")
        assertFalse(PairAgain.retire(noScan.also {
            it.insertContact(ContactRecord(GD_OLD, ByteArray(32) { 5 }, 1, "Quiet Fox", 0L))
        }, null, null, GD_OLD), "and the old contact is kept")
        assertNotNull(noScan.getContact(GD_OLD))

        // The iOS shape: the store answers an EMPTY list when the scan could not run, and says so
        // only through metaKeysOrNull.
        val emptyOnFailure = object : InMemoryVault() {
            override fun metaKeys(): List<String> = emptyList()
            override fun metaKeysOrNull(): List<String>? = null
        }
        assertTrue(PairAgain.blockedByGroupInvite(emptyOnFailure, GD_OLD), "an empty answer from a failed scan is not 'nothing in flight'")

        // A received-invite row that cannot be read may be an invite from this very contact.
        val inviteUnreadable = object : InMemoryVault() {
            override fun getMeta(key: String): String? =
                if (key.startsWith(GroupV2MetaKeys.INVITE_PREFIX)) throw RuntimeException("read failed") else super.getMeta(key)
        }
        inviteUnreadable.putMeta(GroupV2MetaKeys.INVITE_PREFIX + "x", "x")
        assertTrue(PairAgain.blockedByGroupInvite(inviteUnreadable, GD_OLD))
    }

    @Test
    fun retire_keepsTheOldContact_andTheAnsweredInvite_whileTheGuardHolds() {
        val v = vault()
        put(v, state(GroupV2Status.ACTIVE, null, mutableListOf(sent(GroupV2InviteRec.STAGE_REPORTED))))
        val record = v.meta[GroupV2MetaKeys.stateKey(GD_GID)]
        val gm = GroupManager(v) { null }

        assertFalse(PairAgain.retire(v, null, gm, GD_OLD), "the old contact is kept")
        assertNotNull(v.getContact(GD_OLD))
        assertEquals(1, v.inboxes.count { it.contactId == GD_OLD })
        assertEquals(record, v.meta[GroupV2MetaKeys.stateKey(GD_GID)], "nothing was withdrawn: the answered invite stands")
    }

    @Test
    fun retire_otherwiseRunsTheOrdinaryFullDelete() {
        val v = vault()
        put(v, state(GroupV2Status.ACTIVE, GD_OLD, ArrayList()))
        var localDeleted = false
        assertTrue(PairAgain.retire(v, null, GroupManager(v) { null }, GD_OLD) { localDeleted = true })
        assertTrue(localDeleted)
        assertNull(v.getContact(GD_OLD))
        assertTrue(v.inboxes.none { it.contactId == GD_OLD })
        assertNotNull(v.meta[GroupV2MetaKeys.stateKey(GD_GID)], "the relay-group membership is untouched")
        assertFalse(PairAgain.retire(v, null, null, ""), "no id, nothing to do")
    }
}
