package com.vg.run

// ---------------------------------------------------------------------------
// "Pair again" (owner order 2026-12-05) and relay groups: the membership does not
// depend on a pairing and the links are re-proved by contact tags (wire contract
// 6.3), so nothing is moved. The one thing the old contact's delete could break is a
// relay-group invite that is still in flight between the two phones:
// `GroupV2Manager.forgetContact` withdraws an open invite (also one already answered,
// which takes the joiner back out) and a join in progress loses its inviter. This is
// the guard: the menu refuses Pair again while it holds, and the retire re-checks it.
// ---------------------------------------------------------------------------

/**
 * True while a RELAY-GROUP invite between this phone and [contactId] is unfinished here.
 * Read straight from the store (no group lock; works before the relay groups are attached):
 *  - an open invite this phone (admin) sent them, in any state but being withdrawn
 *    (sending, sent, or answered but not yet in a roster);
 *  - an invite from them parked for this phone's answer;
 *  - this phone's own join through them, not yet in a roster (JOINING).
 * An UNREADABLE group record or received-invite row counts as unfinished (ambiguous, so Pair
 * again waits); a corrupt one does not. Never throws: a failure answers true. The key scan is
 * done HERE and not through the store's own listings, which answer "none" when the scan
 * fails: "could not check" must never read as "nothing in flight".
 */
internal fun relayGroupInviteUnfinished(vault: VaultDatabase, contactId: String, now: Long): Boolean = try {
    val store = GroupV2Store(vault)
    // null = the scan could not be made (iOS answers an empty list from metaKeys() then).
    val keys = vault.metaKeysOrNull() ?: return true
    val inviteRowUnreadable = keys.any {
        it.startsWith(GroupV2MetaKeys.INVITE_PREFIX) &&
            vault.readMetaForGc(it, "PairAgain", "group v2 invite") is MetaRead.Unreadable
    }
    val groupIds = keys.filter { it.startsWith(GroupV2MetaKeys.STATE_PREFIX) }
        .map { it.removePrefix(GroupV2MetaKeys.STATE_PREFIX) }.filter { GroupV2Store.isGroupId(it) }
    when {
        contactId.isEmpty() -> false
        inviteRowUnreadable -> true
        // The checked scan above, not a second one: the store's own scan answers a short list as if whole.
        store.loadInvites(now, keys).any { it.inviterContactId == contactId } -> true
        else -> groupIds.any { gid ->
            when (val r = store.readGroup(gid)) {
                is GroupV2Read.Present -> {
                    val s = r.state
                    try {
                        s.invites.any { it.contactId == contactId && it.stage != GroupV2InviteRec.STAGE_WITHDRAWING } ||
                            (s.inviterContactId == contactId && s.status == GroupV2Status.JOINING)
                    } finally { s.wipe() }
                }
                GroupV2Read.Unreadable -> true
                else -> false
            }
        }
    }
} catch (e: Exception) {
    platformLogWarn("PairAgain", "relay-group invite check failed: ${e::class.simpleName}")
    true
}
