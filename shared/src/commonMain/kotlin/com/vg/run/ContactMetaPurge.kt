package com.vg.run

// ---------------------------------------------------------------------------
// The per-contact / per-group `_meta` PURGE lists both VaultDatabase actuals
// (`DatabaseManager`, `IosVaultDatabase`) and the commonTest InMemoryVault iterate
// on deleteContact / deleteGroup: the exact-key [ratchetMetaKeysForContact] and
// the residue classifiers. Any new per-contact / per-group `_meta` key MUST be
// added here, or it leaks across a delete / re-pair. (Moved verbatim out of
// MessageManager.kt, 2026-11-06.)
//
// NOT a key here, on purpose: the contact-list headings singleton
// `list_headings_v1` ([ListHeadings]) names contact AND group ids inside its
// VALUE. Deleting the key with one contact would erase the user's whole
// arrangement, so no classifier matches it; instead both actuals' (and
// InMemoryVault's) deleteContact AND deleteGroup take the deleted id OUT of the
// value in the same transaction ([ListHeadings.purgeActionIn], the
// `purgeFromListHeadings` step), with [ListHeadings.withDocumentLock] taken before
// the transaction. A new place where a contact or group id dies must do the same.
// ---------------------------------------------------------------------------

/**
 * Every PER-CONTACT `_meta` key [VaultDatabase.deleteContact] must
 * purge — Double-Ratchet / session state AND the pending
 * read-capability rotation markers. [VaultDatabase.deleteContact] erases the
 * contacts/inboxes/messages rows but NOT these `_meta` rows, so before this a
 * deleted (or re-paired) contact left orphaned key material resident in the
 * encrypted vault until a full wipe. Both VaultDatabase actuals iterate this on
 * deleteContact, so any NEW per-contact `_meta` key MUST be added here or it leaks
 * across a delete/re-pair. Every entry CALLS its key builder
 * ([VaultRatchetStore.stateKey], the `MessageManager.dr…Key` helpers) — never a
 * hand-copied string, so a renamed key cannot silently leak its old rows. One ratchet
 * chain per contact (both inboxes ride the text chain), so `dr/{id}/text` is the
 * only serialized-state key.
 *
 * The name is historical — it is no longer ratchet-only — but both `actual`s
 * reference it, so it is deliberately NOT renamed.
 *
 * It is NOT the whole delete-contact purge set. THREE sibling classifiers run in
 * the same loop in both actuals and any new key must be added to whichever fits:
 * [isGroupMetaResidueForContact] (group throttles, key-scoped),
 * [isReferralMetaResidueForContact] (referral handshake records — keyed by introId,
 * so the contact reference lives in the VALUE and the classifier takes it) and
 * [isScreenshotNoticeResidueForContact] (persisted screenshot notices — keyed by
 * conversation + sender + receive time, so the variable suffix makes an exact-key
 * list impossible; this is why they are NOT enumerated here).
 */
internal fun ratchetMetaKeysForContact(contactId: String): List<String> = listOf(
    VaultRatchetStore.stateKey(contactId, MessageManager.RATCHET_TEXT_CHANNEL),  // DoubleRatchet serialized state
    MessageManager.drRxCounterKey(contactId), // RETIRED receive count — no longer written; kept so a delete purges a legacy one
    MessageManager.drOnKey(contactId),      // RETIRED send-activation flag (no longer written)
    MessageManager.drIntentKey(contactId),  // RETIRED ratchet-capable flag (no longer written)
    MessageManager.drRxSeenKey(contactId),  // peer-confirmed flag
    MessageManager.channelTagSeenKey(contactId),  // channel-tag-seen flag
    MessageManager.inboxBoundSeenKey(contactId), // destination-inbox-bound flag
    MessageManager.drRecvLockKey(contactId),// RETIRED ratchet-receive lock (no longer written)
    MessageManager.drLegacyFallbackKey(contactId), // consecutive-legacy-fallback count
    MessageManager.drRatUnackedKey(contactId), // consecutive-unacked-receive count
    MessageManager.drRefusedKey(contactId), // role-collision refusal latch — a
    // re-pair is the documented way out of a refusal, so it MUST NOT outlive the contact
    MessageManager.drLostKey(contactId),    // v3 "secure channel lost — pair again" latch;
    // a re-pair is the ONLY way out of it, so it must die with the contact
    MessageManager.drKeyConfirmKey(contactId), // v3 key confirmation (confirmed / first failure)
    MessageManager.drAnnounceConfirmedKey(contactId), // RAT2: the inbox address is confirmed —
    // describes THIS pairing's peer; a re-paired contact must confirm its address again
    V3FirstUnlock.rowMarkKey(contactId),          // 3.0: the row secret is the 3.0 one (build spec 13.5) —
    // a re-pair writes a new row born marked; a stale mark over an old secret would skip its replacement
    MessageManager.drRoleOrderKey(contactId),     // RETIRED role-order bit (the role lives in the state) — a
    // re-pair mints NEW pairing secrets, so the old ordering must not be inherited by the
    // new contact that reuses the id (and a stale one over a fresh secret would flip the role)
    MessageManager.drPeerRoleRuleV2Key(contactId), // RETIRED peer-runs-rule-v2 evidence (no longer written)
    MessageManager.drCtlCapKey(contactId),        // RETIRED control-on-ratchet flag (no longer written)
    MessageManager.drRecvLockGraceKey(contactId), // text channels owed the lock's grace after a control-armed lock
    MessageManager.drCtlCapStepKey(contactId),    // step ordinal of the newest in-order advert (downgrade proof)
    MessageManager.drCtlDeferredKey(contactId),   // deferred sealed control wires — ratchet ciphertext
    MessageManager.drCtlWatermarkKey(contactId),  // peer's ratchet-proven control commitment (receive lock) —
    // both describe THIS pairing's peer build and ratchet; a re-paired contact must re-earn them
    MaximumShieldPolicy.peerClaimKey(contactId),  // Maximum shield: this contact reported Maximum
    MaximumShieldPolicy.sentMarkerKey(contactId), // Maximum shield: last level announced to this contact — a
    // re-paired peer is a NEW device that has heard nothing, so the marker must not outlive the contact
    V3OldData.groupInboxBackfillKey(contactId),   // old group-inbox backfill throttle —
    // nothing writes it on 3.0; V3FirstUnlock removes a leftover (it is retired, below),
    // and this covers a contact deleted before that ran
    V3OldData.unreadMarkerKey(contactId),     // old groups' persisted unread attribution —
    // nothing writes it on 3.0; V3FirstUnlock removes leftovers, this covers a straggler.
    // DELIBERATELY NOT carried by a device move (MoveMetaPolicy.deniedPrefixes).
    PeerInboxGonePolicy.keyFor(contactId),        // send-404 evidence about this peer's inboxes —
    // a re-paired peer has NEW inboxes, and evidence that outlived the contact would
    // be a per-contact "they deleted you" note left in the vault after the delete
    // The pending read-cap rotation markers, one per inbound inbox. Each holds
    // a LIVE capability candidate, so leaving one behind on delete would be a new
    // capability leak in the vault (exactly the residue class this list exists for).
    // CONTACT_DELETE_READ_DIRECTIONS = the owned directions plus the 2.0 group inbox,
    // whose marker an upgraded vault may still hold.
) + MessageManager.CONTACT_DELETE_READ_DIRECTIONS.map { MessageManager.capPendingKey(contactId, it) }

/**
 * The entries of [ratchetMetaKeysForContact] that 3.0 neither writes nor reads any more
 * (each one checked for a remaining production writer or reader). Read the two lists
 * together: an entry here MUST also be on the purge list, and a key 3.0 still writes or
 * reads must NOT be here. (Since slice 4 a 3.0 birth no longer writes `dr-on`,
 * `dr-intent`, `dr-rxlock`, `dr-roleord`, `dr-rolerv2` or `dr-rxseen-ctlcap`, which
 * nothing read; they are retired here.)
 *
 * Several of them say something about the contact's past ("the channel was once refused",
 * "it fell back to the static envelope N times"), so an upgraded 2.0 contact must not keep
 * them: [V3FirstUnlock.run] deletes them for every contact it keeps, and a device-move
 * import drops them from the bundle ([V3FirstUnlock.filterSnapshot]). A delete that fails
 * there is not retried; the purge list still removes the key with the contact.
 */
internal fun retiredRatchetMetaKeysForContact(contactId: String): List<String> = listOf(
    MessageManager.drRxCounterKey(contactId),      // 2.0 receive count
    MessageManager.drRxSeenKey(contactId),         // 2.0 peer-confirmed flag
    MessageManager.channelTagSeenKey(contactId),   // 2.0 channel-tag-seen flag
    MessageManager.inboxBoundSeenKey(contactId),   // 2.0 destination-inbox-bound flag
    MessageManager.drLegacyFallbackKey(contactId), // 2.0 consecutive static-fallback count
    MessageManager.drRatUnackedKey(contactId),     // 2.0 consecutive-unacked-receive count
    MessageManager.drRefusedKey(contactId),        // 2.0 role-collision refusal latch
    MessageManager.drRecvLockGraceKey(contactId),  // 2.0 receive-lock grace
    MessageManager.drCtlCapStepKey(contactId),     // 2.0 control-capability advert step
    MessageManager.drCtlWatermarkKey(contactId),   // 2.0 control watermark
    V3OldData.groupInboxBackfillKey(contactId),    // old group-inbox backfill throttle
    V3OldData.unreadMarkerKey(contactId),          // old groups' unread attribution
    MessageManager.capPendingKey(contactId, MessageManager.DIR_INBOUND_GRP), // 2.0 group inbox's pending
    // read-cap rotation (holds a capability); 3.0 never rotates that inbox
    // Written by every pairing before slice 4, read by nothing in 3.0 (the role is stored
    // inside the RAT2 state; the upgrade reads only `dr/<id>/text`):
    MessageManager.drOnKey(contactId),
    MessageManager.drIntentKey(contactId),
    MessageManager.drRecvLockKey(contactId),
    MessageManager.drRoleOrderKey(contactId),
    MessageManager.drPeerRoleRuleV2Key(contactId),
    MessageManager.drCtlCapKey(contactId),
)

/**
 * The single source of truth for the GroupManager `_meta` key prefixes,
 * mirrored here (GroupManager keeps them `private`) so the purge classifiers
 * below and the writers cannot drift apart. Any NEW group `_meta` prefix MUST be
 * added here and folded into the classifiers, not enumerated in a per-platform
 * list.
 *
 * Deliberately absent: `group_admin:<groupId>` — the anti-eclipse tombstone
 * (`GroupManager.adminMetaKey`, [GroupAdminTombstone]) that must SURVIVE a
 * leave/delete so a later different-admin re-invite to the same groupId is flagged.
 * Purging it would silently disarm that defense; see the classifiers. A CONTACT
 * delete does not purge it either: it REWRITES a record naming that contact to
 * [GroupAdminTombstone.DELETED_ADMIN] ([groupAdminTombstoneNamesContact]).
 *
 * Also deliberately absent: `grp_declined` — the per-offer decline
 * tombstone (`GroupManager.DECLINED_INVITE_META`), a vault SINGLETON holding only
 * one-way `declineTokenFor` hashes (no reconstructible group/contact id, the same
 * reasoning as the referral `ref_done2` list and the `update_nudge_v1` throttle).
 * It MUST survive a contact/group delete — that persistence is the whole point of
 * a per-offer decline — and is erased only by a full-vault wipe. No residue
 * predicate may match it (pinned in
 * `GroupInviteDeclineTest.declineTombstone_survivesContactAndGroupDelete_diesOnlyOnWipe`).
 */
internal object GroupMetaKeys {
    /** `grp_inv_rl:<contactId>` — per-contact received-invite rate-limit list. */
    const val INVITE_RL_PREFIX = "grp_inv_rl:"
    /** `grp_roster_rl:<groupId>:<contactId>` — admin-side per-member roster-fanout throttle. */
    const val ROSTER_RL_PREFIX = "grp_roster_rl:"
    /**
     * `grp_ctl_pend:<groupId>:<contactId>` — a durable
     * membership-control obligation (roster, leave, or an invite that never left) the
     * old-group control sweep redrove. Nothing writes or reads it on 3.0: the first unlock
     * deletes every one, whatever group it names (`V3FirstUnlock.removeFanOutObligations`,
     * best effort), a 2.0 move bundle's are not imported (`V3FirstUnlock.filterSnapshot`),
     * and this entry keeps the purge lists covering one a failed delete left.
     */
    const val CTL_PEND_PREFIX = "grp_ctl_pend:"
}

/**
 * True when [key] is a GROUP-scoped `_meta` residue for [groupId] that
 * [VaultDatabase.deleteGroup] must purge. Both `VaultDatabase` actuals classify
 * with THIS function (enumerate `_meta`, delete the matches) so Android and iOS
 * purge the identical set.
 *
 * A predicate rather than an exact-key list because `grp_roster_rl` is keyed per
 * (group, contact): the per-member suffix is unbounded and survives a member
 * removal (and predates this fix), so no fixed enumeration can name every key.
 *
 * The trailing `:` after `groupId` is load-bearing — groupIds are Base64Url (no
 * `:`), so `grp_roster_rl:<groupId>:` is an unambiguous boundary that a
 * prefix-sharing sibling groupId (e.g. "AB" vs "ABC") cannot straddle.
 *
 * `group_admin:<groupId>` is intentionally NOT matched (see [GroupMetaKeys]).
 */
internal fun isGroupMetaResidueForGroup(key: String, groupId: String): Boolean =
    key.startsWith(GroupMetaKeys.ROSTER_RL_PREFIX + groupId + ":") ||
        key.startsWith(GroupMetaKeys.CTL_PEND_PREFIX + groupId + ":")

/**
 * True when [key] is a CONTACT-scoped group `_meta` residue for
 * [contactId] that [VaultDatabase.deleteContact] must purge — IN ADDITION to
 * [ratchetMetaKeysForContact]. Covers the per-contact invite throttle
 * (`grp_inv_rl:<contactId>`) and the roster throttle across ALL groups
 * (`grp_roster_rl:<anyGroupId>:<contactId>`, including groups already left whose
 * residue predates this fix).
 *
 * `endsWith(":" + contactId)` is exact: contactIds carry no `:`, so the final
 * `:`-delimited segment of a roster key IS the contactId — a different contact's
 * key can never match. `group_admin:<groupId>` is never matched (its value is a
 * contactId but it is a deliberate group tombstone; see [GroupMetaKeys]).
 */
internal fun isGroupMetaResidueForContact(key: String, contactId: String): Boolean =
    key == GroupMetaKeys.INVITE_RL_PREFIX + contactId ||
        (key.startsWith(GroupMetaKeys.ROSTER_RL_PREFIX) && key.endsWith(":" + contactId)) ||
        (key.startsWith(GroupMetaKeys.CTL_PEND_PREFIX) && key.endsWith(":" + contactId))

/**
 * The admin-of-record tombstone of the removed fan-out groups (RÚN-06): key
 * `group_admin:<groupId>`, value the admin's local contactId, [SELF_ADMIN] (a 2.0 phone
 * ran it), or [DELETED_ADMIN] (the contact it named has been deleted). No 3.0 code
 * writes or reads it; [V3FirstUnlock] deletes every one, and the contact delete still
 * rewrites one naming the deleted contact so an imported 2.0 bundle names nobody.
 */
internal object GroupAdminTombstone {
    const val PREFIX = "group_admin:"

    /** The value a 2.0 phone wrote for a group it created itself (no inviting contact). */
    const val SELF_ADMIN = "self"

    /**
     * Written over a record whose contact was deleted. Contact ids are never reused
     * (direct pairing mints a fresh UUID, a referral derives one from a fresh intro),
     * so a deleted contact can never send an invite again and EVERY later inviter
     * already compared unequal to the deleted id, with no alias to show. "gone" gives
     * the identical outcome (it can never equal a 36-char UUID, a 24-char referral id
     * or "self") while no longer naming who the deleted contact was.
     */
    const val DELETED_ADMIN = "gone"

    fun keyFor(groupId: String): String = PREFIX + groupId

    /** True for the two values that name no contact. */
    fun isMarker(value: String): Boolean =
        value == SELF_ADMIN || value == DELETED_ADMIN
}

/**
 * True when [key] is an admin-of-record tombstone whose [value] names [contactId] —
 * the record [VaultDatabase.deleteContact] must REWRITE to
 * [GroupAdminTombstone.DELETED_ADMIN] inside the same transaction as the delete.
 * Both actuals (`DatabaseManager`, `IosVaultDatabase`) and the commonTest
 * `InMemoryVault` call this in their existing `_meta` loop, so all three rewrite
 * the identical set.
 *
 * A REWRITE, not a purge: purging would disarm the warning for that group. A null
 * [value] (unreadable) rewrites nothing — the record keeps its old content, which
 * gives the same outcome, and the session-start pass in `GroupManager` retries it.
 * The markers never match, whatever [contactId] is.
 */
internal fun groupAdminTombstoneNamesContact(key: String, value: String?, contactId: String): Boolean =
    contactId.isNotEmpty() &&
        !GroupAdminTombstone.isMarker(contactId) &&
        key.startsWith(GroupAdminTombstone.PREFIX) &&
        value == contactId

/**
 * The `_meta` namespace the PERSISTED screenshot notices own
 * ([ScreenshotNoticeStore]) — the same single-source-of-truth arrangement as
 * [GroupMetaKeys], so the writer and the purge classifiers below cannot drift.
 *
 * One row per received notice:
 *   key   `ssn:<conversationId>:<senderContactId>:<receivedAtMs>`
 *   value `<takenAtMs>|<isGroup 0/1>|<seen 0/1>`
 *
 * conversationIds are contactIds (UUID) or groupIds (Base64Url) and
 * senderContactIds are UUIDs — none of them may contain `:`, which is what makes
 * the segments below an unambiguous boundary (the store's `isStorableId` gate
 * refuses to write anything else).
 */
internal object ScreenshotNoticeMetaKeys {
    /** `ssn:` — the cheap prefix gate every purge/GC scan applies first. */
    const val PREFIX = "ssn:"
}

/**
 * True when [key] is a persisted screenshot notice that [VaultDatabase.deleteGroup]
 * must purge for [groupId] — the group sibling of [isGroupMetaResidueForGroup], and
 * iterated in the SAME loop by `DatabaseManager.deleteGroup` (Android) and
 * `IosVaultDatabase.deleteGroup` (iOS).
 *
 * The trailing `:` after [groupId] is load-bearing for exactly the reason it is in
 * [isGroupMetaResidueForGroup]: groupIds are Base64Url (no `:`), so
 * `ssn:<groupId>:` cannot be straddled by a prefix-sharing sibling groupId
 * ("AB" vs "ABC").
 */
internal fun isScreenshotNoticeResidueForGroup(key: String, groupId: String): Boolean =
    groupId.isNotEmpty() && key.startsWith(ScreenshotNoticeMetaKeys.PREFIX + groupId + ":")

/**
 * True when [key] is a persisted screenshot notice that [VaultDatabase.deleteContact]
 * must purge for [contactId] — IN ADDITION to [ratchetMetaKeysForContact],
 * [isGroupMetaResidueForContact] and [isReferralMetaResidueForContact].
 *
 * BOTH id positions match, and that is deliberate:
 *  - the CONVERSATION segment — the deleted contact's own 1:1 notices; and
 *  - the SENDER segment — notices that contact left inside GROUPS the user is
 *    still in. Without this second test, deleting a contact would leave rows
 *    naming them as the screenshotter in every shared group until they expired.
 *
 * A predicate rather than an exact-key list because the key carries a variable
 * `receivedAtMs` suffix (and, for the group case, an unbounded set of
 * conversationIds), so no fixed enumeration can name every key — the same reason
 * `grp_roster_rl` needs one.
 */
internal fun isScreenshotNoticeResidueForContact(key: String, contactId: String): Boolean {
    if (contactId.isEmpty() || !key.startsWith(ScreenshotNoticeMetaKeys.PREFIX)) return false
    val parts = key.split(':')
    // "ssn" | conversationId | senderContactId | receivedAtMs — anything else is
    // not a key this namespace ever wrote and is left alone.
    if (parts.size != 4) return false
    return parts[1] == contactId || parts[2] == contactId
}
