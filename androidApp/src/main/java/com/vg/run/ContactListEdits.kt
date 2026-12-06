package com.vg.run

/**
 * The contact list's vault reads and writes, and its consent-dialog rule, kept
 * out of the composable so they run where the ViewModel puts them (on IO) and
 * can be unit-tested.
 *
 * Callers: RunViewModel's contact-list loader and its `*InBackground` edit
 * helpers (the vault work), and ContactListScreen ([consentToShow], pure).
 */

private fun noChannelLost(@Suppress("UNUSED_PARAMETER") contactId: String): Boolean = false
private fun noGroupHidden(@Suppress("UNUSED_PARAMETER") groupId: String): Boolean = false

/**
 * The whole contact-list load, run by the ViewModel on IO.
 *
 * getAllContacts() returns full ContactRecords, each carrying a raw 32-byte
 * sharedSecret (the pre-image of the legacy static-envelope key —
 * vault-relay-internals.md:198). This list is re-materialised on every vault
 * event for the life of the unlocked session, so retaining the records would
 * accumulate one unzeroed secret copy per control sweep. Only the secret-free
 * [ContactListItem] projection is retained; every source record's secret is
 * wiped the instant it has been projected. Mirrors iOS
 * ContactListView.loadContacts() → ContactItem.
 *
 * The stale set (pre-capability-protocol inbox rows: UUID-shaped id or a null
 * cap → "Re-pair" tag) and the pending set (instant-QR contacts still awaiting
 * their peer's inbox announce → "Waiting…") read the vault per contact, which
 * is why the whole load is off the main thread.
 */
internal fun loadContactListSnapshot(
    vault: VaultDatabase,
    maximumShield: MaximumShield? = null,
    /** "Secure channel lost" per contact (MessageManager.secureChannelLost); false when there is no transport yet. */
    secureChannelLost: (String) -> Boolean = ::noChannelLost,
    /** A relay group the user has left whose relay half is still pending (GroupManager.isRelayGroupLeaving): not listed. */
    groupHidden: (String) -> Boolean = ::noGroupHidden,
): ContactListSnapshot {
    val records = vault.getAllContacts()
    val contacts = records.map { it.toListItem() }
    records.forEach { it.sharedSecret.secureWipe() }
    val groups = vault.getAllGroups().filterNot { groupHidden(it.groupId) }
    val staleIds = contacts.filter { contactNeedsRepair(vault, it.contactId) }.map { it.contactId }.toSet()
    val pendingIds = contacts.filter { contactAwaitingPeerInbox(vault, it.contactId) }.map { it.contactId }.toSet()
    // Maximum shield: empty unless this device is provably at MAXIMUM; only ids that are
    // still resolved 1:1 contacts (a stale claim row for a gone contact is never shown).
    val known = contacts.map { it.contactId }.toSet()
    val maximumIds = (maximumShield?.claimedContactIds() ?: emptySet()).filter { it in known }.toSet()
    val lostIds = contacts.filter { secureChannelLost(it.contactId) }.map { it.contactId }.toSet()
    // RÚN-03: the pairing kind rides in each projected item (from the row flag, before
    // the secret wipe above); the banner's one global dismissal flag is read here.
    val bannerDismissed = OlderPairingBanner.isDismissed(vault)
    // The headings ride in the same snapshot, so the list and its arrangement are read together.
    val headings = ListHeadings.read(vault)
    return ContactListSnapshot(contacts, groups, staleIds, pendingIds, maximumIds, lostIds, bannerDismissed, headings)
}

/** One edit of the contact list's headings (the long-press menus and the heading row). */
internal sealed interface HeadingEdit {
    /** A new heading with a drawn name; [memberId] (a contact or group id) goes under it. */
    data class NewHeading(val memberId: String?) : HeadingEdit
    data class NewName(val headingId: String) : HeadingEdit
    /** [headingId] null = under no heading. */
    data class MoveMember(val memberId: String, val headingId: String?) : HeadingEdit
    data class MoveUp(val headingId: String) : HeadingEdit
    data class MoveDown(val headingId: String) : HeadingEdit
    data class Remove(val headingId: String) : HeadingEdit
    data class SetFolded(val headingId: String, val folded: Boolean) : HeadingEdit
}

/**
 * Applies one heading edit to [vault] (the vault the action started in; the caller runs this
 * on IO). True when it was written (or already so). Nothing here logs a name, id or count.
 */
internal fun applyHeadingEdit(vault: VaultDatabase?, edit: HeadingEdit): Boolean {
    if (vault == null) return false
    val result = when (edit) {
        is HeadingEdit.NewHeading -> ListHeadings.newHeading(vault, edit.memberId)
        is HeadingEdit.NewName -> ListHeadings.newName(vault, edit.headingId)
        is HeadingEdit.MoveMember -> ListHeadings.moveMember(vault, edit.memberId, edit.headingId)
        is HeadingEdit.MoveUp -> ListHeadings.moveHeadingUp(vault, edit.headingId)
        is HeadingEdit.MoveDown -> ListHeadings.moveHeadingDown(vault, edit.headingId)
        is HeadingEdit.Remove -> ListHeadings.removeHeading(vault, edit.headingId)
        is HeadingEdit.SetFolded -> ListHeadings.setFolded(vault, edit.headingId, edit.folded)
    }
    return result != null
}

/**
 * RÚN-03: records the older-pairing banner's dismissal (one global `_meta` flag, not
 * carried by a move, erased by a wipe). Never throws.
 */
internal fun dismissOlderPairingBanner(vault: VaultDatabase?): Boolean =
    vault != null && OlderPairingBanner.dismiss(vault)

/**
 * Persists a mnemonic change. ContactEdits.updateMnemonic re-reads the row and
 * copy()s it (preserving the shared secret AND the anti-replay counters/epoch)
 * entirely inside commonMain, so this call site never needs (and
 * must never hold) the full ContactRecord — only the contactId. Write
 * failures are swallowed: a memory edit is not worth surfacing a transient
 * vault error for (mirrors the iOS saveMnemonic).
 */
internal fun saveContactMnemonic(vault: VaultDatabase?, contactId: String, mnemonic: String) {
    if (vault == null) return
    // The read-modify-write (which preserves the shared secret + anti-replay
    // state) lives in commonMain so iOS runs the identical logic.
    ContactEdits.updateMnemonic(vault, contactId, mnemonic)
}

/**
 * Rolls a fresh random alias for [contact] and persists it. The alias is a
 * vault-local pseudonym (never sent anywhere), so this is purely cosmetic and,
 * like [saveContactMnemonic], copy() preserves the shared secret + anti-replay
 * state. Returns the updated projection so the caller can refresh the open menu
 * live; on a write failure the original is returned unchanged. A new draw equal
 * to the current alias is re-rolled so the button always visibly does something.
 *
 * [ContactEdits.rollAlias] necessarily returns the FULL ContactRecord
 * (copy() must preserve every field, including sharedSecret, in the vault
 * write) — that record is projected to [ContactListItem] and its secret
 * wiped immediately, in this function's local scope, before it is ever
 * exposed to a caller or Compose state.
 */
internal fun rollContactAlias(vault: VaultDatabase?, contact: ContactListItem): ContactListItem {
    if (vault == null) return contact
    // Shared read-modify-write (see ContactEdits) — preserves the shared
    // secret + anti-replay state; returns null unchanged on write failure.
    val updated = ContactEdits.rollAlias(vault, contact.contactId) ?: return contact
    val projected = updated.toListItem()
    updated.sharedSecret.secureWipe()
    return projected
}

/** What the consent surface currently shows: at most one of the two dialogs. */
internal data class ConsentShown(val offer: ReferralOffer?, val invite: GroupInvite?)

/**
 * Which incoming referral offer / group invite the contact list shows, given
 * what is pending in the managers ([pending], from RunViewModel.pendingConsent)
 * and what is on screen now ([shown]). One prompt at a time, offers first.
 *
 *  1. While the introduce picker is open ([introduceOpen]) nothing changes.
 *  2. A pending offer: keep the shown offer, or adopt the first pending one NOT
 *     deferred with "Later" ([deferredOfferIds]) if none is shown. A deferred offer
 *     stays pending but is not presented (it is a list row,
 *     [referralOfferRows]), so a pending invite may present instead (no loop).
 *     The accept-in-flight "Connecting…" re-adoption is unchanged: the Approve
 *     button un-defers the offer first.
 *  3. No pending offer and no accept in flight ([referralBusy]): the offer was
 *     consumed, so dismiss it. (Mid-accept the "Connecting…" state stays put.)
 *  4. An offer is shown and no join in flight ([groupInviteBusy]): no invite.
 *  5. No offer: adopt the first pending invite NOT deferred with "Later"
 *     ([deferredInviteIds]) if none is shown and not busy; clear it once none is
 *     pending and not busy ([GroupInvitePresentation.toAutoPresent]).
 *
 * Syncing both ways matters: after a successful accept the offer leaves
 * pendingOffers, so the dialog must clear rather than linger on "Approve".
 */
internal fun consentToShow(
    pending: PendingConsent,
    shown: ConsentShown,
    introduceOpen: Boolean,
    referralBusy: Boolean,
    groupInviteBusy: Boolean,
    deferredInviteIds: Set<String> = emptySet(),
    deferredOfferIds: Set<String> = emptySet(),
): ConsentShown {
    if (introduceOpen) return shown
    val pendingOffers = pending.offers.ifEmpty { listOfNotNull(pending.offer) }
    val offer = when {
        pendingOffers.isEmpty() -> if (!referralBusy) null else shown.offer
        else -> {
            // busy = false on purpose: an accept in flight keeps/re-adopts the dialog.
            val id = GroupInvitePresentation.toAutoPresent(
                pendingIds = pendingOffers.map { it.introId },
                deferredIds = deferredOfferIds.toList(),
                shownId = shown.offer?.introId,
                busy = false,
            )
            when {
                id == null -> null
                shown.offer?.introId == id -> shown.offer
                else -> pendingOffers.firstOrNull { it.introId == id }
            }
        }
    }
    val invite = when {
        offer != null -> if (!groupInviteBusy) null else shown.invite
        else -> {
            val pendingInvites = pending.invites.ifEmpty { listOfNotNull(pending.invite) }
            val id = GroupInvitePresentation.toAutoPresent(
                // A card is one invitation from one contact: two contacts can each have
                // invited to the same group, so the group id alone does not name a card.
                pendingIds = pendingInvites.map { it.inviteKey },
                deferredIds = deferredInviteIds.toList(),
                shownId = shown.invite?.inviteKey,
                busy = groupInviteBusy,
            )
            when {
                id == null -> null
                shown.invite?.inviteKey == id -> shown.invite
                else -> pendingInvites.firstOrNull { it.inviteKey == id }
            }
        }
    }
    return ConsentShown(offer, invite)
}

/**
 * The pending invites to list as "Invitation: ..." rows in the groups area: those
 * the user closed with Later and that are not in a dialog now
 * ([GroupInvitePresentation.rowIds], the rule iOS calls too).
 */
internal fun groupInviteRows(
    pending: PendingConsent,
    deferredInviteIds: Set<String>,
    shown: GroupInvite?,
    groupInviteBusy: Boolean,
): List<GroupInvite> {
    val pendingInvites = pending.invites.ifEmpty { listOfNotNull(pending.invite) }
    val ids = GroupInvitePresentation.rowIds(
        pendingIds = pendingInvites.map { it.inviteKey },
        deferredIds = deferredInviteIds.toList(),
        shownId = shown?.inviteKey,
        busy = groupInviteBusy,
    )
    return ids.mapNotNull { id -> pendingInvites.firstOrNull { it.inviteKey == id } }
}

/**
 * The pending referral offers to list as "Introduction: ..." rows: those the user
 * closed with Later and that are not in a dialog now
 * ([GroupInvitePresentation.rowIds], the same rule invites use and iOS calls too).
 */
internal fun referralOfferRows(
    pending: PendingConsent,
    deferredOfferIds: Set<String>,
    shown: ReferralOffer?,
    referralBusy: Boolean,
): List<ReferralOffer> {
    val pendingOffers = pending.offers.ifEmpty { listOfNotNull(pending.offer) }
    val ids = GroupInvitePresentation.rowIds(
        pendingIds = pendingOffers.map { it.introId },
        deferredIds = deferredOfferIds.toList(),
        shownId = shown?.introId,
        busy = referralBusy,
    )
    return ids.mapNotNull { id -> pendingOffers.firstOrNull { it.introId == id } }
}
