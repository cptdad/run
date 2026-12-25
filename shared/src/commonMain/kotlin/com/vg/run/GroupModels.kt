package com.vg.run

// The public data types GroupManager's API hands to both platforms' UI. Pure
// declarations; the protocol and its state live in GroupManager.kt.

/** A group-screen item accepted for display: a relay group's text or a
 *  locally-generated system notice. Ephemeral — never persisted. */
data class GroupMessage(
    val groupId: String,
    val senderContactId: String,
    val senderAlias: String,
    val text: String,
    val timestamp: Long,
    val counter: Long,
    // True for a locally-generated system notice (e.g. "X left the group") —
    // not a real peer text; rendered centered/muted, no bubble or attribution.
    val isSystem: Boolean = false,
    // Channel-namespaced de-dupe id. Empty for system notices (the UI keys those by
    // timestamp).
    val dedupeId: String = "",
    // The id of the relay blob this item came from (RÚN-05). RAM only, never shown.
    val blobKey: String = "",
    // The sender's stable member id within the group (the value
    // GroupManager.relayGroupMembers reports as memberId) — avatar colour, and telling
    // apart members with equal nicknames.
    val senderKey: String = "",
)

/** NO-PARK: a 1:1-screen item: a 1:1 text from [contactId]. Ephemeral — never persisted. */
data class DirectItem(
    val contactId: String,
    val text: String,
    val timestamp: Long,
    val dedupeId: String,
    // The id of the relay blob this item came from. RAM only, never shown.
    val blobKey: String = "",
)

/**
 * Outcome of a group send: how many member copies were accepted out of the members
 * that COULD be addressed ([total]), plus the members that could not be addressed
 * at all ([unreachable]). `unreachable` members count toward [undelivered], so a
 * sender never sees "✓" while a member got nothing.
 */
data class GroupSendResult(val delivered: Int, val total: Int, val unreachable: Int = 0) {
    val allDelivered: Boolean get() = total > 0 && delivered == total && unreachable == 0
    /** Members who did NOT get this text: refused/failed copies plus the unaddressable ones. */
    val undelivered: Int get() = (total - delivered) + unreachable
}

/** Consent gate: a relay-group invite awaiting the user's decision. Parked by
 *  [GroupV2Manager] until the user answers — NO group is joined until the user
 *  accepts. [relayMemberCount] is the inviter's member count (the member list is
 *  not known before joining). */
data class GroupInvite(
    val groupId: String,
    val inviterContactId: String,
    val inviterAlias: String,
    val groupName: String,
    val relayMemberCount: Int = 0,
) {
    /**
     * The card's identity for the screens (selection, "Later", row keys): two contacts can each have
     * parked a relay invite for the same group id (review K-L1), so the group id alone is not unique
     * (review b6d61a4). `<groupId>|<inviterContactId>`; neither id contains `|`.
     */
    val inviteKey: String get() = "$groupId|$inviterContactId"
}
