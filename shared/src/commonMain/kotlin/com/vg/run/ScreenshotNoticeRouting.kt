package com.vg.run

// ---------------------------------------------------------------------------
// RÚN-07 — a screenshot notice for EVERY conversation whose text is on the
// captured screen (owner decision 2026-11-23).
//
// The iOS screen hands the shared layer the ORIGIN of every row in its list
// ([ScreenshotOrigin]) plus its own conversation; [GroupManager.sendScreenshotNotices]
// sends one notice per distinct conversation: a relay group's own notice (one post,
// the relay fans it out), and for the 1:1 origins the 1:1 notice
// (MessageManager.sendScreenshotNotice), planned here. Blocked contacts get nothing.
// ---------------------------------------------------------------------------

/**
 * One conversation whose text was in the captured screen's list. [isGroup] false:
 * [conversationId] is the 1:1 contactId. [isGroup] true: [conversationId] is the groupId.
 */
data class ScreenshotOrigin(
    val conversationId: String,
    val isGroup: Boolean,
)

/** Counts only: how many distinct conversations a screenshot addressed, and how many
 *  of them at least one copy reached. Never identifiers. */
data class ScreenshotNoticeOutcome(val conversations: Int, val reached: Int)

/**
 * Pure: the contacts that get a 1:1 notice for one screenshot. One per distinct 1:1
 * origin, in first-seen order; group origins are ignored (the caller sends those);
 * blocked contacts are excluded; a contact this phone no longer has gets no notice.
 */
internal fun planScreenshotNotices(
    origins: List<ScreenshotOrigin>,
    blocked: Set<String>,
    contactExists: (String) -> Boolean,
): List<String> {
    val direct = LinkedHashSet<String>()
    for (o in origins) {
        if (o.conversationId.isEmpty() || o.isGroup) continue
        direct.add(o.conversationId)
    }
    return direct.filter { it !in blocked && contactExists(it) }
}
