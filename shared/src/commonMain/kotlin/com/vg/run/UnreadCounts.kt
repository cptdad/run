package com.vg.run

import kotlin.time.TimeSource

/**
 * The unread-dot arithmetic, pure and stateless (no vault, no lock): every input is
 * read by [GroupManager] first.
 *
 * - THE CONTACT DOT is the contact's own TEXT-inbox `/peek` depth plus that contact's
 *   unseen persisted screenshot notices. A relay group's messages are on the group's
 *   own delivery inbox, so nothing about a group can reach this number.
 * - THE GROUP DOT is the group screen's own buffered items plus the group's unseen
 *   screenshot notices; [GroupManager] adds the relay-group peek count on top.
 */
internal object UnreadCounts {
    private val MONO_ORIGIN = TimeSource.Monotonic.markNow()

    /** A monotonic millisecond clock (immune to wall-clock changes) for the RAM-only timers. */
    fun monotonicNowMs(): Long = MONO_ORIGIN.elapsedNow().inWholeMilliseconds

    /** The group dots from the screen buffers' own items and the unseen notices. */
    fun groupCounts(buffered: Map<String, Int>, unseen: Map<String, Int>): Map<String, Int> {
        val out = mutableMapOf<String, Int>()
        for ((groupId, n) in buffered) if (n > 0) out[groupId] = n
        for ((groupId, n) in unseen) out[groupId] = (out[groupId] ?: 0) + n
        return out
    }

    /** The contact dots for the contacts whose text peek ANSWERED ([raw]), plus every
     *  non-blocked contact's unseen notices. A count of 0 or less is no entry. */
    fun contactCounts(raw: Map<String, Int>, unseen: Map<String, Int>, blockedContactIds: Set<String>): Map<String, Int> {
        val out = mutableMapOf<String, Int>()
        for ((contactId, n) in raw) if (n > 0) out[contactId] = n
        for ((contactId, n) in unseen) {
            if (contactId in blockedContactIds) continue
            out[contactId] = (out[contactId] ?: 0) + n
        }
        return out
    }

    /** One contact's dot for the connect-time prime: its answered depth plus its unseen notices. */
    fun primeCountFor(contactId: String, raw: Int, unseen: Map<String, Int>): Int =
        (if (raw > 0) raw else 0) + (unseen[contactId] ?: 0)
}
