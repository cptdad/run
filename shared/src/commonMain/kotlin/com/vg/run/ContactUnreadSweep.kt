package com.vg.run

/**
 * What one steady-state unread sweep tells the CONTACT dots, and the one rule both
 * platforms publish it by: `shown = sweep.applyTo(shown)`, merged at publish time
 * against the map the contact list is showing right now (Android inside the
 * session-epoch check, iOS inside the `MainActor.run` block).
 *
 * [counts] is the sweep's arithmetic for every contact whose text-inbox peek the
 * relay ANSWERED ([GroupUnreadTally.contactCountsFrom]); a contact absent from it
 * has no dot. [carry] is the contacts whose peek this sweep could NOT answer (a Tor
 * timeout, a 429, a cap-rotation 404) — or every existing contact when there was no
 * transport at all — and for those an unknown answer KEEPS the dot already shown
 * instead of blanking it. Unknown is never zero, the rule the connect-time prime
 * and the group dot already follow.
 *
 * Why a stale dot cannot stick:
 *  - only a value STILL in [current] is carried, so a carried contact whose
 *    conversation the user opened (both platforms' `markContactRead` drop the key)
 *    is never brought back;
 *  - an ANSWERED count above 0 whose peek started before that contact was read
 *    ([ReadStamps]: opened, or its conversation polled) is dropped and the
 *    contact keeps what is shown now — so a peek that answered before the open can
 *    no longer bring the dot back after it (2026-12-06). [peekStamps] is read per
 *    contact just before its own peek, so a message that arrives after the read is
 *    counted by a later peek and still lights the dot; a genuine 0 always clears;
 *  - a deleted or blocked contact is not swept, so it is never in [carry];
 *  - [carry] holds a contact for at most [GroupManager.MAX_UNKNOWN_UNREAD_CARRY]
 *    consecutive unknown sweeps (an inbox that never answers again stops holding a
 *    dot), and any answered peek, a genuine 0 included, replaces the value;
 *  - a move-frozen device carries nothing.
 */
class ContactUnreadSweep internal constructor(
    val counts: Map<String, Int>,
    val carry: Set<String>,
    /** Per contact, [ReadStamps.current] just before its text peek. */
    private val peekStamps: Map<String, Long> = emptyMap(),
    /** [ReadStamps.current] before the sweep's first peek: the stamp of a
     *  count with no peek of its own. */
    private val sweepStamp: Long = Long.MAX_VALUE,
) {
    /**
     * The contact-dot map to show after this sweep, given the one shown before it.
     * Run where the platform writes its dots (Android inside the dot lock, iOS on the
     * main thread), the same place `markContactRead` clears one, so a read is either
     * already stamped here or clears the dot after this write.
     * A count above 0 from a peek older than the contact's latest read is dropped
     * (the shown value stays). A carried contact keeps the LARGER of its shown value
     * and its fresh count (the fresh count of an unknown peek is at most its
     * unseen-screenshot-notice term).
     */
    fun applyTo(current: Map<String, Int>): Map<String, Int> {
        val out = counts.toMutableMap()
        for ((contactId, n) in counts) {
            if (ReadStamps.answerStillCurrent(contactId, n, peekStamps[contactId] ?: sweepStamp)) continue
            val shown = current[contactId]
            if (shown != null) out[contactId] = shown else out.remove(contactId)
        }
        if (carry.isEmpty()) return out
        for (contactId in carry) {
            val shown = current[contactId] ?: continue
            if (shown > (out[contactId] ?: 0)) out[contactId] = shown
        }
        return out
    }
}
