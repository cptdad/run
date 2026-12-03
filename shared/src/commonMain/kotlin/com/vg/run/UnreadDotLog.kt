package com.vg.run

/**
 * One log line each time the unread dots of the chat list change (owner request 2026-12-03: the
 * debug log said what the relay was asked and never what the list showed, so "was there a dot on
 * the group at 02:14" could only be answered by the person holding the phone).
 *
 * Both platforms keep two maps for the list, contact rows and group rows, and write them from a
 * handful of places (the connect-time prime, the peek in the control round, the sweep that ends
 * it, opening a chat, the end of a session). Every such write goes through [note] with the rows
 * that had a dot before and after, and a fixed word for the writer.
 *
 * NO IDENTIFIER: the ids come in to be compared and only three counts go out. The counts are
 * written in front of `contact(s)` / `group(s)`, so the debug upload buckets them like every
 * other contact-graph count ([DebugLogRedactor] rule 7); the on-device log keeps the numbers.
 * The noun is the same for every count, so the uploaded line for one row and for five is the
 * same text. The wording is pinned by `UnreadDotLogTest`: no word of four letters or more may
 * follow `contact` or `group` directly, or the upload would read it as an id (rule 3b).
 *
 * NO LINE PER ROW where the number of lines would itself be the count (review of 8e2cd67): the
 * connect-time prime answers one contact at a time, and one line each would let the reader count
 * the contacts with a message waiting. Those writes are silent, and [PRIME_DONE] sums them up.
 * The end of a session is silent too: every session begins with no dot, and an emergency wipe
 * must not write the dots it just cleared into the log it just emptied.
 *
 * LIMIT: a row counts as lit when its count is above zero. A contact that is shown with the
 * repair chip has no dot on screen whatever its count; the line counts it all the same.
 */
object UnreadDotLog {
    const val TAG: String = "Dots"

    // The writers. Fixed words: nothing here may come from a caller's data.
    const val PRIME_DONE: String = "prime done"
    const val PEEK: String = "peek"
    const val SWEEP: String = "sweep"
    const val OPENED: String = "chat opened"
    const val SHOWN_ELSEWHERE: String = "shown in another chat"
    const val MOVE: String = "move"

    /** False when nothing is logged at all (a store build without Debug mode): the callers then skip the work. */
    fun wanted(): Boolean = LoggingState.enabled

    /**
     * The line for a change of the rows with a dot, or null when the same rows have one.
     * [evenIfSame]: once per session, when the prime has ended, the line is written also when
     * nothing changed, so a session without any other dot line still says what the list showed.
     */
    fun line(group: Boolean, litBefore: Set<String>, litAfter: Set<String>, why: String, evenIfSame: Boolean): String? {
        var lit = 0
        for (id in litAfter) if (id !in litBefore) lit++
        var cleared = 0
        for (id in litBefore) if (id !in litAfter) cleared++
        if (lit == 0 && cleared == 0 && !evenIfSame) return null
        val rows = if (group) "group(s)" else "contact(s)"
        fun n(count: Int) = "$count $rows"
        return "dots: lit ${n(lit)}, cleared ${n(cleared)}, now ${n(litAfter.size)} ($why)"
    }

    /** Writes [line] to the log, if there is one. Never throws: a log line must not cost a dot. */
    fun note(group: Boolean, litBefore: Set<String>, litAfter: Set<String>, why: String, evenIfSame: Boolean) {
        try {
            val l = line(group, litBefore, litAfter, why, evenIfSame) ?: return
            // platformLog: the app's log buffer (what Debug mode uploads), and in a debug build
            // also the system log, where a device test can read it.
            platformLog(TAG, l)
        } catch (_: Exception) { }
    }

    /** The rows of [counts] that show a dot. */
    fun lit(counts: Map<String, Int>): Set<String> {
        val out = HashSet<String>()
        for ((id, n) in counts) if (n > 0) out.add(id)
        return out
    }
}
