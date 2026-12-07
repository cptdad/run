package com.vg.run

/**
 * When each contact's — and each GROUP's — conversation was last READ, as a position on
 * one process-wide monotonic counter (2026-12-06) — so an unread answer taken BEFORE
 * the read cannot light that dot AFTER it.
 *
 * The race it closes: a steady-state sweep peeks every text inbox one after the
 * other (seconds apart over Tor) and publishes only at the end. A peek that
 * answered "1" before the user opened that conversation and read it was written
 * after `markContactRead` had cleared the dot, and the dot stayed until the next
 * sweep (60–90 s). The connect-time prime's per-contact write had the same shape.
 *
 * - [markRead]: the conversation was opened (both platforms' `markContactRead`) or
 *   polled (`GroupManager.pollDirectPending` / `pollDirectIntoBuffer`, at the start
 *   and again when its drain returned — the drain takes the waiting texts, so any
 *   peek started before that is out of date).
 * - [current]: a peek reads this just BEFORE it asks the relay and carries it with
 *   its answer.
 * - [answerStillCurrent]: the ONE rule both platforms apply where they write a dot
 *   (inside Android's dot lock, on iOS's main thread — the same places
 *   `markContactRead` clears it): an answer above 0 whose peek started before the
 *   contact's latest read is dropped. A genuine 0 always stands. A message that
 *   arrives after the read is peeked by a later peek, whose stamp is newer, so it
 *   still lights the dot.
 * - GROUPS (same counter, their own map, so a contact id and a group id can never
 *   meet): [markGroupRead] (both platforms' `markGroupRead`, before the dot is
 *   cleared, and `GroupManager.markGroupRead`, which every group poll calls after its
 *   drain); [groupAnswerStillCurrent] guards the relay-group peek / look writes in
 *   GroupManager; [keepCurrentGroupDots] guards every whole-map group-dot publish on
 *   both platforms (a map computed before a read never brings that group's dot back;
 *   the next publish, computed after the read, carries whatever is still unread,
 *   local unseen lines included).
 *
 * RAM only, never persisted, never logged. The map is emptied at every session end
 * ([MessageManager.endProcessReceiveSession], lock and wipe on both platforms); the
 * counter itself never goes back, so a stamp from an old session can never look new.
 */
object ReadStamps {
    private val lock = SyncLock()
    private var counter = 0L
    private val readAt = mutableMapOf<String, Long>()
    private val groupReadAt = mutableMapOf<String, Long>()

    /** The contact's conversation was read (opened, or its inbox drained) now. */
    fun markRead(contactId: String) {
        lock.withLock {
            counter++
            readAt[contactId] = counter
        }
    }

    /** The counter now: read it just BEFORE a peek asks the relay. */
    fun current(): Long = lock.withLock { counter }

    /**
     * False when [count] > 0 and [contactId] was read after [peekStamp] (a [current]
     * value taken before the peek): that answer predates the read and must not be
     * written. True otherwise — a 0 always clears.
     */
    fun answerStillCurrent(contactId: String, count: Int, peekStamp: Long): Boolean {
        if (count <= 0) return true
        val read = lock.withLock { readAt[contactId] } ?: return true
        return read <= peekStamp
    }

    /** The group's conversation was read (opened, or its inboxes drained) now. */
    fun markGroupRead(groupId: String) {
        lock.withLock {
            counter++
            groupReadAt[groupId] = counter
        }
    }

    /** [answerStillCurrent] for a group: false when [count] > 0 and [groupId] was read after [stamp]. */
    fun groupAnswerStillCurrent(groupId: String, count: Int, stamp: Long): Boolean {
        if (count <= 0) return true
        val read = lock.withLock { groupReadAt[groupId] } ?: return true
        return read <= stamp
    }

    /**
     * The group-dot map to show, given [fresh] (computed after [stamp] was read) and the
     * map [shown] now: a group whose fresh value above 0 predates its latest read keeps
     * its shown value (none, once read). Everything else is [fresh], exactly as before.
     */
    fun keepCurrentGroupDots(fresh: Map<String, Int>, shown: Map<String, Int>, stamp: Long): Map<String, Int> {
        var out: MutableMap<String, Int>? = null
        for ((groupId, n) in fresh) {
            if (groupAnswerStillCurrent(groupId, n, stamp)) continue
            val o = out ?: fresh.toMutableMap().also { out = it }
            val keep = shown[groupId]
            if (keep != null) o[groupId] = keep else o.remove(groupId)
        }
        return out ?: fresh
    }

    /** Session end. The counter is kept on purpose (see the class KDoc). */
    fun clear() {
        lock.withLock { readAt.clear(); groupReadAt.clear() }
    }
}
