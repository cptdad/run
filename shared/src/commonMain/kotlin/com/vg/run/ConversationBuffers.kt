package com.vg.run

import com.vg.run.GroupManager.Companion.MAX_PENDING_CONTENT_PER_KEY
import com.vg.run.GroupManager.Companion.MAX_PENDING_CONTENT_TOTAL
import com.vg.run.GroupManager.Companion.MAX_PENDING_SCREENSHOT_NOTICES_PER_CONVERSATION

// ---------------------------------------------------------------------------
// ConversationBuffers — GroupManager's in-RAM conversation buffers: the
// per-screen hand-off buffers (POLL-HANDOFF-1 / NO-PARK) and the RAM
// screenshot-notice buffer. ONE lock for all of them (the one the UI thread takes
// in the two `take*ScreenItems` calls), never held across SQLCipher: this class
// touches no vault. The caps stay in GroupManager's companion (tests address them
// as `GroupManager.X`); logs keep the "GroupManager" tag.
//
// NO-PARK: a conversation screen's poll RETURNS what it fetched (PendingDrain);
// nothing it fetches is parked for ANOTHER conversation.
//
// What IS held here, and when it burns (RÚN-05; docs/vault-relay-internals.md
// "What a conversation buffer holds and when it burns"):
//  - a text handed to a screen buffer (a background-routed 1:1 text, a relay
//    group's drained messages, system notices): until a screen of that key shows
//    it AND commits (`parked*Only` → commit), or the session ends;
//  - EVERYTHING ends at [scrub] (lock / background / wipe), which also SEALS the
//    instance: every later write is refused, so a poll or callback that finishes
//    after the session ended cannot park plaintext in it. A GroupManager — and so
//    this instance — is built per unlocked session and never reused after its scrub.
// ---------------------------------------------------------------------------
internal class ConversationBuffers {
    private companion object {
        const val TAG = "GroupManager"
    }

    private val lock = SyncLock()
    private val groupScreenItems  = mutableMapOf<String, MutableList<GroupMessage>>() // group screen's groupId →
    private val directScreenItems = mutableMapOf<String, MutableList<DirectItem>>()   // 1:1 screen's contactId →

    // Set by [scrub] and never cleared: the session this instance belongs to has
    // ended, and every write is refused from then on (RÚN-05). Guarded by [lock].
    private var sealed = false
    private var sealedWriteLogged = false

    /** True (and logs once, count-free) when the session has ended. Under [lock]. */
    private fun refusedLocked(): Boolean {
        if (!sealed) return false
        if (!sealedWriteLogged) {
            sealedWriteLogged = true
            platformLog(TAG, "conversation buffer write refused — the session has ended")
        }
        return true
    }

    // Log the buffer-capacity warning at most once per overflow episode (a
    // flood can trip the cap thousands of times a second) — reset in
    // [scrub] so a fresh session can warn again if it happens again.
    private var screenItemsOverflowWarned = false

    // "X took a screenshot" notices awaiting their conversation, keyed by
    // conversationId (contactId for 1:1, groupId for a group). Guarded by
    // [lock] — the same lock as the other content buffers, so
    // [scrub] empties it in the same critical section. Bounded per
    // conversation.
    //
    // This buffer is the FAST PATH only — "arrived while you have the conversation
    // open". It is still session-scoped and still dies with the session; the copy
    // that survives lock/background/process death is the durable `_meta` row
    // GroupManager's `screenshotStore` writes on receipt (and which a wipe crypto-erases with the
    // rest of the vault).
    private val pendingScreenshotNotices = mutableMapOf<String, MutableList<ScreenshotNotice>>()

    /**
     * Shared eviction for [groupScreenItems]/[directScreenItems] — see
     * [MAX_PENDING_CONTENT_PER_KEY]. Enforces a per-key ceiling (this key's own
     * oldest entry is dropped once IT is full) and a global ceiling across every
     * key in [map] (the oldest entry of whichever key currently holds the most is
     * dropped — the realistic flood target, so eviction actually relieves the
     * pressure that caused it rather than punishing an unrelated quiet
     * conversation). Unlike the screenshot-notice buffer, which rejects the
     * INCOMING item, this evicts the OLDEST parked entry instead: a parked
     * message is already "arrived but not yet looked at," so dropping the oldest
     * is the least-surprise direction (mirrors ReferralManager.handleAccept's
     * stash eviction). Must be called under [lock]. Returns true iff an
     * eviction happened, so the caller can rate-limit its warning log.
     *
     * The eviction ORDER is the starvation-freedom property and must not be "reject the
     * incoming item": whichever key holds the most gives up its oldest entry, so a
     * flooding sender can only ever destroy its own parked blobs.
     */
    private fun <T> evictForCapacityLocked(
        map: MutableMap<String, MutableList<T>>,
        key: String,
        perKeyMax: Int = MAX_PENDING_CONTENT_PER_KEY,
        totalMax: Int = MAX_PENDING_CONTENT_TOTAL,
    ): Boolean {
        var evicted = false
        val perKey = map.getOrPut(key) { mutableListOf() }
        if (perKey.size >= perKeyMax) {
            perKey.removeAt(0)
            evicted = true
        }
        if (map.values.sumOf { it.size } >= totalMax) {
            map.entries.maxByOrNull { it.value.size }
                ?.value
                ?.takeIf { it.isNotEmpty() }
                ?.removeAt(0)
            evicted = true
        }
        return evicted
    }

    /** Hands [gm] to the GROUP screen [screenGroupId] (POLL-HANDOFF-1). */
    fun toGroupScreen(screenGroupId: String, gm: GroupMessage) = lock.withLock {
        if (refusedLocked()) return@withLock
        val evicted = evictForCapacityLocked(groupScreenItems, screenGroupId)
        groupScreenItems.getValue(screenGroupId).add(gm)
        noteScreenOverflowLocked(evicted)
    }

    /** Hands [item] to the 1:1 screen [screenContactId] (POLL-HANDOFF-1). */
    fun toDirectScreen(screenContactId: String, item: DirectItem) = lock.withLock {
        if (refusedLocked()) return@withLock
        val evicted = evictForCapacityLocked(directScreenItems, screenContactId)
        directScreenItems.getValue(screenContactId).add(item)
        noteScreenOverflowLocked(evicted)
    }

    private fun noteScreenOverflowLocked(evicted: Boolean) {
        if (evicted && !screenItemsOverflowWarned) {
            screenItemsOverflowWarned = true
            platformLogWarn(TAG, "screen buffer at capacity — evicted the oldest untaken item(s)")
        }
    }

    /** THE TAKE for a group screen: everything its polls fetched plus its system
     *  notices, in arrival order. RAM-only, non-suspending. */
    fun takeGroupScreenItems(groupId: String): List<GroupMessage> = lock.withLock {
        groupScreenItems.remove(groupId) ?: emptyList()
    }

    /** A left / removed-from group: drop its screen items. */
    fun purgeGroupFromScreens(groupId: String) = lock.withLock {
        groupScreenItems.remove(groupId)
    }

    fun bufferScreenshotNotice(notice: ScreenshotNotice) = lock.withLock {
        if (refusedLocked()) return@withLock
        val list = pendingScreenshotNotices.getOrPut(notice.conversationId) { mutableListOf() }
        if (list.size >= MAX_PENDING_SCREENSHOT_NOTICES_PER_CONVERSATION) {
            platformLogWarn(TAG, "screenshot-notice buffer full for a conversation — dropping")
            return@withLock
        }
        list.add(notice)
    }

    fun drainScreenshotNotices(conversationId: String): List<ScreenshotNotice> = lock.withLock {
        pendingScreenshotNotices.remove(conversationId) ?: emptyList()
    }

    /** THE TAKE for a 1:1 screen: its 1:1 texts, in arrival order. RAM-only, non-suspending. */
    fun takeDirectScreenItems(contactId: String): List<DirectItem> = lock.withLock {
        directScreenItems.remove(contactId) ?: emptyList()
    }

    // The group dot's buffered term: per group screen, how many items are waiting
    // for the take.
    fun ownGroupCounts(): Map<String, Int> = lock.withLock {
        groupScreenItems.mapValues { (_, items) -> items.size }.filterValues { it > 0 }
    }

    /** How many decrypted TEXTS this instance holds right now, in the screen
     *  buffers. Count only — tests. */
    fun heldTextCount(): Int = lock.withLock {
        groupScreenItems.values.sumOf { it.size } + directScreenItems.values.sumOf { it.size }
    }

    // Session end (GroupManager.scrubInMemory): empties every buffer AND seals the
    // instance — no write is accepted afterwards (see the header).
    fun scrub() = lock.withLock {
        sealed = true
        groupScreenItems.clear(); directScreenItems.clear()
        // A fresh session should be able to warn again if it happens again.
        screenItemsOverflowWarned = false
        // Screenshot notices carry a peer alias + contactId — social-graph
        // state in the same class as the buffers above, so it goes in the same
        // critical section. The DURABLE `ssn:` rows are deliberately NOT touched
        // here: this runs on ordinary lock/background, where dropping them would
        // lose a notice the user has not yet seen. They live inside the
        // encrypted vault, which the wipe paths crypto-erase wholesale, and they
        // hold no alias and no text.
        pendingScreenshotNotices.clear()
    }

    /** The 1:1 screen's already-parked items first, then [fresh]; the parked ones
     *  leave the buffer only when the drain is committed (shown). */
    fun parkedDirectOnly(
        contactId: String, mgr: MessageManager?,
        fresh: List<DirectItem> = emptyList(), parts: List<MessageManager.PendingPart> = emptyList(),
    ): PendingDrain<DirectItem> {
        val parked = lock.withLock { directScreenItems[contactId]?.toList() ?: emptyList() }
        return PendingDrain(parked + fresh, parts, mgr, onCommitted = if (parked.isEmpty()) null else {
            { lock.withLock { removeTakenLocked(directScreenItems, contactId, parked) } }
        })
    }

    /** Group-screen twin of [parkedDirectOnly]. */
    fun parkedGroupOnly(
        groupId: String, mgr: MessageManager?,
        fresh: List<GroupMessage> = emptyList(), parts: List<MessageManager.PendingPart> = emptyList(),
        // Relay groups (v2): the v2 drain's own commit (persist + ack) and its lease
        // release; [alsoOnCommit] runs BEFORE the parked items leave the buffer.
        alsoOnCommit: (() -> Unit)? = null,
        onAbandoned: (() -> Unit)? = null,
    ): PendingDrain<GroupMessage> {
        val parked = lock.withLock { groupScreenItems[groupId]?.toList() ?: emptyList() }
        val removeParked: (() -> Unit)? = if (parked.isEmpty()) null else {
            { lock.withLock { removeTakenLocked(groupScreenItems, groupId, parked) } }
        }
        val onCommitted: (() -> Unit)? = when {
            alsoOnCommit == null -> removeParked
            removeParked == null -> alsoOnCommit
            else -> { { try { alsoOnCommit() } finally { removeParked() } } }
        }
        return PendingDrain(parked + fresh, parts, mgr, onCommitted = onCommitted, onAbandoned = onAbandoned)
    }

    /** Removes exactly the [taken] entries (by identity) from [map]'s [key] list. */
    private fun <T> removeTakenLocked(map: MutableMap<String, MutableList<T>>, key: String, taken: List<T>) {
        val list = map[key] ?: return
        for (t in taken) {
            val i = list.indexOfFirst { it === t }
            if (i >= 0) list.removeAt(i)
        }
        if (list.isEmpty()) map.remove(key)
    }
}
