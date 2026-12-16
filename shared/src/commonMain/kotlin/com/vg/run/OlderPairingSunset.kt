package com.vg.run

// ---------------------------------------------------------------------------
// Older-pairing sunset (owner order 2026-12-09): "every older pairing is deprecated
// and is deleted unless it has been paired again within 30 days".
//
// An OLDER contact is one whose row flag `ContactRecord.ratchetBootstrapV3` is false
// ([ContactPairing.kindOf]): it was made before the one-time key exchange, and its
// first message can ride the static envelope (no forward secrecy, review finding
// D-01). This build never makes a new one (PairingSession.save and the introduction
// finalize refuse it), so the only older contacts left are the ones the vault already
// holds (or that a device move imports).
//
// ONE deadline for the whole vault (owner decision, simple design over mechanisms):
// `older_pairing_sunset_v1` = decimal epoch-ms, stored the first time a session of this
// build sees at least one older contact ([state] or [sweep], establish-on-read), = that
// moment + 30 days. Once it has passed, [sweep] deletes every contact whose record says
// older, through exactly the manual "Delete contact" path. "Paired again" needs no
// bookkeeping: pairing again makes a NEW current contact and retires the old one, so a
// re-paired person is simply no longer older.
//
// Brick-safety (nothing is deleted on doubt):
//  - the deadline must have been READ and parse; an unreadable or unparsable value is
//    left alone (not acted on, not rewritten);
//  - an ABSENT deadline is never due: it is established (now + 30 days) — and only on
//    positive evidence of absence: the `_meta` key scan ([VaultDatabase.metaKeysOrNull])
//    answered and does not list it (iOS answers null from `getMeta` on a read error,
//    which must not count as "absent");
//  - a deadline further than 30 days + 1 day ahead (clock set back after it was stored,
//    or garbage) is not acted on and not rewritten;
//  - each contact is re-read just before its delete and deleted only if that read
//    answered and says older; a failed read skips that contact (the deadline stays, the
//    next sweep retries).
// Accepted (doc): a clock moved FORWARD by the user makes the sweep due early.
//
// Keys are vault singletons with no contact id in them: no purge classifier matches
// them, MoveMetaPolicy carries neither (no allowed prefix matches; a moved vault gets
// its own 30 days on the new phone), the vault wipe erases them with every `_meta` row.
// ---------------------------------------------------------------------------

object OlderPairingSunset {
    const val DAYS = 30
    const val DEADLINE_META_KEY = "older_pairing_sunset_v1"     // decimal epoch-ms deadline
    const val REMOVED_META_KEY = "older_pairing_removed_v1"     // decimal count of contacts the sunset removed, not yet acknowledged

    private const val DAY_MS = 86_400_000L
    internal const val PERIOD_MS = DAYS * DAY_MS
    /** A stored deadline further ahead than this is not trusted (clock set back, or garbage). */
    internal const val MAX_AHEAD_MS = PERIOD_MS + DAY_MS
    private const val TAG = "OlderPairingSunset"

    /** What the screens show. Never throws. */
    data class State(val olderCount: Int, val daysLeft: Int?)   // daysLeft null = no older contact, or the deadline is unknown just now

    // ONE process-wide lock. It guards the deadline / count writes and the [sweeping] flag; it is
    // never held across a contact delete or a relay call (those run with [sweeping] set), so a
    // screen calling [state] or [acknowledgeRemoved] never waits for the relay.
    private val lock = SyncLock()
    private var sweeping = false

    /** Establish-on-read: with ≥1 older contact and no deadline stored, stores now + 30 days. */
    fun state(vault: VaultDatabase, nowMs: Long = currentTimeMillis()): State = try {
        lock.withLock {
            val older = olderIds(vault) ?: return@withLock State(0, null)
            if (older.isEmpty()) {
                // No older contact: no deadline either (a later one, only possible through a
                // move import, gets its own 30 days). Not while a sweep runs: it owns the key then.
                if (!sweeping) clearDeadline(vault)
                return@withLock State(0, null)
            }
            when (val d = readDeadline(vault)) {
                Deadline.Unknown -> State(older.size, null)
                Deadline.Absent -> {
                    val established = if (sweeping) null else establish(vault, nowMs)
                    State(older.size, established?.let { daysLeft(it, nowMs) })
                }
                is Deadline.At -> State(older.size, if (trusted(d.ms, nowMs)) daysLeft(d.ms, nowMs) else null)
            }
        }
    } catch (e: Throwable) {
        platformLogWarn(TAG, "state failed: ${e::class.simpleName}")
        State(0, null)
    }

    /** Days left for a deadline (ceil, never below 0). Pure. */
    fun daysLeft(deadlineMs: Long, nowMs: Long): Int {
        if (deadlineMs <= nowMs) return 0
        val diff = deadlineMs - nowMs
        if (diff < 0) return Int.MAX_VALUE   // overflow: absurdly far ahead
        return ((diff - 1) / DAY_MS + 1).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
    }

    /**
     * Deletes every older contact once the deadline has passed (the ordinary full delete).
     * Blocking (vault + relay); call off the main thread. Returns how many were deleted (0 when not due).
     * [onLocalDeleted] is invoked per deleted contact id, like the manual delete's hook.
     *
     * Per contact exactly what the manual "Delete contact" (and [PairAgain.retire]) runs:
     * [deleteContactAndPurgeRelay] — the local delete first (the gate), then a best-effort relay
     * delete of its inbound inboxes; with no [messageManager] (no transport) only the local
     * delete runs and the relay inboxes are left to expire, as for a manual delete without
     * Tor — then [GroupManager.forgetContactInRelayGroups] when [groupManager] is there. Like
     * the manual delete, an unfinished relay-group invite with the contact does not block it
     * (the user was told for 30 days). A sweep that finds another one running returns 0.
     */
    fun sweep(
        vault: VaultDatabase,
        messageManager: MessageManager?,
        groupManager: GroupManager?,
        nowMs: Long = currentTimeMillis(),
        onLocalDeleted: ((String) -> Unit)? = null,
    ): Int {
        // Phase 1, under the lock: decide. Nothing is deleted here.
        val due: List<String> = try {
            lock.withLock {
                if (sweeping) return 0
                val older = olderIds(vault) ?: return 0
                if (older.isEmpty()) {
                    clearDeadline(vault)
                    return 0
                }
                when (val d = readDeadline(vault)) {
                    Deadline.Unknown -> return 0
                    Deadline.Absent -> { establish(vault, nowMs); return 0 }
                    is Deadline.At -> {
                        if (!trusted(d.ms, nowMs)) {
                            platformLogWarn(TAG, "deadline too far ahead — not acted on")
                            return 0
                        }
                        if (nowMs < d.ms) return 0
                    }
                }
                sweeping = true
                older
            }
        } catch (e: Throwable) {
            platformLogWarn(TAG, "sweep check failed — nothing deleted: ${e::class.simpleName}")
            return 0
        }
        // Phase 2, without the lock (relay calls): the manual delete, per contact.
        var deleted = 0
        var skipped = 0
        try {
            for (id in due) {
                if (!stillOlder(vault, id)) { skipped++; continue }
                val gone = try {
                    deleteContactAndPurgeRelay(vault, messageManager, id) { onLocalDeleted?.invoke(id) }
                } catch (e: Throwable) {
                    platformLogWarn(TAG, "delete threw: ${e::class.simpleName}")
                    false
                }
                if (!gone) { skipped++; continue }
                deleted++
                // Never throws (it logs its own failure), like on the manual path.
                groupManager?.forgetContactInRelayGroups(id)
            }
        } finally {
            // Phase 3, under the lock: tell the user, and drop the deadline once none is left.
            try {
                lock.withLock {
                    if (deleted > 0) addRemoved(vault, deleted)
                    if (skipped == 0) clearDeadline(vault)
                    sweeping = false
                }
            } catch (e: Throwable) {
                platformLogWarn(TAG, "sweep wrap-up failed: ${e::class.simpleName}")
                lock.withLock { sweeping = false }
            }
        }
        if (deleted > 0 || skipped > 0) {
            platformLog(TAG, "sweep: $deleted older contact(s) deleted, $skipped left for the next sweep")
        }
        return deleted
    }

    /** How many contacts the sunset removed that the user has not been told about yet (0 on a read error). */
    fun removedCount(vault: VaultDatabase): Int = try {
        parseCount(vault.getMeta(REMOVED_META_KEY)) ?: 0
    } catch (_: Throwable) {
        0
    }

    fun acknowledgeRemoved(vault: VaultDatabase) {
        try {
            lock.withLock { vault.deleteMeta(REMOVED_META_KEY) }
        } catch (e: Throwable) {
            platformLogWarn(TAG, "acknowledge failed: ${e::class.simpleName}")
        }
    }

    // --- internals -------------------------------------------------------------------------

    private sealed interface Deadline {
        /** The read failed, the value does not parse, or a present key could not be read. */
        object Unknown : Deadline
        /** Positive evidence the key is not stored. */
        object Absent : Deadline
        class At(val ms: Long) : Deadline
    }

    /** The ids of the older contacts, or null when the contact list could not be read. Wipes the secrets it was handed. */
    private fun olderIds(vault: VaultDatabase): List<String>? {
        val all = try {
            vault.getAllContacts()
        } catch (e: Throwable) {
            platformLogWarn(TAG, "contact list read failed: ${e::class.simpleName}")
            return null
        }
        val ids = ArrayList<String>()
        for (c in all) {
            if (ContactPairing.isOlder(c) && c.contactId.isNotEmpty()) ids.add(c.contactId)
            c.sharedSecret.secureWipe()
        }
        return ids
    }

    /** True when [id] was READ just now and is an older contact. */
    private fun stillOlder(vault: VaultDatabase, id: String): Boolean {
        var c: ContactRecord? = null
        return try {
            c = vault.getContact(id)
            val r = c
            r != null && ContactPairing.isOlder(r)
        } catch (e: Throwable) {
            platformLogWarn(TAG, "contact read failed — skipped: ${e::class.simpleName}")
            false
        } finally {
            c?.sharedSecret?.secureWipe()
        }
    }

    private fun readDeadline(vault: VaultDatabase): Deadline {
        val raw = try {
            vault.getMeta(DEADLINE_META_KEY)
        } catch (e: Throwable) {
            platformLogWarn(TAG, "deadline read failed — left intact: ${e::class.simpleName}")
            return Deadline.Unknown
        }
        if (raw != null) {
            val ms = parseDeadline(raw)
            if (ms == null) platformLogWarn(TAG, "deadline unparsable — left intact")
            return if (ms == null) Deadline.Unknown else Deadline.At(ms)
        }
        // Null from getMeta: on iOS also a failed read. Absent only if the key scan answered
        // and does not list the key.
        val keys = vault.metaKeysOrNull() ?: return Deadline.Unknown
        return if (DEADLINE_META_KEY in keys) Deadline.Unknown else Deadline.Absent
    }

    /** Stores now + 30 days; the deadline, or null when the write failed (retried next time). */
    private fun establish(vault: VaultDatabase, nowMs: Long): Long? {
        if (nowMs <= 0L || nowMs > Long.MAX_VALUE - PERIOD_MS) return null
        val deadline = nowMs + PERIOD_MS
        return try {
            vault.putMeta(DEADLINE_META_KEY, deadline.toString())
            platformLog(TAG, "deadline set: $DAYS days")
            deadline
        } catch (e: Throwable) {
            platformLogWarn(TAG, "deadline write failed: ${e::class.simpleName}")
            null
        }
    }

    private fun clearDeadline(vault: VaultDatabase) {
        try {
            if (vault.getMeta(DEADLINE_META_KEY) != null) vault.deleteMeta(DEADLINE_META_KEY)
        } catch (e: Throwable) {
            platformLogWarn(TAG, "deadline clear failed: ${e::class.simpleName}")
        }
    }

    private fun addRemoved(vault: VaultDatabase, n: Int) {
        try {
            val before = try { parseCount(vault.getMeta(REMOVED_META_KEY)) ?: 0 } catch (_: Throwable) { 0 }
            val total = (before.toLong() + n).coerceAtMost(MAX_COUNT.toLong())
            vault.putMeta(REMOVED_META_KEY, total.toString())
        } catch (e: Throwable) {
            platformLogWarn(TAG, "removed count write failed: ${e::class.simpleName}")
        }
    }

    /** A deadline the sweep may act on: not further ahead than 30 days + 1 day. */
    private fun trusted(deadlineMs: Long, nowMs: Long): Boolean =
        // An overflowing difference comes out negative: not trusted.
        deadlineMs <= nowMs || (deadlineMs - nowMs) in 0L..MAX_AHEAD_MS

    private const val MAX_COUNT = 999_999

    /** Plain decimal epoch-ms: digits only, no sign, no leading zero, positive. */
    internal fun parseDeadline(raw: String): Long? {
        if (raw.isEmpty() || raw.length > 19 || raw[0] == '0' || raw.any { it !in '0'..'9' }) return null
        return raw.toLongOrNull()?.takeIf { it > 0L }
    }

    private fun parseCount(raw: String?): Int? {
        if (raw == null || raw.isEmpty() || raw.length > 6 || raw.any { it !in '0'..'9' }) return null
        return raw.toIntOrNull()?.takeIf { it > 0 }
    }
}
