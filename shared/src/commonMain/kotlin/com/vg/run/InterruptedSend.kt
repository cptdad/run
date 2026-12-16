package com.vg.run

/**
 * The durable mark "a send is in flight", WITHOUT any content (owner order 2026-12-10).
 *
 * Message text is never persisted and nothing re-sends a message later, so a send cut
 * short by the user leaving the app is simply lost. The user must be told once. A send
 * [begin]s before its first attempt and [end]s once its outcome is known while its own
 * session is still the current one (delivered, or the bubble marked failed). A mark that
 * is still there at the next unlock ([settleAtUnlock]) means a send was cut short: the
 * count is turned into the one-bit [NOTICE_META_KEY], which the contact list shows as a
 * modal until [acknowledge].
 *
 * Two vault `_meta` singletons, each a bare number / flag: no contact id, no group id, no
 * text, no time. Neither travels in a device move and neither is per-contact residue.
 * Every function is best effort and never throws; a vault read error in [begin] / [end]
 * changes nothing.
 */
object InterruptedSend {
    /** Decimal count of sends in flight. */
    const val IN_FLIGHT_META_KEY = "send_in_flight_v1"

    /** "1" = the modal is owed. */
    const val NOTICE_META_KEY = "send_interrupted_v1"

    // One process-wide lock around the read-modify-write of the count.
    private val lock = SyncLock()

    /** One more send in flight. */
    fun begin(vault: VaultDatabase) = lock.withLock {
        val now = readCount(vault) ?: return@withLock
        try { vault.putMeta(IN_FLIGHT_META_KEY, (now + 1).toString()) } catch (_: Exception) {}
    }

    /** A send's outcome is known: one fewer in flight, never below zero. */
    fun end(vault: VaultDatabase) = lock.withLock {
        val now = readCount(vault) ?: return@withLock
        if (now == 0) return@withLock
        try {
            if (now <= 1) vault.deleteMeta(IN_FLIGHT_META_KEY)
            else vault.putMeta(IN_FLIGHT_META_KEY, (now - 1).toString())
        } catch (_: Exception) {}
    }

    /**
     * Once per unlocked session, before any send can start: a leftover count means a send
     * was cut short. The notice is written FIRST, then the count is reset, so a crash in
     * between shows the modal twice at worst, never loses it.
     */
    fun settleAtUnlock(vault: VaultDatabase) = lock.withLock {
        val now = readCount(vault) ?: return@withLock
        if (now == 0) return@withLock
        try {
            vault.putMeta(NOTICE_META_KEY, "1")
            vault.deleteMeta(IN_FLIGHT_META_KEY)
        } catch (_: Exception) {}
    }

    /** True while the modal is owed; a read error is "not owed". */
    fun noticeOwed(vault: VaultDatabase): Boolean =
        try { vault.getMeta(NOTICE_META_KEY) == "1" } catch (_: Exception) { false }

    /** The user pressed the modal's button. */
    fun acknowledge(vault: VaultDatabase) {
        try { vault.deleteMeta(NOTICE_META_KEY) } catch (_: Exception) {}
    }

    /** The stored count; 0 when absent or unreadable text; null on a vault read error. */
    private fun readCount(vault: VaultDatabase): Int? =
        try {
            val raw = vault.getMeta(IN_FLIGHT_META_KEY)
            if (raw == null) 0 else (raw.toIntOrNull() ?: 0).coerceAtLeast(0)
        } catch (_: Exception) { null }
}
