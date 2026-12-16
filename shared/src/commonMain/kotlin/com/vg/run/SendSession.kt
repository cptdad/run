package com.vg.run

import kotlin.concurrent.Volatile

/**
 * The SESSION EPOCH of the unlocked vault session. A send that started in one
 * unlocked session can finish after that session's lock (the POST is a blocking
 * call, so cancelling its coroutine does not stop it). Every send — 1:1 and group,
 * Kotlin and Swift — captures [sessionEpoch] when it STARTS and checks it before it
 * acts on its result or makes another attempt; [beginSession] / [endSession] bump
 * the epoch, so a send from an ended session does nothing.
 *
 * Nothing else lives here: a failed 1:1 text is NOT kept for a later automatic
 * re-send (removed 2026-12-09, owner decision) — the failed bubble and the user's
 * manual Retry are the only second try, and leaving the conversation drops the text.
 *
 * Thread-safe; never throws; holds no identifier.
 */
class SendSession internal constructor() {
    private val lock = SyncLock()

    // Written only under [lock]; @Volatile so [sessionEpoch] reads it lock-free.
    @Volatile
    private var epoch: Long = 0L

    /** The current session's epoch. Capture it when a send STARTS. */
    val sessionEpoch: Long get() = epoch

    /** A new unlocked session starts: bump the epoch. */
    fun beginSession() = lock.withLock {
        epoch++
    }

    /** The session ends (lock / wipe): bump the epoch so a send still in flight
     *  does nothing after this. Idempotent apart from the bump. */
    fun endSession() = lock.withLock {
        epoch++
    }

    companion object {
        /** The one production session, shared by every MessageManager instance. */
        val shared: SendSession = SendSession()
    }
}

/** What a 1:1 text send came to — see [MessageManager.sendMessageWithOutcome]. */
enum class SendOutcome {
    /** The relay accepted the append (2xx). */
    SENT,
    /**
     * TRANSPORT-class: every POST attempt threw or got no HTTP status (connection
     * refused/reset, SOCKS failure, timeout, host unreachable), or the transport was
     * already known down. Never a relay 4xx/5xx, never a local/crypto refusal.
     */
    TRANSPORT_FAILED,
    /** Anything else: a relay response that was not 2xx, or a local refusal. */
    FAILED,
}
