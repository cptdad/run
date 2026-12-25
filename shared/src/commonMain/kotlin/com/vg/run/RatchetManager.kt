package com.vg.run

// ---------------------------------------------------------------------------
// RatchetManager — the integration layer between DoubleRatchet and the message
// path. It owns NO platform code: persistence is delegated to a RatchetStore so
// this whole layer is exercised end to end in commonTest with an in-memory
// store, and the live wiring only has to supply a vault-backed RatchetStore.
//
// 3.0: every state is a RAT2 state born with the pairing on both sides (QR pairing,
// introduction, or the in-place upgrade of a 2.0 state, [upgradeStoredState]). There
// is no fresh init from the pairing secret and no fall-through to the static
// envelope: a send that cannot seal on the ratchet fails, and a state that is absent
// or does not decode is never re-created here. Older state versions are only READ,
// by the upgrade and by a 2.0 move-bundle import.
//
// Every operation is load → mutate → persist under a lock, because a contact's
// text and control channels poll on different coroutines and a 1:1 send can race
// an inbound drain. State lives only in the (encrypted) store between calls.
//
// The lock belongs to ONE instance, and more than one instance can work on the same
// vault: every transport (re)connect builds a new MessageManager with its own
// RatchetManager, and the old one's drain or screen commit can still finish. So every
// write here is a compare-and-swap against the exact stored state the operation loaded
// ([RatchetStore.saveIfUnchanged], atomic in the vault). A write that loses fails the
// operation instead of rolling the other instance's advance back: a send returns
// [Rat2SendOutcome.Failed] and posts nothing, a persisting drain throws
// [RatchetStateMovedException] and acks nothing (the blobs come back and open against
// the newer state), a screen commit is discarded. Correctness never depends on the old
// instance having been stopped.
// ---------------------------------------------------------------------------

// The log tag of every line this file writes.
private const val LOG_TAG = "RatchetManager"

/** Per-(contact, channel) persistence for serialized ratchet state, backed by the vault. */
internal interface RatchetStore {
    fun load(contactId: String, channel: String): ByteArray?
    /** Plain write. Only for a write that cannot race a [RatchetManager]: a birth (a new
     *  contact id) or the first-unlock upgrade, both inside a vault transaction. */
    fun save(contactId: String, channel: String, blob: ByteArray)

    /**
     * Compare-and-swap: writes [blob] only if the stored state is still the one whose SHA-256
     * is [expectedFingerprint], read in the SAME atomic step; answers whether it wrote. An
     * absent or unreadable stored state never matches. Every [RatchetManager] write goes
     * through this, so two managers over one vault (a transport restart builds a new
     * MessageManager and the old one's work can still finish) can never roll an advance back.
     * The default is NOT atomic and serves only the single-threaded test stores; the vault
     * store overrides it with [VaultDatabase.putMetaIf].
     */
    fun saveIfUnchanged(contactId: String, channel: String, expectedFingerprint: ByteArray, blob: ByteArray): Boolean {
        val current = try { load(contactId, channel) } catch (_: Exception) { null } ?: return false
        val same = try { sha256(current).contentEquals(expectedFingerprint) } finally { current.secureWipe() }
        if (!same) return false
        save(contactId, channel, blob)
        return true
    }
}

/**
 * Vault-backed [RatchetStore]: serialized ratchet state lives base64'd in the
 * encrypted `_meta` table under `dr/{contactId}/{channel}`, alongside every
 * other secret column. The blob holds key material — it only ever rests inside
 * the already-encrypted vault, and [RatchetManager] wipes the plaintext copy
 * after each save (see [RatchetManager.persist]).
 */
internal class VaultRatchetStore(private val vault: VaultDatabase) : RatchetStore {
    internal companion object {
        /** The `_meta` key of one serialized ratchet state. The ONE builder — the
         *  purge list ([ratchetMetaKeysForContact]) calls it too. */
        fun stateKey(contactId: String, channel: String) = "dr/$contactId/$channel"
    }
    private fun key(contactId: String, channel: String) = stateKey(contactId, channel)
    override fun load(contactId: String, channel: String): ByteArray? {
        val stored = vault.getMeta(key(contactId, channel)) ?: return null
        return try {
            decodeBase64(stored)
        } catch (_: Exception) {
            // PRESENT but not base64: a different failure from a read that threw. Typed,
            // so the no-fresh-init load can prove it corrupt like an undecodable blob
            // instead of reading it as "unavailable" forever. (Every other caller sees
            // an exception, exactly as before.)
            throw RatchetStoreUndecodableException(stored.encodeToByteArray())
        }
    }
    override fun save(contactId: String, channel: String, blob: ByteArray) {
        vault.putMeta(key(contactId, channel), encodeBase64(blob))
    }
    override fun saveIfUnchanged(contactId: String, channel: String, expectedFingerprint: ByteArray, blob: ByteArray): Boolean =
        vault.putMetaIf(key(contactId, channel), encodeBase64(blob)) { stored ->
            if (stored == null) false else {
                val current = try { decodeBase64(stored) } catch (_: Exception) { null }
                if (current == null) false
                else try { sha256(current).contentEquals(expectedFingerprint) } finally { current.secureWipe() }
            }
        }
}

/**
 * The stored ratchet value is PRESENT but cannot be decoded at the storage layer (not
 * base64). Carries the raw stored bytes so a caller can tell a stable bad value from
 * a flapping read. A read that THROWS for any other reason is not this.
 */
internal class RatchetStoreUndecodableException(val raw: ByteArray) : Exception("stored ratchet value is not decodable")

/**
 * A v3 contact's ratchet state cannot be used for THIS operation
 * (docs/ratchet-bootstrap-plan.md §3.5 "No fresh init, ever"): absent, unreadable,
 * or not provably the same bytes across reads. Nothing was written and nothing was
 * re-initialised; the operation fails and the next one retries. Never latched.
 */
internal open class RatchetStateUnavailableException(message: String) : Exception(message)

/**
 * A v3 contact's stored ratchet state is PROVEN corrupt: present, failing to
 * deserialise, and byte-identical across [RatchetManager.CORRUPT_PROOF_READS] reads.
 * [RatchetManager]'s `onStateLost` hook has run (the caller latches `dr-lost`).
 */
internal class RatchetStateLostException : RatchetStateUnavailableException("ratchet state lost (proven corrupt)")

/**
 * The stored state changed between this operation's load and its write (another
 * [RatchetManager] over the same vault persisted first, see [RatchetStore.saveIfUnchanged]).
 * Nothing was written; a drain leaves every blob for the next drain, which loads the newer
 * state. Never latched.
 */
internal class RatchetStateMovedException : RatchetStateUnavailableException("ratchet state moved under this operation")

/**
 * The large-gap skip of an upgraded, not yet marked RAT2 state (build spec 13.4, rule 4)
 * may run at most once per contact per drain. The drain makes one of these and hands it to
 * every decrypt of that contact; [RatchetManager.decryptBatch] spends it only on a wire the
 * core says takes the large-gap path ([DoubleRatchet.needsLargeGap]), whatever the outcome.
 */
internal class LargeGapAllowance {
    var spent: Boolean = false
}

/** What [RatchetManager.upgradeStoredState] did for one contact. */
internal enum class UpgradeOutcome {
    /** The state is now an upgraded, unmarked RAT2 state holding its hello (written by the caller's transaction). */
    UPGRADED,
    /** Already RAT2 (upgraded earlier, or born on 3.0): nothing written. */
    ALREADY,
    /** No state is stored for this contact: it cannot be upgraded. */
    ABSENT,
    /** The stored state does not decode: it cannot be upgraded (the drain proves it lost). */
    CORRUPT,
    /** The read or the key generation failed: nothing written, tried again at the next unlock. */
    RETRY,
}

/** What [RatchetManager.tryEncryptRat2] did. Only [Sealed] moved (and saved) the state. */
internal sealed class Rat2SendOutcome {
    /** [wire] is the whole relay body (the header starts with the RAT2 magic). */
    class Sealed(val wire: ByteArray, val chainWasContentReady: Boolean) : Rat2SendOutcome()
    /** The stored state is not a RAT2 state (a 2.0 state the first 3.0 unlock has not
     *  upgraded yet): nothing is sealed and the send fails. There is no other path. */
    object NotRat2 : Rat2SendOutcome()
    /** CONTENT on a sending chain that is not content-ready yet. */
    object NotContentReady : Rat2SendOutcome()
    object NoSendingChain : Rat2SendOutcome()
    /** A conversation screen holds an uncommitted advance, and the caller asked not to disturb it. */
    object HeldByUncommittedAdvance : Rat2SendOutcome()
    /** The padded message would not fit in the relay's blob limit. */
    object TooLarge : Rat2SendOutcome()
    /** Nothing usable was sealed; also when the stored state moved before the advance could
     *  be written (the sealed wire is dropped, never posted, see [RatchetStore.saveIfUnchanged]). */
    object Failed : Rat2SendOutcome()
}

/**
 * Padding of a RAT2 message: the WHOLE relay body (header, IV, class byte, padded payload,
 * tag) is a power of two from 4096 up to the relay's blob limit of 65 536 bytes. The header
 * alone is 1 229 or 2 317 bytes, so the smallest RAT1 buckets would all collapse into one
 * size class anyway; padding the whole body keeps every content and announce message in
 * five sizes. The padded payload uses the usual format (4-byte length, text, random fill),
 * so the receiver opens it with the same [openPaddedText] as a RAT1 one. A KEY message is
 * empty by rule of the core and carries only fill ([keyFill]), so it has the same size as
 * the smallest content message.
 */
/**
 * Build spec 13.10: whether a RAT2 refusal leaves the blob on the relay (never acknowledged,
 * retried on the next drain) instead of acknowledging and dropping it. Only the refusals
 * that say nothing about the blob keep it: a spent work budget, a failing platform, and a
 * large gap this drain could not allow (its one allowance was spent on another blob). Every
 * other refusal is final for that blob. Exhaustive on purpose: a new refusal must be decided.
 */
internal fun rat2RefusalKeepsTheBlob(reason: Rat2Refusal): Boolean = when (reason) {
    Rat2Refusal.WORK_BUDGET, Rat2Refusal.PLATFORM_FAILURE, Rat2Refusal.LARGE_GAP_NOT_ALLOWED -> true
    Rat2Refusal.NOT_RAT2_STATE, Rat2Refusal.STEP_WITHOUT_KEM, Rat2Refusal.UNEXPECTED_KEM_CT,
    Rat2Refusal.PEER_KEY_MISMATCH, Rat2Refusal.PEER_KEY_UNVOUCHED, Rat2Refusal.DUPLICATE_OR_EXPIRED,
    Rat2Refusal.GAP_TOO_LARGE, Rat2Refusal.LARGE_GAP_BEYOND_BUDGET, Rat2Refusal.INVALID_PEER_KEY,
    Rat2Refusal.AEAD_FAILED, Rat2Refusal.BAD_MESSAGE_CLASS -> false
}

internal object Rat2Padding {
    const val MIN_WIRE_BYTES = 4096
    /** The relay refuses a body above this (413). */
    const val MAX_WIRE_BYTES = 65_536
    /** IV 12 + tag 16 + the class byte inside the AEAD. */
    private const val AEAD_AND_CLASS_BYTES = 12 + 16 + 1

    /** The bucket the body of a message with [payloadBytes] of text lands in, or null if none fits. */
    fun wireBytesFor(headerBytes: Int, payloadBytes: Int): Int? {
        val needed = headerBytes.toLong() + AEAD_AND_CLASS_BYTES + 4 + payloadBytes
        var bucket = MIN_WIRE_BYTES.toLong()
        while (bucket < needed) bucket *= 2
        return if (bucket > MAX_WIRE_BYTES) null else bucket.toInt()
    }

    /** The most text bytes a message can carry with a header of [headerBytes]. */
    fun maxPayloadBytes(headerBytes: Int): Int = MAX_WIRE_BYTES - headerBytes - AEAD_AND_CLASS_BYTES - 4

    /** The payload length (after the class byte) that makes a message carrying [contentBytes] fill its bucket exactly; null if none fits. */
    private fun paddedPayloadBytes(headerBytes: Int, contentBytes: Int): Int? =
        wireBytesFor(headerBytes, contentBytes)?.let { it - headerBytes - AEAD_AND_CLASS_BYTES }

    /**
     * A KEY message's payload: zero fill sized by the same rule as [pad] for no text, so a
     * key message lands on the smallest bucket exactly like a short text or an announce and
     * the two cannot drift apart. Null only if no bucket fits (cannot happen for a RAT2 header).
     */
    fun keyFill(headerBytes: Int): ByteArray? = paddedPayloadBytes(headerBytes, 0)?.let { ByteArray(it) }

    /** The header length the next message of a state with [status] will have (kemCt present once this side's KEM half is done). */
    fun headerBytesFor(status: Rat2Status): Int =
        if (status.kemSelfMixed) Rat2Sizes.HEADER_WITH_CT else Rat2Sizes.HEADER_WITHOUT_CT

    /** The payload of a [messageClass] message: [keyFill] for KEY, else [pad] of [text]. The one path every RAT2 send takes. */
    fun payloadFor(messageClass: Rat2MessageClass, text: String?, headerBytes: Int): ByteArray? =
        if (messageClass == Rat2MessageClass.KEY) keyFill(headerBytes) else pad(text ?: "", headerBytes)

    /** [text] padded so the body fills its bucket exactly; null when it does not fit. The encoded text is wiped. */
    fun pad(text: String, headerBytes: Int): ByteArray? {
        val encoded = text.encodeToByteArray()
        try {
            val paddedLen = paddedPayloadBytes(headerBytes, encoded.size) ?: return null
            // Before the text is copied: if the generator fails, no second copy exists.
            val fill = generateSecureRandom(paddedLen - 4 - encoded.size)
            val padded = ByteArray(paddedLen)
            padded[0] = (encoded.size shr 24).toByte(); padded[1] = (encoded.size shr 16).toByte()
            padded[2] = (encoded.size shr 8).toByte(); padded[3] = encoded.size.toByte()
            encoded.copyInto(padded, 4)
            fill.copyInto(padded, 4 + encoded.size)
            return padded
        } finally {
            encoded.secureWipe()
        }
    }
}

internal class RatchetManager(
    private val store: RatchetStore,
    // Invoked, under [lock], when an operation PROVES the stored state
    // corrupt (see [RatchetStateLostException]). The caller latches `dr-lost`.
    // Nothing here is reset, re-initialised or deleted.
    private val onStateLost: (contactId: String, channel: String) -> Unit = { _, _ -> },
) {
    /**
     * ONE lock for every contact and both channels, deliberately.
     *
     * [decryptBatch] holds it for a whole
     * drain, so junk aimed at one contact stalled every other conversation's ratchet
     * ops. Sharding it per (contactId, channel) was considered and REJECTED:
     *  - [scrubInMemory] is documented as a LOCK-FENCE — acquiring this lock is what
     *    guarantees no in-flight op still holds live key material when a lock/panic
     *    wipe tears the session down. A shard map can only be fenced by walking it,
     *    which fences each shard at a different instant and never the whole layer.
     *  - the map would be keyed by contactId, i.e. a new in-RAM identifier surface
     *    that every wipe path would have to clear, for a benefit the budget already
     *    delivers.
     *  - it would newly allow two drains to write the vault concurrently, which is a
     *    concurrency question about two platform actuals, not about this file.
     * The harm was the DURATION of the hold, and the work budget + the consecutive
     * failure cutoff in [decryptBatch] bound that directly: a junk drain now stops
     * after 8 rejected blobs instead of grinding all 2048.
     */
    private val lock = SyncLock()

    /**
     * Injectable wall-clock seam, forwarded into every
     * [DoubleRatchet] this manager loads or inits. It drives ONE thing — the skipped
     * message-key age-out ([DoubleRatchet.SKIPPED_KEY_TTL_MS]) — and production NEVER
     * sets it (the default is the real clock). It exists so a 24 h window can be driven
     * in a unit test without real waits, exactly like `ReferralManager.clockMs`.
     *
     * Passed as `{ clockMs() }` rather than as the current value, so a ratchet built by
     * one op always reads whatever this var holds at the moment it asks the time.
     */
    internal var clockMs: () -> Long = { currentTimeMillis() }

    /**
     * Injectable per-drain work meter, same shape and
     * rationale as [clockMs] — production NEVER sets it (the default mints a fresh
     * [RatchetWorkBudget] per [decryptBatch] call, which is the whole point of a
     * PER-DRAIN ceiling). It exists so a test can hold the instance and assert what a
     * drain actually spent, which no observable output of the batch reveals.
     */
    internal var workBudgetFactory: () -> RatchetWorkBudget = { RatchetWorkBudget() }

    /**
     * Teardown hook to drop live ratchet key
     * material from RAM on lock / panic-wipe, so a deliberately-kept-alive process
     * doesn't leave secrets resident — the parity call the platform teardown sites
     * already make on [GroupManager.scrubInMemory] and [ReferralManager.scrubInMemory].
     *
     * WHAT THIS CAN AND CANNOT REACH. RatchetManager is deliberately STATELESS
     * between calls: every op is load → mutate → persist → drop under [lock], so it
     * holds NO long-lived DoubleRatchet field for this method to zero.
     *
     * Do NOT re-derive "so there is nothing to
     * do" from that. Originally the transient DoubleRatchet each op built was dropped
     * UNWIPED, leaving its root key, DH private key, both chain keys and up to
     * [DoubleRatchet.MAX_SKIPPED_STORE] skipped message keys as heap residue; and
     * because a read-only probe ran on EVERY non-control poll (~1 Hz with
     * a conversation open) a single session scattered hundreds of independent copies.
     * On the panic-wipe path — where the process is deliberately kept ALIVE on the
     * deniability screen — those were the only surviving copies of the chain keys
     * after the DB key was crypto-erased. The fix is at the DROP SITES, not here:
     * every op ([tryEncryptRat2], [decryptBatch] and the read-only probes) now calls [DoubleRatchet.wipe] in a `finally`
     * that runs strictly AFTER its `persist(...)` — wiping BEFORE the persist would
     * serialize zeroed keys into the vault and destroy the ratchet. Every reachable
     * byte array (loaded blob, serialized snapshot) is likewise fill(0)'d in the
     * load / persist / decryptBatch finally blocks.
     *
     * So THIS method is genuinely a lock-fence: acquiring [lock] blocks until any
     * in-flight op has persisted AND wiped its transient ratchet, after which no
     * live key material remains in this layer. Idempotent. Keep it — dropping it
     * would remove the only barrier against a teardown racing a mid-flight op.
     *
     * WHO MUST CALL THIS: RatchetManager is owned by MessageManager (private field,
     * no accessor), so MessageManager forwards here via [MessageManager.scrubInMemory],
     * and the platform teardown sites call it immediately BEFORE `messageManager =
     * null` — Android RunViewModel.performEmergencyWipe() + onCleared(), iOS
     * IosAppController.lock() + emergencyWipe() — next to the existing
     * groupManager?.scrubInMemory() / referralManager?.scrubInMemory() calls.
     */
    fun scrubInMemory() = lock.withLock {
        // Lock-fence: every op wipes its own transient DoubleRatchet in a finally
        // after persist, so by the time we hold [lock] no op is mid-flight.
        // See the note above before "simplifying" this away.
        //
        // Retrieve-ack (2026-11-03): the ONE long-lived key material this layer now
        // holds is the uncommitted-advance overlay ([pendingLineage]) — serialized
        // ratchet states a conversation screen decrypted but has not yet committed.
        // Teardown DISCARDS them (zeroed, never persisted, no release hook fired:
        // a lock/wipe must cause no network I/O), which is exactly the contract: no
        // commit ⇒ nothing persisted ⇒ the relay re-delivers after its lease and the
        // blobs decrypt again on the next session.
        for (key in pendingLineage.keys.toList()) discardFromLocked(key, 0, hooks = null)
        pendingLineage.clear()
    }

    // -----------------------------------------------------------------------
    // Retrieve-ack (2026-11-03): UNCOMMITTED advances for the conversation screens.
    //
    // The relay no longer deletes on fetch; it leases, and deletes on our ack. A
    // conversation screen must ack only once a message is ON SCREEN, and must
    // persist the ratchet advance at that same point — otherwise a teardown between
    // decrypt and render persists the advance, the re-delivery is rejected as a
    // duplicate (its one-shot key is gone) and the message is lost anyway. So
    // [decryptBatch] has a `persist = false` mode: the advance is kept HERE, in RAM
    // only, as a [PendingTicket], and is written to the store only by
    // [commitPending]. THE RULE for everything else that touches the same ratchet
    // while a ticket is uncommitted (docs/vault-relay-internals.md "Retrieve-ack"):
    //  1. a later persist=false drain of the SAME drain group (one screen poll —
    //     a contact's text inbox then its group inbox) BUILDS ON the head, so the
    //     chain stays linear and one commit of the head covers both;
    //  2. a persist=false drain of ANOTHER group (the next screen poll found the
    //     previous one still uncommitted: abandoned by a back press / navigation
    //     mid-poll) DISCARDS the stale lineage first and decrypts from the store —
    //     the stale drain's blobs are released (owner hook) and come back on the
    //     next poll, where the skipped-key cache opens them out of order;
    //  3. a persisting drain (persist = true: the background control sweep) NEVER
    //     builds on or overwrites an uncommitted advance — every one of its wires is
    //     reported NOT_PROCESSED ([DecryptBatchReport.notProcessed]), the caller
    //     does not ack them, and the relay hands them back on the next sweep;
    //  4. a SEND ([tryEncryptRat2]) DISCARDS the lineage first (it
    //     must persist, and persisting on top of an unshown advance would commit it
    //     — a lost message); the discarded drain's blobs are released and
    //     re-delivered, so the worst case is a message shown twice, never lost;
    //  5. an advance older than [PENDING_ADVANCE_MAX_AGE_MS] is discarded at the
    //     next touch of that ratchet (an abandoned screen poll nobody released), well
    //     inside the relay's 60 s lease so the re-delivery meets the rolled-back
    //     state;
    //  6. read-only probes ([rat2Status], [storedStateKind]) read the STORE — an uncommitted advance is invisible to
    //     them, which only ever delays a lock arming or a send-chain probe by one
    //     drain (the conservative direction).
    // The lock still never spans network I/O: release hooks only LAUNCH an async
    // ack and are run after [lock] is released.
    // -----------------------------------------------------------------------

    /** Lifecycle of one uncommitted advance. */
    internal enum class PendingState { PENDING, COMMITTED, DISCARDED }

    /**
     * One uncommitted ratchet advance made by a `persist = false` [decryptBatch].
     * Holds the serialized state AFTER that drain (key material — RAM only, zeroed on
     * commit / discard / [scrubInMemory]). [drainGroup] is the caller's drain-group
     * identity (rule 1/2 above), compared by reference — an opaque screen-poll token,
     * unrelated to group messaging.
     */
    internal class PendingTicket internal constructor(
        internal val contactId: String,
        internal val channel: String,
        internal val drainGroup: Any,
        internal var snapshot: ByteArray?,
        internal val createdAtMs: Long,
        /**
         * SHA-256 of the STORE blob this lineage was built on. [commitPending] is a
         * compare-and-swap: if the store no longer holds that exact state, someone
         * persisted in between — another [RatchetManager] on the same vault (a Tor
         * restart rebuilds MessageManager WITHOUT a scrub, so an old instance's screen
         * may commit late) — and writing this snapshot would roll that advance back
         * (a DH fork if a send already used it). Then the advance is DISCARDED
         * instead: its blobs are re-delivered and decrypt from the newer state.
         */
        internal var storeFingerprint: ByteArray?,
    ) {
        /** Mutated and read under [RatchetManager.lock] only. */
        internal var state: PendingState = PendingState.PENDING

        /**
         * Set by the owner right after the drain: releases that drain's relay lease
         * (`POST /ack` with no ids) when this advance is DISCARDED by rule 2/4/5, so
         * its blobs come back on the next poll instead of after the lease. Invoked
         * outside [RatchetManager.lock]; never invoked by [scrubInMemory].
         */
        internal var onDiscarded: (() -> Unit)? = null
    }

    private fun pendingKey(contactId: String, channel: String) = "$contactId/$channel"

    /** `pendingKey → lineage` (oldest first). An in-RAM contact-id surface: emptied
     *  by [scrubInMemory]. Guarded by [lock]. */
    private val pendingLineage = mutableMapOf<String, MutableList<PendingTicket>>()

    /** Discards lineage[fromIndex..] (newest first), zeroing each snapshot. Under [lock]. */
    private fun discardFromLocked(key: String, fromIndex: Int, hooks: MutableList<() -> Unit>?) {
        val lineage = pendingLineage[key] ?: return
        while (lineage.size > fromIndex) {
            val t = lineage.removeAt(lineage.size - 1)
            t.state = PendingState.DISCARDED
            t.snapshot?.secureWipe()
            t.snapshot = null
            t.storeFingerprint = null
            val hook = t.onDiscarded
            t.onDiscarded = null
            if (hook != null && hooks != null) hooks.add(hook)
        }
        if (lineage.isEmpty()) pendingLineage.remove(key)
    }

    /** Rule 5. A clock that stepped BACKWARDS past a ticket also expires it — fail
     *  toward re-delivery, never toward an advance that outlives its bound. */
    private fun expirePendingLocked(key: String, hooks: MutableList<() -> Unit>) {
        val lineage = pendingLineage[key] ?: return
        val now = clockMs()
        val idx = lineage.indexOfFirst { now < it.createdAtMs || now - it.createdAtMs >= PENDING_ADVANCE_MAX_AGE_MS }
        if (idx >= 0) {
            platformLogWarn(LOG_TAG, "ratchet: ${lineage.size - idx} uncommitted advance(s) expired — re-delivery follows")
            discardFromLocked(key, idx, hooks)
        }
    }

    private fun runHooks(hooks: List<() -> Unit>) {
        for (h in hooks) try { h() } catch (_: Exception) { /* a release is best-effort */ }
    }

    /**
     * Persists [ticket]'s advance (and therefore every earlier advance of its
     * lineage, which it was built on). Idempotent. Returns true when the advance is
     * now in the store — committed here, or already by an earlier commit of a later
     * ticket built on it — and false when it was DISCARDED (the caller must then NOT
     * ack the blobs it decrypted: they are re-delivered and decrypt again) or the
     * store write failed (left PENDING; rule 5 retires it).
     */
    fun commitPending(ticket: PendingTicket): Boolean = lock.withLock {
        when (ticket.state) {
            PendingState.COMMITTED -> return@withLock true
            PendingState.DISCARDED -> return@withLock false
            PendingState.PENDING -> {}
        }
        val key = pendingKey(ticket.contactId, ticket.channel)
        val lineage = pendingLineage[key]
        val idx = lineage?.indexOf(ticket) ?: -1
        val snap = ticket.snapshot
        if (lineage == null || idx < 0 || snap == null) {
            ticket.state = PendingState.DISCARDED
            return@withLock false
        }
        val expected = ticket.storeFingerprint
        // The check and the write are ONE atomic step in the store: another instance's
        // persist cannot land between them.
        val wrote = try {
            expected != null && store.saveIfUnchanged(ticket.contactId, ticket.channel, expected, snap)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "ratchet: commit of an uncommitted advance failed: ${e::class.simpleName}")
            return@withLock false
        }
        if (!wrote) {
            platformLogWarn(LOG_TAG, "ratchet: the stored state moved under an uncommitted advance — discarded, re-delivery follows")
            discardFromLocked(key, 0, hooks = null)   // the caller does not ack; the lease releases
            return@withLock false
        }
        val committedFp = sha256(snap)
        for (i in 0..idx) {
            val t = lineage[i]
            t.state = PendingState.COMMITTED
            t.snapshot?.secureWipe()
            t.snapshot = null
            t.storeFingerprint = null
            t.onDiscarded = null
        }
        repeat(idx + 1) { lineage.removeAt(0) }
        // Descendants still pending were built on what is now in the store.
        for (t in lineage) t.storeFingerprint = committedFp
        if (lineage.isEmpty()) pendingLineage.remove(key)
        true
    }

    /** True once [ticket] is in the store (see [commitPending]); false while pending or discarded. */
    fun isCommitted(ticket: PendingTicket): Boolean = lock.withLock { ticket.state == PendingState.COMMITTED }

    /**
     * The caller will never show what [ticket]'s drain decrypted (the screen went
     * away): discard it and every advance built on it. Never persists. Does NOT fire
     * [PendingTicket.onDiscarded] — the caller releases its own leases. Idempotent.
     */
    fun abandonPending(ticket: PendingTicket) {
        val hooks = mutableListOf<() -> Unit>()
        lock.withLock {
            if (ticket.state != PendingState.PENDING) return@withLock
            val key = pendingKey(ticket.contactId, ticket.channel)
            val idx = pendingLineage[key]?.indexOf(ticket) ?: -1
            if (idx < 0) { ticket.state = PendingState.DISCARDED; return@withLock }
            ticket.onDiscarded = null
            // Descendants built on [ticket] (same drain group) are released by their
            // own hooks — collected here and run after the lock.
            discardFromLocked(key, idx, hooks)
        }
        runHooks(hooks)
    }

    /** Is an uncommitted advance live for this ratchet (rule 3 pre-check)? Expires first. */
    fun hasUncommittedAdvance(contactId: String, channel: String): Boolean {
        val hooks = mutableListOf<() -> Unit>()
        val live = lock.withLock {
            val key = pendingKey(contactId, channel)
            expirePendingLocked(key, hooks)
            pendingLineage[key] != null
        }
        runHooks(hooks)
        return live
    }

    // -----------------------------------------------------------------------
    // Skipped-key sweep (2026-11-15, plan G1).
    //
    // [DoubleRatchet.deserialize] ages out skipped message keys older than
    // [DoubleRatchet.SKIPPED_KEY_TTL_MS], but only a load on the send or receive path
    // writes the pruned state back — and a conversation that goes
    // quiet is never loaded that way again, so its expired keys stayed in the vault
    // (the read-only probes prune in RAM only). The sweep below is the vault-side
    // half: once per unlocked session the platform calls it for every contact.
    //
    // THE RULE, per (contact, channel), each under [lock] on its own (other ratchet
    // ops interleave between contacts):
    //  - a live uncommitted advance (pending lineage) ⇒ SKIP, untouched. A write
    //    would change the store fingerprint, and [commitPending]'s compare-and-swap
    //    would then discard the screen's ticket (a needless re-delivery). Stale
    //    tickets are NOT expired here: the sweep fires no release hook.
    //  - no stored blob ⇒ SKIP. Nothing is ever created here.
    //  - a blob that does not deserialize ⇒ SKIP, untouched: the next real op
    //    decides. No write, no wipe, no callback.
    //  - deserialized ⇒ WRITE only if the load dropped something (expired or
    //    over-cap keys), or if the blob predates SER_VERSION 3 and still holds
    //    skipped keys (those are stamped "now" on every load, so they would never
    //    age out until a v3 write gives them a real stamp — migrate-on-write).
    //    The write is a compare-and-swap against the bytes it was derived from.
    //  - the transient ratchet and the loaded blob are wiped in a finally.
    // One contact's failure never stops the others. Log lines carry counts only.
    // -----------------------------------------------------------------------

    /** What one [sweepExpiredSkippedKeys] pass did. Counts only — no identifier. */
    internal class SkippedKeySweepResult(
        /** States re-written without their expired (or over-cap / unstamped) keys. */
        val rewritten: Int,
        /** States left alone because a screen holds an uncommitted advance on them. */
        val heldByPendingAdvance: Int,
        /** Stored blobs that did not deserialize (left untouched). */
        val unreadable: Int,
        /** Loads or writes that threw (left untouched; retried next session). */
        val failed: Int,
        /** True when [shouldContinue] ended the pass before every contact was seen. */
        val stoppedEarly: Boolean,
    )

    private enum class SweepOutcome { UNCHANGED, REWRITTEN, PENDING, UNREADABLE, FAILED, STOPPED }

    /**
     * Removes expired skipped message keys from the STORE for every id in
     * [contactIds] on [channel] — see the rule above. Blocking (vault I/O):
     * call off the main thread. [shouldContinue] is checked under [lock] before
     * each contact and again right before each write; a false answer ends the pass
     * (session torn down, transport replaced). Never throws.
     */
    fun sweepExpiredSkippedKeys(
        contactIds: List<String>,
        channel: String,
        shouldContinue: () -> Boolean = { true },
    ): SkippedKeySweepResult {
        var rewritten = 0; var pending = 0; var unreadable = 0; var failed = 0
        var stopped = false
        for (contactId in contactIds) {
            val outcome = try {
                lock.withLock { sweepOneLocked(contactId, channel, shouldContinue) }
            } catch (_: Exception) {
                SweepOutcome.FAILED
            }
            when (outcome) {
                SweepOutcome.UNCHANGED -> {}
                SweepOutcome.REWRITTEN -> rewritten++
                SweepOutcome.PENDING -> pending++
                SweepOutcome.UNREADABLE -> unreadable++
                SweepOutcome.FAILED -> failed++
                SweepOutcome.STOPPED -> { stopped = true }
            }
            if (stopped) break
        }
        if (rewritten > 0 || unreadable > 0 || failed > 0 || pending > 0) {
            platformLogWarn(
                LOG_TAG,
                "ratchet: skipped-key sweep — $rewritten state(s) pruned, $pending held by an uncommitted advance, " +
                    "$unreadable unreadable (left as is), $failed failed${if (stopped) ", stopped early" else ""}",
            )
        }
        return SkippedKeySweepResult(rewritten, pending, unreadable, failed, stopped)
    }

    /** One contact of [sweepExpiredSkippedKeys]. Under [lock]. */
    private fun sweepOneLocked(contactId: String, channel: String, shouldContinue: () -> Boolean): SweepOutcome {
        if (!shouldContinue()) return SweepOutcome.STOPPED
        if (pendingLineage[pendingKey(contactId, channel)] != null) return SweepOutcome.PENDING
        val blob = try {
            store.load(contactId, channel)
        } catch (_: Exception) {
            return SweepOutcome.FAILED
        } ?: return SweepOutcome.UNCHANGED
        var live: DoubleRatchet? = null
        try {
            val ratchet = try {
                DoubleRatchet.deserialize(blob, nowMs = { clockMs() })
            } catch (_: Exception) {
                return SweepOutcome.UNREADABLE
            }
            live = ratchet
            val unstampedLegacy = blob[0] < DoubleRatchet.SER_VERSION && ratchet.skippedKeyCount() > 0
            if (!ratchet.droppedExpiredSkippedOnLoad() && !unstampedLegacy) return SweepOutcome.UNCHANGED
            // Re-check right before the write: the session may have ended while this
            // contact was being decoded. The write is a compare-and-swap against the
            // bytes the pruned state was derived from (a second manager over the same
            // vault — a transport restart — is not serialized by this lock).
            if (!shouldContinue()) return SweepOutcome.STOPPED
            return try {
                if (persistIfUnchanged(contactId, channel, ratchet, sha256(blob)) != null) SweepOutcome.REWRITTEN
                else SweepOutcome.UNCHANGED
            } catch (_: Exception) {
                SweepOutcome.FAILED
            }
        } finally {
            live?.wipe()
            blob.secureWipe()
        }
    }

    /** Rules 4 + 5 for a persisting single op: drop every uncommitted advance of this ratchet. */
    private fun discardForPersistLocked(contactId: String, channel: String, why: String, hooks: MutableList<() -> Unit>) {
        val key = pendingKey(contactId, channel)
        val n = pendingLineage[key]?.size ?: 0
        if (n == 0) return
        platformLogWarn(LOG_TAG, "ratchet: $n uncommitted advance(s) discarded by a $why — re-delivery follows")
        discardFromLocked(key, 0, hooks)
    }

    /** What the STORED state of a v3 contact is, read without decoding it. */
    internal enum class StateKind { RAT2, OTHER, CORRUPT, UNKNOWN }

    /**
     * RAT2 or not, from the format byte of the stored state (version 4 is written only for
     * a state with the RAT2 fields). [StateKind.CORRUPT] when a state is PRESENT but not
     * decodable at the storage layer: the caller must hand the blobs to the decrypt path,
     * whose no-fresh-init load proves it corrupt and latches the contact lost (left
     * unacknowledged instead, they would come back forever). [StateKind.UNKNOWN] when there
     * is no state or the read failed otherwise: the caller must then neither open nor refuse
     * a ratchet blob. Read only; never throws; the loaded copy is wiped.
     */
    fun storedStateKind(contactId: String, channel: String): StateKind {
        val blob = try {
            store.load(contactId, channel)
        } catch (e: RatchetStoreUndecodableException) {
            e.raw.secureWipe()
            return StateKind.CORRUPT
        } catch (_: Exception) {
            null
        } ?: return StateKind.UNKNOWN
        return try {
            if (blob.isNotEmpty() && blob[0] == DoubleRatchet.SER_VERSION_RAT2) StateKind.RAT2 else StateKind.OTHER
        } finally {
            blob.secureWipe()
        }
    }

    /**
     * The RAT2 flags of the STORED state (rule 6: an uncommitted advance is not seen), plus
     * whether this side should open a fresh pairing with a key message (see
     * [DoubleRatchet.rat2OpeningKeyDue]). Null when there is no RAT2 state or it cannot be
     * read. Read only; the transient state and the loaded copy are wiped.
     */
    fun rat2Status(contactId: String, channel: String): Pair<Rat2Status, Boolean>? = lock.withLock {
        val blob = try { store.load(contactId, channel) } catch (_: Exception) { null } ?: return@withLock null
        var live: DoubleRatchet? = null
        try {
            // Cheap exit for every other state: no decode at all.
            if (blob.isEmpty() || blob[0] != DoubleRatchet.SER_VERSION_RAT2) return@withLock null
            val ratchet = DoubleRatchet.deserialize(blob, nowMs = { clockMs() })
            live = ratchet
            ratchet.rat2Status()?.let { it to ratchet.rat2OpeningKeyDue() }
        } catch (_: Exception) {
            null
        } finally {
            live?.wipe()
            blob.secureWipe()
        }
    }

    /**
     * The hello an upgraded, not yet marked state keeps (build spec 13.4 a), or null: when
     * the state is marked, has none, is not RAT2, or cannot be read. The same bytes are
     * POSTed again at every later session until the peer's first RAT2 message marks the
     * state; nothing new is sealed for them, so no chain key is used up. Read only.
     */
    fun storedUnmarkedHello(contactId: String, channel: String): ByteArray? = lock.withLock {
        val blob = try { store.load(contactId, channel) } catch (_: Exception) { null } ?: return@withLock null
        var live: DoubleRatchet? = null
        try {
            if (blob.isEmpty() || blob[0] != DoubleRatchet.SER_VERSION_RAT2) return@withLock null
            val ratchet = DoubleRatchet.deserialize(blob, nowMs = { clockMs() })
            live = ratchet
            val status = ratchet.rat2Status() ?: return@withLock null
            if (!status.unmarked) null else ratchet.rat2Hello()
        } catch (_: Exception) {
            null
        } finally {
            live?.wipe()
            blob.secureWipe()
        }
    }

    /**
     * Drops the kept hello of a state that is now MARKED (the peer has answered on RAT2),
     * and saves. Nothing is done for an unmarked state, and nothing while a screen holds an
     * uncommitted advance of this ratchet (the next drain tries again). True when the
     * state holds no hello afterwards. Never throws.
     */
    fun dropHelloOfMarkedState(contactId: String, channel: String): Boolean = try {
        lock.withLock {
            if (pendingLineage[pendingKey(contactId, channel)] != null) return@withLock false
            val loaded = loadExistingOrThrow(contactId, channel)
            val ratchet = loaded.ratchet
            try {
                val status = ratchet.rat2Status() ?: return@withLock false
                if (status.unmarked) return@withLock false
                if (!status.hasStoredHello) return@withLock true
                ratchet.clearRat2Hello()
                // A lost race leaves the hello for the next drain to drop.
                persistIfUnchanged(contactId, channel, ratchet, loaded.storeFingerprint) != null
            } finally {
                ratchet.wipe()
            }
        }
    } catch (_: Exception) {
        false
    }

    /**
     * Seals one RAT2 message of [messageClass] for a v3 contact whose stored state is RAT2,
     * and persists the advance. [text] is the envelope for ANNOUNCE / CONTENT (padded here
     * with [Rat2Padding]); ignored for KEY, whose payload is [Rat2Padding.keyFill].
     *
     * [keepUncommittedAdvance]: true for a message the app sends on its own (a key message, a
     * second announce): when a conversation screen holds an uncommitted advance, nothing is
     * sealed ([Rat2SendOutcome.HeldByUncommittedAdvance]) instead of discarding that advance
     * (rule 4); the caller tries again after the commit. A user's send keeps rule 4.
     *
     * Never initialises a state: an absent or unreadable one throws
     * [RatchetStateUnavailableException].
     */
    fun tryEncryptRat2(
        contactId: String, channel: String, messageClass: Rat2MessageClass, text: String?,
        keepUncommittedAdvance: Boolean = false,
    ): Rat2SendOutcome {
        val hooks = mutableListOf<() -> Unit>()
        try {
            return lock.withLock {
                val key = pendingKey(contactId, channel)
                expirePendingLocked(key, hooks)
                if (keepUncommittedAdvance && pendingLineage[key] != null) return@withLock Rat2SendOutcome.HeldByUncommittedAdvance
                discardForPersistLocked(contactId, channel, "send", hooks)   // rule 4
                val loaded = loadExistingOrThrow(contactId, channel)
                val ratchet = loaded.ratchet
                var payload: ByteArray? = null
                try {
                    val status = ratchet.rat2Status() ?: return@withLock Rat2SendOutcome.NotRat2
                    // The next header carries a kemCt exactly when this side's KEM half of the
                    // current chain is done (the state keeps the ciphertext for that chain).
                    val headerBytes = Rat2Padding.headerBytesFor(status)
                    payload = Rat2Padding.payloadFor(messageClass, text, headerBytes)
                        ?: return@withLock if (messageClass == Rat2MessageClass.KEY) Rat2SendOutcome.Failed else Rat2SendOutcome.TooLarge
                    when (val r = ratchet.encryptRat2(messageClass, payload)) {
                        is Rat2EncryptResult.Sealed -> {
                            val wire = r.message.encodeWire()
                            // A padded message must land exactly on its bucket; a header of an
                            // unexpected size would show the length. Not persisted then.
                            if (r.message.header.encodedSize() != headerBytes) {
                                platformLogError(LOG_TAG, "ratchet: RAT2 header size differs from the padding's — not sent")
                                return@withLock Rat2SendOutcome.Failed
                            }
                            // Persist BEFORE the caller posts, and only over the exact state this
                            // seal was made from: if another manager moved it meanwhile, this
                            // wire used a message key that state may use again, so it is never
                            // handed out (the send fails visibly; a retry seals afresh).
                            if (persistIfUnchanged(contactId, channel, ratchet, loaded.storeFingerprint) == null) {
                                platformLogWarn(LOG_TAG, "ratchet: the stored state moved during a send — nothing sent")
                                return@withLock Rat2SendOutcome.Failed
                            }
                            Rat2SendOutcome.Sealed(wire, status.sendChainContentReady)
                        }
                        is Rat2EncryptResult.Refused -> when (r.reason) {
                            Rat2SendRefusal.NOT_CONTENT_READY -> Rat2SendOutcome.NotContentReady
                            Rat2SendRefusal.NO_SENDING_CHAIN -> Rat2SendOutcome.NoSendingChain
                            Rat2SendRefusal.NOT_RAT2_STATE -> Rat2SendOutcome.NotRat2
                            else -> Rat2SendOutcome.Failed
                        }
                    }
                } finally {
                    payload?.secureWipe()
                    // After the persist above, never before.
                    ratchet.wipe()
                }
            }
        } finally {
            runHooks(hooks)
        }
    }

    /** What one [decryptBatch] did to the skipped-key cache, and which wires it deferred. */
    class DecryptBatchReport {
        var skippedBefore: Int = 0
        var skippedAfter: Int = 0
        /** Deferred wire indices and why. */
        val deferred: MutableMap<Int, DoubleRatchet.SkipDamage> = linkedMapOf()
        /** Per DECRYPTED wire index: was it opened from a cached skipped key (out of
         *  order / withheld), and the receiving-step ordinal right after it. */
        val decrypted: MutableMap<Int, WireOrigin> = mutableMapOf()
        /**
         * Retrieve-ack: wire indices this drain did NOT process — the tail after the
         * consecutive-failure cutoff, a blob refused only because the per-drain work
         * budget ran out (a fresh drain's budget may well open it), and every wire of
         * a persisting drain that met an uncommitted advance (rule 3). The caller must
         * NOT ack these: the relay hands them back on the next drain. Every other
         * null result (tamper, replay/duplicate, malformed) WAS processed and is acked.
         */
        val notProcessed: MutableSet<Int> = mutableSetOf()
        /** Retrieve-ack: the advance a `persist = false` drain left uncommitted, or
         *  null when it advanced nothing (or ran in persist mode). */
        var pendingTicket: PendingTicket? = null
        /** Retrieve-ack: the uncommitted head a `persist = false` drain built ON (same
         *  drain group), or null when it decrypted from the store. Its rejections are
         *  only final once that base is committed. */
        var baseTicket: PendingTicket? = null
        /** RAT2: the class of every wire that authenticated (also KEY and not-content-ready
         *  ones, whose result is null). */
        val rat2Class: MutableMap<Int, Rat2MessageClass> = mutableMapOf()
        /** RAT2: wires that opened on a chain that is not content-ready (an ANNOUNCE there
         *  is provisional; CONTENT there was dropped by the core). */
        val rat2NotReadyChain: MutableSet<Int> = mutableSetOf()
        /** RAT2: why each refused wire was refused. */
        val rat2Refusals: MutableMap<Int, Rat2Refusal> = mutableMapOf()
    }

    /** Where a decrypted wire sat in the peer's chain history. */
    class WireOrigin(val fromSkippedKey: Boolean, val receivingStep: Int)

    /**
     * Reliability/DoS: decrypt a whole drain of wire blobs against
     * ONE loaded ratchet — loaded once, persisted once. The per-blob [decrypt]
     * reloaded the entire ratchet from SQLCipher (`getMeta` read + `deserialize`)
     * for EVERY blob before the AEAD even rejected a forgery, so a malicious relay
     * could stuff up to `MAX_BLOBS_PER_POLL` ratchet-tagged junk blobs per ~1 Hz
     * poll and amplify DB/CPU/battery. This removes that per-blob reload.
     *
     * Isolation is preserved: [DoubleRatchet.decrypt] mutates ratchet state (skip
     * keys / DH-ratchet) BEFORE it verifies the tag, so a forged blob would poison
     * the shared in-memory ratchet for later REAL blobs. We keep a serialized
     * snapshot of the last-good state, roll back to it on ANY failure, and
     * re-checkpoint only after a genuine decrypt — so a forgery advances nothing
     * (matching the old per-blob discard-on-failure). Returns one entry per wire in
     * order; null = dropped (tamper / replay / malformed / too short / past the
     * cutoff below).
     *
     * The drain is BUDGETED. Two independent
     * bounds, both of which honest traffic is structurally incapable of hitting:
     *
     *  - a [RatchetWorkBudget] shared by every blob in this batch (and carried across
     *    the rollbacks), charging DH steps and skipped-key derivations and REFUNDING
     *    every attempt that authenticated. `MAX_SKIP` bounds one decrypt; nothing
     *    bounded the sum, and the rollback made each of up to `MAX_BLOBS_PER_POLL`
     *    forged blobs repeat the full ~1026 HMAC + 3 X25519 price.
     *  - [MAX_CONSECUTIVE_FAILURES_PER_BATCH] consecutive rejections end the batch.
     *
     * WHY ENDING THE BATCH IS SAFE. (Retrieve-ack, 2026-11-03: the tail past the cutoff
     * is now reported in [DecryptBatchReport.notProcessed], is NOT acked, and comes back
     * on the next drain — so it is no longer lost at all. The original reasoning, kept
     * for the pre-lease relay:) The wires in a drain all come from ONE inbox and
     * are already gone from the relay, so "stop early" can only lose blobs that were
     * (a) the attacker's own junk, or (b) real blobs behind a genuine chain desync —
     * and a desync is not something a later blob in the same drain repairs (the
     * rollback restores the same state before each one, so every subsequent blob
     * meets identical conditions). The one actor who could exploit the cutoff to
     * destroy honest messages is a hostile relay ordering junk in front of them, and
     * a hostile relay can simply not deliver them instead — no new capability. Real
     * messages never fail, so a legitimate backlog never advances the counter at all.
     *
     * The SAME argument, and the same residual, cover the work budget: injecting the
     * 8 distinct new-ratchet-key forgeries it takes to exhaust the DH ceiling requires
     * a write capability for this inbox, i.e. the peer or the relay — and either can
     * already withhold the message it would go on to starve. In exchange, an honest
     * drain is untouched (a real drain holds AT MOST ONE receiving DH step: the peer's
     * ratchet key only changes when the peer receives from us, and ours only changes
     * when we decrypt a new peer key, so while we are not draining the peer can
     * ratchet exactly once).
     */
    fun decryptBatch(
        contactId: String, channel: String, wires: List<ByteArray>,
        // DEFER (never decrypt) a wire whose decrypt would destroy or refuse
        // something the receive path still needs — see
        // [DoubleRatchet.wouldDamageSkippedKeys]. Its index lands in
        // [DecryptBatchReport.deferred] and its result is null. Off by default.
        deferDamaging: Boolean = false,
        // Optional out-parameter (skipped-key counts before/after + deferrals).
        report: DecryptBatchReport? = null,
        // Only wires up to this size are ever deferred; a larger one
        // goes through the ordinary decrypt-or-reject, so junk cannot bloat the store.
        maxDeferrableWireBytes: Int = Int.MAX_VALUE,
        // Retrieve-ack: false = keep the advance UNCOMMITTED in RAM (a
        // [PendingTicket] in [report], persisted only by [commitPending]) — the
        // conversation-screen mode. [drainGroup] (required then) is the drain-group
        // identity of rules 1/2. True = today's behaviour, persisted before return.
        persist: Boolean = true,
        drainGroup: Any? = null,
        // The once-per-contact-per-drain large-gap allowance (build spec 13.4 rule 4).
        largeGap: LargeGapAllowance? = null,
    ): List<ByteArray?> {
        require(persist || drainGroup != null) { "an uncommitted drain needs a drain group" }
        val hooks = mutableListOf<() -> Unit>()
        try {
            return lock.withLock {
                decryptBatchLocked(
                    contactId, channel, wires, deferDamaging, report, maxDeferrableWireBytes, persist, drainGroup, hooks, largeGap,
                )
            }
        } finally {
            runHooks(hooks)
        }
    }

    private fun decryptBatchLocked(
        contactId: String, channel: String, wires: List<ByteArray>,
        deferDamaging: Boolean, report: DecryptBatchReport?,
        maxDeferrableWireBytes: Int, persist: Boolean, drainGroup: Any?,
        hooks: MutableList<() -> Unit>, largeGap: LargeGapAllowance?,
    ): List<ByteArray?> {
        val key = pendingKey(contactId, channel)
        expirePendingLocked(key, hooks)                                   // rule 5
        pendingLineage[key]?.let { lineage ->
            if (persist) {
                // Rule 3: never build on (or overwrite) an advance a screen has not
                // shown yet. Nothing is loaded, nothing is spent, nothing is written.
                if (wires.isNotEmpty()) {
                    platformLogWarn(LOG_TAG, "ratchet: ${wires.size} blob(s) left for the next drain (a conversation screen holds an uncommitted advance)")
                }
                report?.notProcessed?.addAll(wires.indices)
                return List(wires.size) { null }
            }
            // Rule 2 (another drain group), and a defensive bound on rule 1.
            if (lineage.last().drainGroup !== drainGroup || lineage.size >= MAX_PENDING_LINEAGE) {
                platformLogWarn(LOG_TAG, "ratchet: ${lineage.size} stale uncommitted advance(s) discarded by a newer screen poll — re-delivery follows")
                discardFromLocked(key, 0, hooks)
            }
        }
        val base = if (persist) null else pendingLineage[key]?.last()
        report?.baseTicket = base
        val budget = workBudgetFactory()
        val baseSnapshot = base?.snapshot
        // Loaded from the store (not built on a screen's head): the fingerprint of the exact
        // stored bytes this drain starts from, the compare-and-swap reference of its write.
        val loaded = if (baseSnapshot != null) null else loadExistingOrThrow(contactId, channel)
        val ratchet = (loaded?.ratchet ?: DoubleRatchet.deserialize(baseSnapshot!!, nowMs = { clockMs() }))
            .also { it.workBudget = budget }
        if (!ratchet.isRat2()) {
            // The caller split this drain for a RAT2 state. Only possible if the stored
            // state is not one (it changed between the caller's probe and this load); leave
            // everything for the next drain, which probes again.
            ratchet.wipe()
            if (wires.isNotEmpty()) platformLogWarn(LOG_TAG, "ratchet: ${wires.size} blob(s) left for the next drain (state kind changed)")
            report?.notProcessed?.addAll(wires.indices)
            return List(wires.size) { null }
        }
        // The compare-and-swap reference for a new advance: inherited along a chain,
        // else the store blob as the load read it (after any prune persist). Taken from
        // the load itself, never from a second read, which could already see another
        // manager's write and so let a later commit roll that write back.
        val storeFp: ByteArray? = base?.storeFingerprint?.copyOf() ?: loaded?.storeFingerprint
        report?.skippedBefore = ratchet.skippedKeyCount()
        // A RAT2 decrypt is all-or-nothing in the core (working copy), so it needs no
        // rollback snapshot.
        var advanced = false
        val results = ArrayList<ByteArray?>(wires.size)
        try {
            advanced = decryptRat2Wires(ratchet, wires, results, report, budget, deferDamaging, maxDeferrableWireBytes, largeGap)
            if (advanced) {
                if (persist) {
                    // Persist BEFORE the caller acks, and only over the state this drain
                    // loaded. A lost race throws: nothing is acked, the blobs come back
                    // and open against the newer state.
                    val fp = storeFp ?: throw RatchetStateMovedException()
                    if (persistIfUnchanged(contactId, channel, ratchet, fp) == null) {
                        platformLogWarn(LOG_TAG, "ratchet: the stored state moved during a drain — ${wires.size} blob(s) left for the next drain")
                        throw RatchetStateMovedException()
                    }
                } else {
                    // Retrieve-ack: the advance stays in RAM until [commitPending].
                    val ticket = PendingTicket(contactId, channel, drainGroup!!, ratchet.serialize(), clockMs(), storeFp)
                    pendingLineage.getOrPut(key) { mutableListOf() }.add(ticket)
                    report?.pendingTicket = ticket
                }
            }
            report?.skippedAfter = ratchet.skippedKeyCount()
        } catch (e: Throwable) {
            // K-06: the advance could not be saved (a vault closed by the lock, for one). The
            // caller gets no plaintext, so what this drain already opened is zeroed here.
            results.forEach { it?.secureWipe() }
            throw e
        } finally {
            // Zero the live ratchet. The `finally` runs strictly AFTER
            // `if (advanced) persist(...)` — wiping before that would persist all-zero
            // keys. The decrypted plaintexts in `results` are independent arrays.
            ratchet.wipe()
        }
        return results
    }

    /**
     * The RAT2 loop of [decryptBatchLocked]; fills [results] (one entry per wire) and
     * returns whether the state moved. Per wire:
     *  - not a RAT2 wire ⇒ null (acknowledged, like any malformed blob);
     *  - would destroy keys the text inbox still needs (control inbox only) ⇒ deferred;
     *  - Opened ⇒ ANNOUNCE / CONTENT give their padded payload, KEY gives null; the class
     *    and a not-content-ready chain are recorded in [report];
     *  - NotContentReady ⇒ null, recorded as authenticated (acknowledged; the core used the key);
     *  - Refused for [Rat2Refusal.WORK_BUDGET], [Rat2Refusal.PLATFORM_FAILURE] or
     *    [Rat2Refusal.LARGE_GAP_NOT_ALLOWED] ⇒ not processed (left for the next drain);
     *    any other refusal ⇒ null (acknowledged and dropped).
     * The core never changes the state on a refusal, so there is nothing to roll back. The
     * consecutive-failure cutoff and the work budget work as in the RAT1 loop.
     */
    private fun decryptRat2Wires(
        ratchet: DoubleRatchet, wires: List<ByteArray>, results: MutableList<ByteArray?>,
        report: DecryptBatchReport?, budget: RatchetWorkBudget,
        deferDamaging: Boolean, maxDeferrableWireBytes: Int, largeGap: LargeGapAllowance?,
    ): Boolean {
        var advanced = false
        var consecutiveFailures = 0
        var cutoff = false
        for (wire in wires) {
            val index = results.size
            if (cutoff) { report?.notProcessed?.add(index); results.add(null); continue }
            val m = Rat2Message.decodeWire(wire)
            if (m == null) { results.add(null); continue }   // malformed: neutral for the cutoff
            if (deferDamaging && wire.size <= maxDeferrableWireBytes) {
                val damage = ratchet.wouldDamageSkippedKeysRat2(m.header)
                if (damage != DoubleRatchet.SkipDamage.NONE) {
                    report?.deferred?.put(index, damage)
                    results.add(null)
                    continue
                }
            }
            val fromSkipped = ratchet.hasSkippedKeyForRat2(m.header)
            // The allowance is spent only on a wire that takes the large-gap path, and then
            // whatever the outcome (a forged header there costs the drain its allowance,
            // which is the bound; the blob after it waits for the next drain).
            val allowLarge = largeGap != null && !largeGap.spent && ratchet.needsLargeGap(m.header)
            if (allowLarge) largeGap.spent = true
            budget.beginAttempt()
            when (val r = ratchet.decryptRat2(m, allowLargeGap = allowLarge)) {
                is Rat2DecryptResult.Opened -> {
                    budget.refundAttempt()
                    consecutiveFailures = 0
                    advanced = true
                    report?.decrypted?.put(index, WireOrigin(r.fromSkippedKey || fromSkipped, ratchet.receivingStepCount()))
                    report?.rat2Class?.put(index, r.messageClass)
                    if (!r.chainContentReady) report?.rat2NotReadyChain?.add(index)
                    if (r.messageClass == Rat2MessageClass.KEY) {
                        r.payload.secureWipe()
                        results.add(null)
                    } else {
                        results.add(r.payload)
                    }
                }
                Rat2DecryptResult.NotContentReady -> {
                    budget.refundAttempt()
                    consecutiveFailures = 0
                    advanced = true
                    report?.decrypted?.put(index, WireOrigin(fromSkipped, ratchet.receivingStepCount()))
                    report?.rat2Class?.put(index, Rat2MessageClass.CONTENT)
                    report?.rat2NotReadyChain?.add(index)
                    results.add(null)
                }
                is Rat2DecryptResult.Refused -> {
                    report?.rat2Refusals?.put(index, r.reason)
                    results.add(null)
                    // Never acknowledged (left for the next drain): see [rat2RefusalKeepsTheBlob].
                    if (rat2RefusalKeepsTheBlob(r.reason)) report?.notProcessed?.add(index)
                    // A large-gap refusal is decided from the header with no crypto: neutral for the cutoff.
                    if (r.reason != Rat2Refusal.LARGE_GAP_NOT_ALLOWED) consecutiveFailures += 1
                    if (consecutiveFailures >= MAX_CONSECUTIVE_FAILURES_PER_BATCH) {
                        cutoff = true
                        platformLogWarn(
                            LOG_TAG,
                            "ratchet drain cutoff after $consecutiveFailures consecutive failures " +
                                "(${results.size} of ${wires.size} blobs processed; budget spent: " +
                                "${budget.spentDhSteps()} DH, ${budget.spentChainDerivations()} derivations)",
                        )
                    }
                }
            }
        }
        return advanced
    }

    /**
     * The no-fresh-init load (v3). Every outcome is either a usable state or a
     * typed throw that WROTE NOTHING:
     *  - absent, or the read itself threw (an iOS read error answers like absent) ⇒
     *    [RatchetStateUnavailableException]: fail this operation, retry on the next.
     *    A single miss is never latched — an absent blob is not proof of anything.
     *  - present but not deserialisable ⇒ re-read; only when [CORRUPT_PROOF_READS]
     *    reads return the SAME bytes, none of which deserialises, is the state proven
     *    corrupt: [onStateLost] runs and [RatchetStateLostException] is thrown. A read
     *    that fails, differs or comes back absent in between ⇒ unavailable (retry).
     *  - deserialisable ⇒ returned with the SHA-256 of the stored bytes it came from (the
     *    compare-and-swap reference of the caller's write), after the expired-skipped-key
     *    write-back (itself a compare-and-swap; when it wrote, the reference is the
     *    written state).
     * Every loaded copy is wiped.
     */
    private fun loadExistingOrThrow(contactId: String, channel: String): LoadedState {
        // One read: the blob (decodable = true), or the raw stored bytes of a value that
        // is present but not decodable at the storage layer (decodable = false). Absent
        // or a read that threw ⇒ unavailable, never proof.
        class Read(val bytes: ByteArray, val decodable: Boolean)
        fun read(): Read {
            val b = try {
                store.load(contactId, channel)
            } catch (e: RatchetStoreUndecodableException) {
                return Read(e.raw, decodable = false)
            } catch (e: Exception) {
                throw RatchetStateUnavailableException("ratchet state unreadable: ${e::class.simpleName}")
            } ?: throw RatchetStateUnavailableException("no ratchet state")
            return Read(b, decodable = true)
        }
        val first = read()
        try {
            val readFp = if (first.decodable) sha256(first.bytes) else null
            val loaded = if (readFp == null) null else try {
                DoubleRatchet.deserialize(first.bytes, nowMs = { clockMs() })
            } catch (_: Exception) {
                null
            }
            if (loaded != null && readFp != null) {
                var fp: ByteArray = readFp
                if (loaded.droppedExpiredSkippedOnLoad()) {
                    // Best effort; a lost race keeps the read reference, so the caller's own
                    // write then loses too and nothing is rolled back.
                    try { persistIfUnchanged(contactId, channel, loaded, readFp)?.let { fp = it } } catch (_: Exception) {}
                }
                return LoadedState(loaded, fp)
            }
            // Present and undecodable — at the storage layer (not base64) or as a
            // ratchet blob. Proven only when every re-read returns the SAME kind of
            // failure on the SAME bytes.
            repeat(CORRUPT_PROOF_READS - 1) {
                val again = try { read() } catch (_: RatchetStateUnavailableException) {
                    throw RatchetStateUnavailableException("ratchet state read not stable")
                }
                try {
                    if (again.decodable != first.decodable || !again.bytes.contentEquals(first.bytes)) {
                        throw RatchetStateUnavailableException("ratchet state read not stable")
                    }
                } finally {
                    again.bytes.secureWipe()
                }
            }
            // Counts only — no identifier.
            platformLogError(LOG_TAG, "ratchet state proven corrupt ($channel) — secure channel lost, no re-init")
            onStateLost(contactId, channel)
            throw RatchetStateLostException()
        } finally {
            first.bytes.secureWipe()
        }
    }

    /** A state loaded from the store, with the SHA-256 of the stored bytes it stands for. */
    private class LoadedState(val ratchet: DoubleRatchet, val storeFingerprint: ByteArray)

    /**
     * Writes [ratchet] only if the store still holds the state whose SHA-256 is [expected]
     * (one atomic step, [RatchetStore.saveIfUnchanged]). Answers the fingerprint of what it
     * wrote, or null when the stored state moved (nothing written). A failed write throws.
     */
    private fun persistIfUnchanged(contactId: String, channel: String, ratchet: DoubleRatchet, expected: ByteArray): ByteArray? {
        val blob = ratchet.serialize()
        try {
            return if (store.saveIfUnchanged(contactId, channel, expected, blob)) sha256(blob) else null
        } finally {
            blob.secureWipe()
        }
    }

    internal companion object {

        /**
         * Upgrade in place (build spec 3.4 rule 1, 13.4 a): turns the stored v3 state of
         * [contactId] into an upgraded, unmarked RAT2 state, seals ONE empty hello on its
         * current sending chain and keeps the hello's wire bytes inside the state. The
         * caller runs this inside the vault transaction that also writes the rest of the
         * contact's upgrade, so the state, the chain advance and the hello land together
         * or not at all. Nothing is posted here.
         *
         * Idempotent: an already-RAT2 state answers [UpgradeOutcome.ALREADY] and is not
         * touched. Every transient copy of key material is wiped before returning.
         */
        fun upgradeStoredState(store: RatchetStore, contactId: String, channel: String, nowMs: () -> Long): UpgradeOutcome {
            val blob = try {
                store.load(contactId, channel)
            } catch (e: RatchetStoreUndecodableException) {
                e.raw.secureWipe()
                return UpgradeOutcome.CORRUPT
            } catch (_: Exception) {
                return UpgradeOutcome.RETRY
            } ?: return UpgradeOutcome.ABSENT
            var ratchet: DoubleRatchet? = null
            var payload: ByteArray? = null
            try {
                if (blob.isNotEmpty() && blob[0] == DoubleRatchet.SER_VERSION_RAT2) return UpgradeOutcome.ALREADY
                val r = try { DoubleRatchet.deserialize(blob, nowMs = nowMs) } catch (_: Exception) { return UpgradeOutcome.CORRUPT }
                ratchet = r
                if (r.upgradeToRat2() !== Rat2BirthResult.Done) return UpgradeOutcome.RETRY
                val status = r.rat2Status() ?: return UpgradeOutcome.RETRY
                val headerBytes = Rat2Padding.headerBytesFor(status)
                payload = Rat2Padding.keyFill(headerBytes) ?: return UpgradeOutcome.RETRY
                val sealed = r.encryptRat2(Rat2MessageClass.KEY, payload) as? Rat2EncryptResult.Sealed
                    ?: return UpgradeOutcome.RETRY
                // The hello must land exactly on its padding bucket, as every RAT2 message does.
                if (sealed.message.header.encodedSize() != headerBytes) return UpgradeOutcome.RETRY
                val wire = sealed.message.encodeWire()
                if (!r.storeRat2Hello(wire)) return UpgradeOutcome.RETRY
                val out = r.serialize()
                try { store.save(contactId, channel, out) } finally { out.secureWipe() }
                return UpgradeOutcome.UPGRADED
            } finally {
                payload?.secureWipe()
                ratchet?.wipe()
                blob.secureWipe()
            }
        }

        /**
         * Consecutive rejected blobs that end a drain.
         *
         * A real message NEVER lands here — it authenticates — so an honest backlog of
         * any size (a week offline, hundreds of messages, a direction change in the
         * middle) leaves this counter at 0 for the whole batch. It is reset by every
         * successful decrypt, so junk interleaved with real traffic only ends the drain
         * once 8 rejections arrive back to back.
         *
         * 8 is chosen above the plausible honest run of rejections: a duplicate blob
         * from an idempotent send-retry, or a couple of blobs the peer sent from a chain
         * we have already ratcheted past. Beyond that the state is a desync, and the
         * remaining blobs of the SAME drain cannot repair it — the rollback restores the
         * identical state before each one, so they all meet identical conditions.
         */
        const val MAX_CONSECUTIVE_FAILURES_PER_BATCH = 8

        /**
         * How many reads of a stored v3 state must return the SAME undecodable bytes
         * before it counts as proven corrupt ([RatchetStateLostException]). One read is
         * never enough (§3.5: never latch on a single miss); a byte-identical repeat
         * rules out a torn or in-flight read inside this operation.
         */
        const val CORRUPT_PROOF_READS = 3

        /**
         * Retrieve-ack rule 5: how long an UNCOMMITTED advance may live before the
         * next touch of that ratchet discards it. A screen commits right after it
         * renders (milliseconds), so only an abandoned poll ever ages out. Must stay
         * well under the relay's lease (`RETRIEVE_LEASE_SECONDS`, 60 s on dev): the
         * blobs of an abandoned drain are re-delivered when the lease ends, and by
         * then the advance that consumed their keys must be gone, or they would be
         * rejected as duplicates — the very loss this mode exists to prevent.
         */
        const val PENDING_ADVANCE_MAX_AGE_MS = 15_000L

        /** Retrieve-ack rule 1 bound: one screen poll chains the drains of ONE drain group
         *  per contact (3.0: the text inbox only; 2.0 also chained the group inbox), so a
         *  longer lineage is a bug — discard it. */
        const val MAX_PENDING_LINEAGE = 8
    }
}
