package com.vg.run

import kotlin.concurrent.Volatile
import kotlin.time.TimeSource
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** The log tag of every line this file writes. */
private const val LOG_TAG = "MessageManager"

// ---------------------------------------------------------------------------
// MessageManager — relay client for sending and receiving encrypted messages.
//
// Talks to the capability-based relay (docs/RELAY_SPEC.md). Wire protocol:
//
//   POST   /inbox                              — mint a new inbox. Body is
//                                                ignored; requires X-PoW-*
//                                                headers. Returns
//                                                {inboxId, readCapability,
//                                                 writeCapability, expiresAt}.
//   POST   /inbox/{id}                         — append a blob.
//                                                Requires X-Write-Capability.
//   GET    /inbox/{id}?lease=1                 — drain unexpired blobs.
//                                                Requires X-Read-Capability.
//                                                Non-destructive — the inbox
//                                                survives across drains. LEASES
//                                                the blobs (+ ids + token);
//                                                nothing is deleted until
//   POST   /ack                                — retrieve-ack: delete the
//                                                processed ids, release the
//                                                rest (read caps in the body).
//                                                The bare GET (no query) still
//                                                deletes at fetch — never used.
//   GET    /inbox/{id}/peek                    — pending count, non-destructive.
//                                                Requires X-Read-Capability.
//   DELETE /inbox/{id}                         — explicit delete.
//                                                Requires X-Read-Capability.
//   PUT    /inbox/{id}/read-capability         — rotate read cap.
//                                                Auth: X-Read-Capability,
//                                                new value: X-New-Read-Capability.
//   PUT    /inbox/{id}/write-capability        — rotate write cap.
//                                                Auth: X-Read-Capability,
//                                                new value: X-New-Write-Capability.
//
// Rejection policy (relay): 404 with {"error":"request rejected"} for any
// auth failure — nonexistent inbox, wrong cap, or locked-out cap all look
// identical. 429 {"error":"rate limited"} when the relay is overloaded.
// Clients can NOT distinguish "I'm locked out" from "inbox is gone" from
// the wire — back off uniformly on any 404.
//
// PoW: only POST /inbox requires proof of work, via a two-request handshake
// (400 challenge → X-PoW-Token + X-PoW-Counter on retry). See PowSolver.kt
// and mintInbox below.
//
// The app-layer encryption lives on top of this transport: the Double Ratchet
// carries text; the static AES-256-GCM envelope (shared-secret-derived key +
// AEAD context, power-of-two padding, monotonic anti-replay counter + epoch) is
// the legacy / pre-ratchet fallback.
// ---------------------------------------------------------------------------

/**
 * Envelope for a received message with an optional sender timestamp.
 * Old messages sent before the timestamp feature will have timestamp = 0.
 *
 * Group fields (all null for a 1:1 message) ride INSIDE the AES-GCM envelope,
 * so the relay learns no group CONTENT — though the fan-out pattern itself is
 * still group-shaped to the relay (see GroupManager):
 *   [groupId]        — which group the message belongs to.
 *   [membershipHash] — the sender's view of (epoch + member set); a mismatch
 *                      with our own view means the sender has a different
 *                      member list (message-splitting / partition detection).
 *   [controlKind]/[controlBody] — group control messages (invite/join/
 *                      roster/leave); applied by GroupManager, never shown.
 */
data class ReceivedMessage(
    val text: String,
    val timestamp: Long,      // millis since epoch, 0 if absent
    val counter: Long = 0,    // sender's per-contact monotonic counter (anti-replay)
    // True when this message's counter skipped ahead of the last accepted
    // one, i.e. one or more earlier messages were dropped (by a hostile
    // relay or lost in transit). Surfaced so the UI can warn the user.
    val sequenceGap: Boolean = false,
    val groupId: String? = null,
    val membershipHash: String? = null,
    val controlKind: String? = null,
    val controlBody: String? = null,
    // The STABLE de-dupe id the conversation UIs key on. It is
    // channel-NAMESPACED at the source (see [receiveDedupeId]) so a ratchet receive id
    // (a local 1,2,3… counter) can't collide with a legacy sender-counter id (also
    // 1,2,3…) on the just-paired path — that collision silently dropped messages when
    // both UIs keyed on "rx-{counter}". Empty only for test / system-notice messages the
    // UI keys by other means.
    val dedupeId: String = "",
    // The identity of the RELAY BLOB this message was decrypted from, stable across a
    // re-delivery of that same blob (RÚN-05). [dedupeId] is NOT: a ratchet receive gets a
    // fresh "dr-<n>" on every decrypt, so a blob an abandoned screen poll decrypted and
    // the relay then handed back would look like a new message. Ratchet: a truncated
    // SHA-256 of the wire bytes; legacy: the channel tag + the sender's sealed counter.
    // Unique per (sender contact, blob) — compare it together with the sender. RAM only,
    // never persisted, never logged, never shown. Empty for control items and test /
    // system messages (an empty key never matches anything).
    val blobKey: String = "",
)

/**
 * Retrieve-ack (2026-11-03): what a conversation SCREEN's poll decrypted — NOT yet
 * persisted, NOT yet acked to the relay. See docs/vault-relay-internals.md
 * "Retrieve-ack".
 *
 * Contract for the screens:
 *  1. Poll on a background dispatcher (blocking I/O): `MessageManager.pollMessagesPending`,
 *     `GroupManager.pollDirectPending`, `GroupManager.pollGroupPending`.
 *  2. Append [messages] to the visible list.
 *  3. THEN call [commit] — off the main thread (it writes the vault: the ratchet
 *     state and the anti-replay baseline). It returns once the state is persisted;
 *     the relay ack it triggers is fire-and-forget and never awaited.
 *  4. Commit BEFORE the next poll of the same conversation starts. A newer poll that
 *     finds an older one still uncommitted treats it as abandoned (rolls it back and
 *     has the relay hand its blobs back), so a late commit costs a duplicate on
 *     screen — never a lost message.
 *  5. If the messages will NOT be shown (the screen went away while the poll was in
 *     flight), call [abandon] — or simply drop the object: an uncommitted drain is
 *     rolled back after 15 s and the relay re-delivers its blobs after its lease.
 * A teardown (lock, background, process death) between poll and commit therefore
 * persists nothing and acks nothing, and the messages come back on the next session.
 *
 * Both [commit] and [abandon] are idempotent, thread-safe, never throw, and the first
 * of the two to run wins. An empty drain has nothing to commit; calling either is
 * still fine.
 */
class PendingDrain<T : Any> internal constructor(
    val messages: List<T>,
    private val parts: List<MessageManager.PendingPart>,
    private val owner: MessageManager?,
    private val onCommitted: (() -> Unit)? = null,
    // Relay groups (v2): a v2 screen drain holds a lease of its own outside [parts];
    // releasing it on abandon hands the blobs back at once instead of after the lease.
    private val onAbandoned: (() -> Unit)? = null,
) {
    private val lock = SyncLock()
    private var settled = false

    /** Nothing in this drain needs a commit (no message, no part). */
    val isEmpty: Boolean get() = messages.isEmpty() && parts.isEmpty()

    /** Persist what this drain decrypted, then (fire-and-forget) ack it. */
    fun commit() {
        if (!settle()) return
        try {
            owner?.commitPendingParts(parts)
            onCommitted?.invoke()
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "retrieve-ack: commit threw: ${e::class.simpleName}")
        }
    }

    /** The messages will never be shown: persist nothing and hand the blobs back. */
    fun abandon() {
        if (!settle()) return
        try { owner?.abandonPendingParts(parts) } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "retrieve-ack: abandon threw: ${e::class.simpleName}")
        }
        try { onAbandoned?.invoke() } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "retrieve-ack: abandon hook threw: ${e::class.simpleName}")
        }
    }

    private fun settle(): Boolean = lock.withLock { if (settled) false else { settled = true; true } }

    internal companion object {
        fun <T : Any> empty(): PendingDrain<T> = PendingDrain(emptyList(), emptyList(), null)
    }
}

/** Retrieve-ack: the process-wide lock behind MessageManager.pendingLock. */
private object PendingPartLock {
    val lock = SyncLock()
}

/**
 * The channel-namespaced stable id both conversation UIs de-dupe on. Ratchet and
 * legacy receive counters are INDEPENDENT sequences that both start at 1, so they must
 * live in different id namespaces or the legacy↔ratchet transition drops messages.
 */
internal fun receiveDedupeId(ratchet: Boolean, counter: Long): String =
    if (ratchet) "dr-$counter" else "rx-$counter"

/**
 * [ReceivedMessage.blobKey] of a RATCHET receive: the first 16 bytes of SHA-256 over the
 * wire bytes, hex. A re-delivered blob is byte-identical, so it gets the same key; the
 * relay cannot mint a second valid wire for one message. RAM only (RÚN-05).
 */
internal fun ratchetBlobKey(wire: ByteArray): String = "w:" + bytesToHex(sha256(wire).copyOfRange(0, 16))

/**
 * Source of the `n` in a ratchet receive's UI id ("dr-{n}", [receiveDedupeId]).
 *
 * PROCESS-wide and RAM-only, deliberately:
 *  - not persisted — the per-contact `dr-rxc` count it replaces was an exact
 *    lifetime message volume readable from an opened vault, and no message is
 *    ever kept on disk for an id to collide with across processes;
 *  - not per [MessageManager] instance — a Tor restart rebuilds the manager while
 *    the conversation screens keep their lists, and a counter restarting at 1 would
 *    hand a NEW message an id already on screen, which the UIs drop as a duplicate.
 * Strictly increasing within the process, so no two ratchet receives ever share an id
 * (also across contacts — the group UIs prefix the sender anyway).
 */
internal object RatchetReceiveIds {
    private val lock = SyncLock()
    private var last = 0L
    fun next(): Long = lock.withLock { last += 1; last }
}

/**
 * Result of [MessageManager.mintInbox]. The reader-side `readCapability` MUST
 * stay private to this device; the `(inboxId, writeCapability)` pair is what
 * the peer needs and is exchanged via the IRL pairing QR.
 *
 * `expiresAt` is informational — the inbox lives indefinitely under sliding
 * TTL as long as at least one authenticated op happens before each idle
 * window elapses (default: 1 year of inactivity → reap).
 */
data class MintedInbox(
    val inboxId: String,
    val readCapability: String,
    val writeCapability: String,
    val expiresAt: Long,
) {
    override fun toString() = "MintedInbox(inboxId=[redacted])"
}

/**
 * The inboxes a pairing needs, minted together by [MessageManager.mintInboxPair]:
 * [main] carries 1:1 text messages, [ctl] carries the control traffic.
 *
 * 3.0 mints no third (group) inbox: the 2.0 fan-out groups that used it are gone, and a
 * relay group delivers on its own group inbox. A stored referral record from an earlier
 * build that still carries a group mint decodes into this pair with that part ignored
 * ([decodeStoredAccept]). The name is unchanged (the Objective-C selector both Swift
 * call sites use).
 */
data class MintedInboxPair(
    val main: MintedInbox,
    val ctl: MintedInbox,
)

/**
 * Outcome of ONE read-capability rotation / reconcile, for a single
 * (contact, direction) inbound inbox.
 *
 * The whole point of the four "did it land?" states is that a rotation crosses a
 * network we do not trust to answer: the PUT's response is a HINT, never the
 * decision. The decision is made by probing `/peek` with each candidate, and the
 * invariant it protects is **the union {record.cap, pending marker} always
 * contains whatever capability the relay currently holds** — so no outcome here
 * can ever leave the user without a usable capability for their own inbox.
 *
 *  - [ROTATED]       — the new cap answered 200; it is now the record's cap and
 *                      the pending marker is gone.
 *  - [NOT_APPLIED]   — the new cap 404'd AND the cap we still hold answered 200,
 *                      i.e. the rotation provably never landed. Marker dropped,
 *                      record untouched.
 *  - [UNKNOWN]       — could not prove either way (429 / transport failure /
 *                      both 404). BOTH caps are kept and nothing is changed; the
 *                      next poll cycle reconciles again.
 *  - [BUSY]          — an unresolved rotation is already pending for this inbox.
 *                      Rotations are never CHAINED (two live candidates would
 *                      break the union invariant).
 *  - [FAILED]        — refused locally, before any network I/O (no inbox row, a
 *                      malformed stored cap/id, or the durable marker could not
 *                      be written). Nothing was sent.
 *  - [NOTHING_TO_DO] — reconcile found no pending marker (the steady state).
 */
enum class CapRotationOutcome {
    ROTATED,
    NOT_APPLIED,
    UNKNOWN,
    BUSY,
    FAILED,
    NOTHING_TO_DO,
}

class MessageManager(
    private val databaseManager: VaultDatabase,
    // Captured at construction, RESOLVED at use ([relayBaseUrl] below): when it is
    // one of the relay's configured addresses (RelayAddressRace, 2026-10-23), every
    // request goes to the session's current winner instead. A URL that is not one
    // of them (every unit test) is used verbatim.
    relayBaseUrl: String = RelayConfig.BASE_URL,
    // NOT the field the class talks through — [httpClient] below wraps this one
    // so the update-nudge observer sees every relay response without a single
    // per-call-site edit. Nothing in this class may use `transport` directly.
    transport: RelayHttp,
    // This build's own version (Android `BuildConfig.VERSION_NAME`, iOS
    // `CFBundleShortVersionString`), INJECTED rather than generated: a generated
    // constant would change on every push and force a full commonMain + K/N
    // relink. Defaulted LAST and to "" so every existing construction site and
    // test double keeps compiling; "" never parses, so a caller that does not
    // supply it can never nudge. RunViewModel / IosAppController pass the real
    // value.
    private val localAppVersion: String = "",
    // The Maximum shield's receiver ([MaximumShield.onAnnouncement]); null (every test
    // double, an unwired build) makes a received "plvl" announcement a silent no-op.
    // Defaulted LAST so every existing construction site keeps compiling.
    private val maximumShield: MaximumShield? = null,
) {
    private val configuredRelayBaseUrl: String = relayBaseUrl

    /** The relay base URL for THIS request: the descriptor race's current winner
     *  when [configuredRelayBaseUrl] is one of the relay's addresses, else that URL. */
    private val relayBaseUrl: String
        get() = RelayEndpoints.resolve(configuredRelayBaseUrl)

    /** Convenience ctor for production code that still holds a PlatformHttpClient. */
    constructor(
        databaseManager: VaultDatabase,
        relayBaseUrl: String = RelayConfig.BASE_URL,
        httpClient: PlatformHttpClient,
        localAppVersion: String = "",
        maximumShield: MaximumShield? = null,
    ) : this(databaseManager, relayBaseUrl, httpClient.asRelayHttp(), localAppVersion, maximumShield = maximumShield)

    /**
     * The relay transport every call in this class goes through: the injected
     * one, wrapped in a PURE OBSERVER for the update-nudge version header.
     *
     * The wrapper forwards each call verbatim — same URL, body, headers and
     * timeout — and returns the delegate's [HttpResult] unchanged; a transport
     * exception propagates identically because the observer only runs on a
     * returned value. It is `private` so it never enters the ObjC/Swift export.
     *
     * The hook has to live HERE rather than on one endpoint: the health probe
     * `GET /`, the warm-circuit probe and the unread prime all race on the same
     * Tor transport with nothing ordering them, so "the first relay response of
     * the session" is endpoint-agnostic by construction.
     */
    private val httpClient: RelayHttp = object : RelayHttp {
        // `X-Proto: 3` (build spec section 6, [RelayProto]): the platform transports add it
        // to every request; this delegate adds it too, so whatever transport is injected
        // (a test double included) sees it on every request this manager makes.
        private fun proto(headers: Map<String, String>): Map<String, String> = RelayProto.withHeader(headers)
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
            observeRelayResponse(transport.post(url, body, contentType, proto(headers), timeoutSeconds))
        // The six-argument form MUST be forwarded explicitly. [RelayHttp]'s
        // default implementation delegates to the five-argument one, so without
        // this override the caller's `suppressLog` would be silently dropped by
        // this wrapper — and DebugLogUploader's own POST (the only caller) would
        // be logged again, re-arming the 1 Hz self-feeding loop the flag exists
        // to kill. Same pure-observer contract as the rest.
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean): HttpResult =
            observeRelayResponse(transport.post(url, body, contentType, proto(headers), timeoutSeconds, suppressLog))
        override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
            observeRelayResponse(transport.put(url, body, contentType, proto(headers), timeoutSeconds))
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
            observeRelayResponse(transport.get(url, proto(headers), timeoutSeconds))
        override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
            observeRelayResponse(transport.delete(url, proto(headers), timeoutSeconds))
        // NEWNYM ABORT forms, forwarded explicitly for the same reason as the
        // suppressLog post above: RelayHttp's defaults would drop the flag, and
        // the probe would silently lose its hard abort (only the epoch check
        // would remain).
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean): HttpResult =
            observeRelayResponse(transport.get(url, proto(headers), timeoutSeconds, cancelOnNewCircuit))
        // First-byte form — forwarded for the same reason (the default would
        // silently drop the budget).
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean, firstByteTimeoutSeconds: Int): HttpResult =
            observeRelayResponse(transport.get(url, proto(headers), timeoutSeconds, cancelOnNewCircuit, firstByteTimeoutSeconds))
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean, cancelOnNewCircuit: Boolean): HttpResult =
            observeRelayResponse(transport.post(url, body, contentType, proto(headers), timeoutSeconds, suppressLog, cancelOnNewCircuit))
        override fun cancelNewCircuitSensitive(): Int = transport.cancelNewCircuitSensitive()
        // SOCKS isolation (RendezvousHedge) — forwarded for the same reason: the
        // defaults would report "cannot isolate" and drop the hedge's credential.
        override val supportsSocksIsolation: Boolean get() = transport.supportsSocksIsolation
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean, firstByteTimeoutSeconds: Int, socksIsolation: String): HttpResult =
            observeRelayResponse(transport.get(url, proto(headers), timeoutSeconds, cancelOnNewCircuit, firstByteTimeoutSeconds, socksIsolation))
    }

    /**
     * The relay transport THIS instance is currently using (Tor-proxied in
     * production, direct HTTP only where the app already uses it in debug/
     * emulator) — i.e. the exact same [httpClient] every call in this class
     * goes through, update-nudge observer included. Exposed so
     * [BugReportSender] (commonMain, standalone — not message-protocol code)
     * can send an anonymous bug report over the SAME live transport the
     * message channel uses, without a second platform-side torProxy/direct
     * construction to keep in sync. Report-bug traffic is a normal relay
     * response for the update-nudge "first response of the session" latch —
     * harmless.
     */
    fun relayTransport(): RelayHttp = httpClient

    // The RAT2 ratchet (X25519 + ML-KEM in every DH step) for every contact-facing
    // message but the channel-lost notice: text, the inbox announce, the referral
    // handshake, relay-group control and the status notices. Vault-backed per contact
    // (`dr/<id>/text`), written by the pairing transaction or the upgrade in place; never
    // initialised here.
    private val ratchetManager = RatchetManager(
        VaultRatchetStore(databaseManager),
        // A v3 contact's stored state is PROVEN corrupt (never on a single miss — see
        // RatchetManager.loadExistingOrThrow). Latch "secure channel lost, pair
        // again" and owe the peer the notice; nothing is reset, deleted or re-inited.
        onStateLost = { contactId, channel ->
            if (channel == RATCHET_TEXT_CHANNEL) latchChannelLost(contactId, DR_LOST_NOTICE_OWED)
        },
    )

    /** A `_meta` write whose failure is swallowed — the exact semantics every call site
     *  had inline (`try { … } catch (_: Exception) {}`). A site that must REACT to a
     *  failed write (a counter persist, the grace record before a lock arm) keeps its
     *  own try. */
    private fun putMetaBestEffort(key: String, value: String) {
        try { databaseManager.putMeta(key, value) } catch (_: Exception) {}
    }

    /** @see putMetaBestEffort */
    private fun deleteMetaBestEffort(key: String) {
        try { databaseManager.deleteMeta(key) } catch (_: Exception) {}
    }

    // A delete issued only when the key is present (one read, then the delete), both
    // inside ONE swallowed try: a throwing read deletes nothing. Avoids a delete on
    // the steady-state path where the key is long gone.
    private fun deleteMetaIfPresentBestEffort(key: String) {
        try {
            if (databaseManager.getMeta(key) != null) databaseManager.deleteMeta(key)
        } catch (_: Exception) {}
    }

    // Per-contact lock serialising the anti-replay counter
    // read-modify-write. All the counters (inbound/outbound × text/ctl; the 2.0 group pair is kept unused) plus
    // inboundEpoch live in ONE ContactRecord row that both send and poll persist
    // via a whole-row upsert (insertContact). send() and the text/ctl poll loops
    // run on separate Dispatchers.IO coroutines, so without serialisation a
    // concurrent send+poll (or text-poll+ctl-poll) lost-updates last-writer-wins:
    //   (A) a poll writing a stale snapshot rolls another channel's inbound
    //       baseline BACKWARD → reopens the replay window (a hostile relay can
    //       re-serve drained blobs past the strict-monotonic check), and
    //   (B) two sends reusing the same outbound counter → the receiver drops the
    //       second as a replay → silent message loss.
    // The fix: hold this lock across the getContact→copy→insertContact sequence,
    // and RE-READ the record fresh INSIDE the lock so a counter is never written
    // back from a snapshot taken before a (up-to-60s) Tor round-trip. The lock is
    // held only for the two fast vault ops, never across network I/O. Per-contact
    // (not global) so unrelated contacts never serialise. Non-reentrant (iOS
    // NSLock): the critical sections do only DB reads/writes, no nested locking.
    //
    // The registry now lives in [ContactRowLocks] (commonMain) instead of a
    // private map here, because send+poll are NOT the only whole-row upserters —
    // the contact-edit paths (alias roll / mnemonic save, ContactEdits) do the same
    // read-modify-write from a user tap and cannot reach a private field of a
    // MessageManager instance. Same per-contact granularity, same contract; it is
    // simply reachable by every writer now. Bonus: two MessageManager instances over
    // one vault (the Tor-reconnect recreate) previously did not serialise with each
    // other either, and now do.
    private fun counterLock(contactId: String): SyncLock = ContactRowLocks.forContact(contactId)

    // counterLock makes outbound counters UNIQUE but not
    // ORDERED. Two concurrent sends to the same contact can take counters N and N+1,
    // release counterLock, then POST in the OPPOSITE order (the first stalling in
    // postWithTransientRetry on a Tor drop — the very case the retry exists for). The
    // receiver's strict-monotonic rule then drops the lower-counter blob as a replay =
    // permanent message loss. sendOrderLock serializes the WHOLE send (counter assign
    // through POST) per contact so arrival order == counter order. It is DISTINCT from
    // counterLock — the receiver holds counterLock but never sendOrderLock, so holding
    // this across Tor I/O blocks only other sends to the SAME contact, never the
    // receive path or other contacts. Lock order is always sendOrderLock → counterLock;
    // no path acquires them in the reverse order, so there is no deadlock.
    private val sendOrderLocksGuard = SyncLock()
    private val sendOrderLocks = mutableMapOf<String, SyncLock>()
    private fun sendOrderLock(contactId: String): SyncLock =
        sendOrderLocksGuard.withLock { sendOrderLocks.getOrPut(contactId) { SyncLock() } }

    /**
     * Existence probe for a contact row. [VaultDatabase.getContact] decodes a FRESH
     * copy of the pairing secret on every call on both actuals (Android: the cursor
     * blob; iOS: a base64 decode — the androidApp screens wipe theirs on the same
     * contract), so a probe that only needs "is it there?" wipes that copy at once
     * instead of leaving one more copy of the secret in the heap per peek / drain.
     */
    private fun contactExists(contactId: String): Boolean {
        val c = databaseManager.getContact(contactId) ?: return false
        c.sharedSecret.secureWipe()
        return true
    }

    // SEALED-CONTROL CATCH-UP WAKE (RAM-only, session-scoped like this instance).
    //
    // Sealed control kinds ride the ONE text ratchet chain but land on the CONTROL
    // inbox, which the background sweep drains every 60–90 s, while an open
    // conversation drains the text inboxes every 1–2 s. When a text drain decrypts a
    // LATER ratchet blob first, the sealed control blob's message key becomes a
    // SKIPPED key — and `DoubleRatchet.dhRatchet` flushes skipped keys two DH steps
    // back; two reply round trips inside one idle interval (a lively chat) would
    // make that roster/invite/join/referral blob undecryptable for good.
    //
    // So a TEXT drain whose decrypt left MORE skipped keys than it found, for a peer
    // that seals control, marks the contact; a later text drain that empties the
    // cache unmarks it (the ordinary GRP-DRAIN-1 interleave is net zero within one
    // conversation poll, so it never wakes anything). A pending mark ends the
    // platform control loop's IDLE wait at the next 1 s slice
    // ([controlPollIdleWaitShouldEnd]) — ONCE per new mark — so the ordinary
    // background sweep drains the control inbox before another DH step can happen.
    // Nothing runs in the UI-awaited conversation poll and nothing holds the sweep
    // admission. A contact with DEFERRED sealed control ([drCtlDeferredKey]) is marked
    // after every text drain too, which is what retries the deferral promptly.
    private val sealedControlCatchUpLock = SyncLock()
    private val sealedControlCatchUp = LinkedHashSet<String>()
    private var sealedControlWakeArmed = false
    // Contacts whose deferred sealed control the next sweep must drain despite an
    // empty control-inbox peek (set by a text drain), and the short-lived cache of
    // "texts waiting" peek answers. Both RAM-only, guarded by the lock above.
    private val deferredRetryRequested = LinkedHashSet<String>()
    private val undrainedPeekCache = LinkedHashMap<String, Pair<Long, Int>>()

    private fun noteSealedControlCatchUp(contactId: String) {
        sealedControlCatchUpLock.withLock {
            if (contactId !in sealedControlCatchUp) {
                if (sealedControlCatchUp.size >= MAX_SEALED_CONTROL_CATCH_UPS) {
                    sealedControlCatchUp.firstOrNull()?.let { sealedControlCatchUp.remove(it) }
                }
                sealedControlCatchUp.add(contactId)
                sealedControlWakeArmed = true
            }
        }
    }

    private fun clearSealedControlCatchUp(contactId: String) {
        sealedControlCatchUpLock.withLock { sealedControlCatchUp.remove(contactId) }
    }

    /** Test/diagnostic view: is any contact owed a catch-up? */
    internal fun hasPendingSealedControlCatchUp(): Boolean =
        sealedControlCatchUpLock.withLock { sealedControlCatchUp.isNotEmpty() }

    /** Consumes the one-shot wake (true at most once per newly marked batch). The
     *  marks are dropped with it: the sweep it triggers drains every control inbox. */
    private fun consumeSealedControlWake(): Boolean = sealedControlCatchUpLock.withLock {
        val fire = sealedControlWakeArmed && sealedControlCatchUp.isNotEmpty()
        sealedControlWakeArmed = false
        if (fire) sealedControlCatchUp.clear()
        fire
    }

    // -----------------------------------------------------------------------
    // 1:1 screenshot notices. Applied receive-side like the inbox announce
    // (never surfaced as a message) and parked here until the conversation layer
    // collects them — see [drainDirectScreenshotNotices] and
    // GroupManager.collectDirectScreenshotNotices.
    //
    // THIS BUFFER is still RAM-only and still dies with the session: no vault
    // write happens HERE, so there is nothing for [ratchetMetaKeysForContact] to
    // purge on the transport side. The DURABLE copy is written one layer up by
    // GroupManager, through ScreenshotNoticeStore's `ssn:` `_meta` namespace,
    // which the deleteContact/deleteGroup purges classify with
    // [isScreenshotNoticeResidueForContact] / [isScreenshotNoticeResidueForGroup]
    // (predicates, not an exact-key list — the keys carry a receivedAt suffix).
    //
    // Records the contactId, our LOCAL receive time and the sender's CLAIMED,
    // minute-rounded capture time from the envelope's "t" — never the peer's
    // alias and never any text. The claimed time is carried through UNVALIDATED
    // and is display-only; it is clamped in one place
    // (ScreenshotNoticeStore.clampTakenAt) and never touches ordering or expiry.
    // -----------------------------------------------------------------------
    private val screenshotNoticeLock = SyncLock()
    private val pendingScreenshotNotices = mutableListOf<DirectScreenshotNotice>()

    /**
     * Records one authenticated, replay-checked 1:1 screenshot notice. Bounded.
     * [claimedTakenAtMs] is the envelope's `"t"` verbatim (0 when the peer sent
     * none) — attacker-controlled, so it is passed on for DISPLAY only.
     */
    private fun noteScreenshotNotice(contactId: String, claimedTakenAtMs: Long) = screenshotNoticeLock.withLock {
        if (pendingScreenshotNotices.size >= MAX_PENDING_SCREENSHOT_NOTICES) {
            platformLogWarn(LOG_TAG, "screenshot-notice buffer full — dropping")
            return@withLock
        }
        pendingScreenshotNotices.add(
            DirectScreenshotNotice(contactId, currentTimeMillis(), claimedTakenAtMs)
        )
    }

    /**
     * Takes (and clears) the 1:1 screenshot notices received since the last call.
     * Destructive by design — these are ephemeral and are handed to the
     * conversation layer, which owns per-conversation buffering from there.
     */
    internal fun drainDirectScreenshotNotices(): List<DirectScreenshotNotice> =
        screenshotNoticeLock.withLock {
            if (pendingScreenshotNotices.isEmpty()) emptyList()
            else pendingScreenshotNotices.toList().also { pendingScreenshotNotices.clear() }
        }

    /**
     * Teardown hook forwarding to the ratchet manager
     * so lock/wipe can fence any in-flight ratchet op (it has persisted + released
     * its transient key material by the time this returns). Parity with
     * GroupManager/ReferralManager.scrubInMemory(); called from RunViewModel and
     * IosAppController lock/wipe paths before the manager reference is dropped.
     *
     * Also empties the ephemeral screenshot-notice list — an undrained notice is
     * social-graph state (a contactId + a time), and the platform teardown sites
     * only null the reference, which does not zero a still-resident collection.
     */
    fun scrubInMemory() {
        // Retrieve-ack FIRST: no ack may be launched or sent once teardown has begun
        // (lock / wipe). Nothing un-acked is lost: the relay re-delivers after its
        // lease and the next session's anti-replay drops what was already persisted.
        // The uncommitted ratchet advances are zeroed by [RatchetManager.scrubInMemory]
        // below, which also fences a commit in flight.
        acksClosed = true
        try { ackJob.cancel() } catch (_: Exception) {}
        ackUnconfirmedLock.withLock { ackUnconfirmed.clear() }
        // The process-wide session ends with this manager. The platforms ALSO end it
        // unconditionally at lock / wipe ([endProcessReceiveSession]): a manager dropped
        // without a scrub never gets here.
        ReceiveSession.end()
        screenshotNoticeLock.withLock { pendingScreenshotNotices.clear() }
        // The catch-up marks are contact ids (social-graph state) — same rule.
        sealedControlCatchUpLock.withLock {
            sealedControlCatchUp.clear()
            deferredRetryRequested.clear()
            undrainedPeekCache.clear()
        }
        // RAT2: contact ids, and announce fields that hold a write capability.
        rat2Lock.withLock {
            rat2ReadinessKeyAt.clear()
            rat2AnnounceToConfirm.clear()
            rat2AnnounceResendAsked.clear()
            upgradeHelloPosted.clear()
            upgradeHelloNotOwed.clear()
            upgradeExchange.clear()
            rat2AnnounceTriggerNext.clear()
            rat2SettingUp.clear()
            channelLostReowed.clear()
        }
        v3StateCacheLock.withLock { v3StateCache.clear() }
        ratchetManager.scrubInMemory()
    }

    /**
     * Once per unlocked session (plan G1): takes expired skipped message keys
     * out of every contact's stored text-ratchet state, so a conversation that went
     * quiet does not keep them in the vault until its next message. The rule lives
     * in [RatchetManager.sweepExpiredSkippedKeys] (pending advance / absent /
     * undecodable ⇒ untouched; never an init, never [RatchetManager]'s corrupt-state
     * callback). Runs through THIS instance's ratchet manager so it shares the lock
     * with every drain and send of the session.
     *
     * The platforms call it off the main thread right after the session's first
     * [MessageManager] exists (Android `RunViewModel.wireRelayTransport`, iOS
     * `IosAppController.connectTor` / `connectDirect`), once per vault open — not
     * on a transport restart. [shouldContinue] ends the pass early (session gone,
     * manager replaced). Refused on the old phone of a move, like every other
     * vault-touching background pass. Blocking; never throws. Returns the number
     * of states rewritten.
     */
    fun sweepExpiredSkippedKeys(shouldContinue: () -> Boolean = { true }): Int {
        if (moveFrozen("skipped-key sweep")) return 0
        val ids = try {
            // Only the ids are used: wipe every decoded secret at once.
            databaseManager.getAllContacts().map { it.sharedSecret.secureWipe(); it.contactId }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "skipped-key sweep: contact list unreadable: ${e::class.simpleName}")
            return 0
        }
        return try {
            ratchetManager.sweepExpiredSkippedKeys(ids, RATCHET_TEXT_CHANNEL, shouldContinue).rewritten
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "skipped-key sweep failed: ${e::class.simpleName}")
            0
        }
    }

    // -----------------------------------------------------------------------
    // Transport-failed sends: known-down fail-fast. A failed 1:1 text is NOT
    // re-sent automatically (removed 2026-12-09): nothing keeps its plaintext for
    // a later attempt; the user's manual Retry sends again from the bubble's text.
    // -----------------------------------------------------------------------

    /**
     * Set by the owner the moment it learns THIS instance's transport is gone
     * (Android: Tor `Failed`/`Idle` → `messageManager = null`; the same on the
     * self-heal restart). From then on [postWithTransientRetry] stops after the
     * attempt in flight instead of re-POSTing the same bytes at a dead port: the
     * send fails fast as [SendOutcome.TRANSPORT_FAILED] and the user's manual Retry
     * owns recovery. Positive evidence only — never inferred from a probe
     * miss, so a merely slow circuit keeps today's four attempts.
     */
    @Volatile
    private var transportLost = false

    /** @see transportLost */
    fun noteTransportLost() {
        transportLost = true
    }

    /** @see transportLost */
    fun isTransportLost(): Boolean = transportLost

    /** The between-attempt backoff of [postWithTransientRetry]; injectable for tests. */
    internal var sendRetrySleep: (Long) -> Unit = { sleepMillis(it) }

    /** The session the sends of this instance belong to; injectable for tests (setting it binds anew). */
    internal var sendSession: SendSession = SendSession.shared
        set(value) {
            field = value
            ownEpoch = value.sessionEpoch
        }

    // Bound at CONSTRUCTION, never when a send starts: both platforms build this object after
    // beginSession(), so a send that was slow to reach its first POST cannot take the NEXT
    // session's epoch for its own (K-03).
    @Volatile
    private var ownEpoch: Long = sendSession.sessionEpoch

    /** True once the unlocked session this instance was built in has ended (lock / wipe). */
    internal fun sessionEnded(): Boolean = sendSession.sessionEpoch != ownEpoch

    /**
     * [sendMessage] with the failure CLASS reported.
     *
     * Classification is exactly [postWithTransientRetry]'s null: every POST attempt
     * threw or returned no HTTP status, or the transport was already known down.
     * A relay 4xx/5xx (404 included), a local
     * refusal (no contact / no outbound row / bad cap / too large / ratchet refused /
     * move-frozen) and a crypto or counter failure are all [SendOutcome.FAILED].
     * Nothing is kept for a later attempt: the caller's failed bubble + manual Retry
     * is the only second try.
     */
    fun sendMessageWithOutcome(
        contactId: String,
        plaintext: String,
        noPush: Boolean = false,
    ): SendOutcome {
        val status = SendStatus()
        val sent = sendEnvelope(contactId, plaintext, extraFieldsJson = "", noPush = noPush, status = status)
        if (sent) return SendOutcome.SENT
        return if (status.transportFailed) SendOutcome.TRANSPORT_FAILED else SendOutcome.FAILED
    }

    /**
     * ONE value for the FIVE things a pairing's channel decides together: the
     * outbound inbox row, the inbound inbox row, the AEAD-sealed `"ch"` tag, and
     * the outbound/inbound anti-replay counter spaces.
     *
     * It replaces the `control: Boolean` axis. That boolean already derived four
     * coupled values at four separate sites ([sendEnvelopeSerialized]'s row
     * selection, its counter, its `ch` tag, and [legacyDropReason]'s `expectedChannel`),
     * and a THIRD boolean parameter is precisely the shape that produces a
     * `ch`/counter mismatch — a blob sealed for one channel whose counter came from
     * another, which the peer drops forever as a replay. With one value type every
     * site reads the SAME thing and a fourth channel could not desynchronise them.
     *
     * [isText] is "this channel carries user TEXT" — true for [MAIN] only, false for
     * [CTL]. It gates the per-inbox receive rules and the screen drains.
     *
     * 3.0 has exactly these two channels. The 2.0 third channel (the per-contact group
     * inbox, `GRP`) is gone: nothing sends, drains, peeks, rotates or registers it, and
     * the first unlock removes an upgraded contact's group-inbox rows
     * ([V3FirstUnlock]). Its directions survive only as [DIR_OUTBOUND_GRP] /
     * [DIR_INBOUND_GRP], for that clean-up and the contact delete.
     */
    internal enum class Chan(val outDir: String, val inDir: String, val tag: String) {
        MAIN("outbound", "inbound", CHANNEL_TAG_MAIN),
        CTL(DIR_OUTBOUND_CTL, DIR_INBOUND_CTL, CHANNEL_TAG_CTL);

        /** @see Chan */
        val isText: Boolean get() = this != CTL

        /** The inbox's name in log lines — a fixed word, never an identifier. */
        val logLabel: String get() = when (this) {
            MAIN -> "text"
            CTL  -> "control"
        }

        /** This channel's OUTBOUND anti-replay counter on [c]. */
        fun outCounterOf(c: ContactRecord): Long = when (this) {
            MAIN -> c.outboundCounter
            CTL  -> c.outboundCtlCounter
        }

        /** This channel's INBOUND anti-replay baseline on [c]. */
        fun inCounterOf(c: ContactRecord): Long = when (this) {
            MAIN -> c.inboundCounter
            CTL  -> c.inboundCtlCounter
        }

        /** [c] with ONLY this channel's outbound counter replaced — every sibling
         *  counter keeps whatever the freshly-read row holds. */
        fun withOutCounter(c: ContactRecord, value: Long): ContactRecord = when (this) {
            MAIN -> c.copy(outboundCounter = value)
            CTL  -> c.copy(outboundCtlCounter = value)
        }

        /** [c] with ONLY this channel's inbound baseline replaced — same rule. */
        fun withInCounter(c: ContactRecord, value: Long): ContactRecord = when (this) {
            MAIN -> c.copy(inboundCounter = value)
            CTL  -> c.copy(inboundCtlCounter = value)
        }
    }

    // -----------------------------------------------------------------------
    // "Move to new device" FREEZE GATE (docs/device-move.md D2).
    //
    // WHY IT LIVES INSIDE THIS CLASS and not only in the session layer:
    // `createSessionManagers` gates the MessageManager PROVIDER it hands
    // GroupManager/ReferralManager, which covers every group/referral relay op —
    // but the 1:1 paths hold this object DIRECTLY (RunViewModel.sendMessage-
    // InBackground, AppState.sendMessage, the iOS unread sweep's peekInbox, the
    // push-wake peek), and [MoveSessionControl.quiesce] deliberately KEEPS this
    // object alive because the transfer inbox still needs Tor and the HTTP
    // client. So an open conversation screen could still send after `mig_frozen`
    // was written and advance the SENDING ratchet chain the new phone is about to
    // inherit — the exact fork hazard the freeze exists to prevent
    // (docs/device-move.md fact 5). Gating here is what no caller can bypass.
    //
    // WHAT IS DELIBERATELY NOT GATED: the move's own transfer-inbox primitives
    // ([mintInbox], [postMoveChunk], [peekMoveInbox], [drainMoveInbox],
    // [deleteInbox], [rotateOwnedInboxReadCap]) and the contact-free relay health
    // probe ([isRelayReachable]) — the export/import IS the reason the transport
    // is kept alive, and a transfer inbox belongs to no contact and touches no
    // ratchet. See each of those for the per-call reasoning.
    //
    // The DURABLE source of truth stays `mig_frozen` in the vault: a relaunch
    // builds a fresh MessageManager which reads it on first use, with no
    // MoveManager involvement at all.
    // -----------------------------------------------------------------------

    /**
     * Cached `mig_frozen`. `null` = never read (or the last read FAILED).
     *
     * Cached because the gate sits on the hot send/poll paths: one `_meta` read
     * per instance in the steady state, then a volatile field read. A read
     * FAILURE is deliberately NOT cached: [isMoveFrozen] fails toward FROZEN,
     * which is the right answer for one call (a paused cycle self-heals) and the
     * wrong one as a latch — a single transient vault error would otherwise wedge
     * the whole session into "frozen" with nothing left to re-read it. So a failed
     * read refuses THAT call and leaves the cache null for the next one to retry.
     */
    @Volatile
    private var moveFrozenCache: Boolean? = null

    private val frozenGateLogLock = SyncLock()
    private var lastFrozenGateLogMs: Long = 0L

    /**
     * Flips the cached freeze state. Called by [MoveManager] the moment
     * `mig_frozen` is written (BEFORE the session quiesce) and again once a
     * successful cancel has cleared it, so the live instance stops — and resumes —
     * immediately instead of waiting for its next vault read.
     *
     * `internal` on purpose: it never reaches the ObjC/Swift export, so no UI can
     * turn a freeze off, and the vault row remains the durable authority.
     */
    internal fun setMoveFrozen(frozen: Boolean) {
        moveFrozenCache = frozen
    }

    /**
     * Re-reads `mig_frozen` from the vault and refreshes the cache. Returns the
     * value the gate would now use (a failed read answers `true` — fail toward
     * frozen — without latching).
     */
    internal fun refreshMoveFrozen(): Boolean {
        val read = readMoveFrozen()
        moveFrozenCache = read
        return read ?: true
    }

    /** Tri-state read of `mig_frozen`: true / false, or null when the read THREW. */
    private fun readMoveFrozen(): Boolean? = try {
        databaseManager.getMeta(MoveMetaKeys.FROZEN) == "1"
    } catch (e: Throwable) {
        platformLogWarn(LOG_TAG, "move-freeze probe failed — refusing this call: ${e::class.simpleName}")
        null
    }

    /**
     * True when this device is the OLD phone of a move and [op] must not touch the
     * relay. Fails toward FROZEN on an unreadable vault, the same direction and for
     * the same reason as [isMoveFrozen]: a false "not frozen" resumes traffic on a
     * device whose identity may already be live on another phone (the ratchet
     * fork), while a false "frozen" costs one refused operation that self-heals.
     */
    private fun moveFrozen(op: String): Boolean {
        val frozen = moveFrozenCache ?: run {
            val read = readMoveFrozen()
            if (read != null) moveFrozenCache = read
            read ?: true
        }
        if (frozen) noteFrozenGate(op)
        return frozen
    }

    /** At most one log line per [FROZEN_GATE_LOG_INTERVAL_MS]; never names a contact. */
    private fun noteFrozenGate(op: String) {
        val now = currentTimeMillis()
        val shouldLog = frozenGateLogLock.withLock {
            if (now - lastFrozenGateLogMs < FROZEN_GATE_LOG_INTERVAL_MS) {
                false
            } else {
                lastFrozenGateLogMs = now
                true
            }
        }
        if (shouldLog) {
            platformLogWarn(
                LOG_TAG,
                "move freeze: refused $op — this device is the old phone of a move",
            )
        }
    }

    /**
     * Latched true the first time a relay request on THIS transport got a real
     * HTTP response — i.e. a `.onion` round-trip actually completed end to end
     * (descriptor fetch + rendezvous + relay answer), not merely "Tor says it
     * bootstrapped".
     *
     * Tor reports `Bootstrapped 100%` once it has reached the directory system
     * and built *a* circuit; that proves nothing about reaching a specific
     * hidden service. Both UIs used to call themselves connected off that
     * signal, which is why a cold start could claim connectivity while every
     * request was still failing. [hasCompletedRelayRoundTrip] is the honest
     * signal, and unlike [isRelayReachable] it is a monotonic latch for the
     * lifetime of this transport, so it does not flap with the hysteresis.
     *
     * Set by every cheap call that proves a round trip: the health loop below,
     * [waitForRelayWarm] (the pre-mint warm-circuit gate), and the control / batch
     * peeks ([peekControlPending], [peekControlRef], [peekInboxesBatch]).
     */
    @Volatile
    private var relayRoundTripCompleted = false

    /** @see relayRoundTripCompleted */
    fun hasCompletedRelayRoundTrip(): Boolean = relayRoundTripCompleted

    /** The ONE writer of [relayRoundTripCompleted] (a monotonic latch: only ever set). */
    private fun markRelayRoundTripCompleted() {
        relayRoundTripCompleted = true
        // Every real answer (not just the first): the address race's demotion
        // bookkeeping — this HS state's winner answered, demotions are cleared.
        // No-op unless this transport talks to one of the race's addresses.
        RelayEndpoints.noteRelayAnswered(configuredRelayBaseUrl)
    }

    /**
     * Length of the CURRENT run of consecutive full-budget health-probe
     * timeouts on this transport (see [isFullBudgetProbeTimeout]). Reset by any
     * other probe outcome — a success, a fast failure, an exception — and by
     * [noteEarlyNewnymFired], so the cold rung's second fire needs two FRESH
     * timeouts after the first one, never the ones that caused it.
     *
     * A re-wired transport (Tor restart, resume) starts a new MessageManager and
     * therefore a new run, which is honest: those timeouts belonged to circuits
     * that no longer exist.
     */
    @Volatile
    private var consecutiveFullBudgetTimeouts = 0

    /** @see consecutiveFullBudgetTimeouts */
    fun consecutiveFullBudgetProbeTimeouts(): Int = consecutiveFullBudgetTimeouts

    /**
     * The cold-transport NEWNYM rung's decision for THIS transport — the single
     * seam both platform ladders call, so Android and iOS decide identically.
     * Pure decision in [shouldFireEarlyNewnym]; this only supplies the two
     * transport-owned inputs.
     *
     * @param msSinceConnectAnchor ms since the platform's connect anchor (never
     *   moved by this rung — see [shouldFireEarlyNewnym]).
     * @param newnymsFiredThisSession session-scoped counter owned by the
     *   platform, because it must survive a transport re-wire.
     */
    fun earlyNewnymDue(msSinceConnectAnchor: Long, newnymsFiredThisSession: Int): Boolean =
        earlyNewnymDue(msSinceConnectAnchor, newnymsFiredThisSession, newnymsFiredThisSession)

    /** [earlyNewnymDue] with the cold rung's OWN fire count for the floor
     *  (floor fix, 2026-10-09) — see [shouldFireEarlyNewnym]'s
     *  `coldRungFiresThisSession`. Both platforms call this one. */
    fun earlyNewnymDue(msSinceConnectAnchor: Long, newnymsFiredThisSession: Int, coldRungFiresThisSession: Int): Boolean =
        shouldFireEarlyNewnym(
            coldTransport = !relayRoundTripCompleted,
            consecutiveFullBudgetTimeouts = consecutiveFullBudgetTimeouts,
            msSinceConnectAnchor = msSinceConnectAnchor,
            newnymsFiredThisSession = newnymsFiredThisSession,
            coldRungFiresThisSession = coldRungFiresThisSession,
        )

    /** Called by the platform ladder right after it actually fired the cold
     *  rung's `SIGNAL NEWNYM`. @see consecutiveFullBudgetTimeouts */
    fun noteEarlyNewnymFired() {
        consecutiveFullBudgetTimeouts = 0
    }

    /**
     * Start ([warmRungNowMs], monotonic) of the first FULL-BUDGET timed-out
     * attempt of the current DARK RUN on this transport, null while the relay is
     * answering. Unlike [consecutiveFullBudgetTimeouts] it is NOT cleared by a fire
     * or by a fast failure — only by the next probe that gets an HTTP answer — so
     * it measures how long the relay has been dark, and it is also the key that
     * tells a [WarmNewnymLedger] a new run began (fresh per-run budget).
     */
    @Volatile
    private var darkRunStartedAtMs: Long? = null

    /** Health-probe bookkeeping, one call per attempt — the ONLY writers of
     *  [consecutiveFullBudgetTimeouts] / [darkRunStartedAtMs] on the probe path.
     *  Internal so WarmNewnymRungTest can drive the evidence without a 10 s
     *  transport. */
    internal fun noteProbeAnswered() {
        consecutiveFullBudgetTimeouts = 0
        darkRunStartedAtMs = null
    }

    /** @see noteProbeAnswered — a failure that consumed (almost) its whole
     *  budget ([isFullBudgetProbeTimeout]); [attemptStartedAtMs] on the
     *  [warmRungNowMs] clock. */
    internal fun noteProbeTimedOut(attemptStartedAtMs: Long) {
        consecutiveFullBudgetTimeouts++
        if (darkRunStartedAtMs == null) darkRunStartedAtMs = attemptStartedAtMs
    }

    /** @see noteProbeAnswered — a FAST failure or an exception: breaks the
     *  timeout run (NEWNYM cannot fix a broken transport), but the relay is
     *  still dark, so the dark run keeps its start. */
    internal fun noteProbeFailedFast() {
        consecutiveFullBudgetTimeouts = 0
    }

    /**
     * The WARM-transport NEWNYM rung's decision for THIS transport — the single
     * seam both platform ladders call (Android `RunViewModel.maybeFireWarmNewnym`,
     * iOS via `IosAppController.warmNewnymDue`). Pure decision in
     * [shouldFireWarmNewnym]; this supplies the transport-owned evidence and the
     * platform-owned [ledger] (session-scoped, it outlives a transport re-wire).
     */
    fun warmNewnymDue(ledger: WarmNewnymLedger): Boolean =
        warmNewnymDueAt(ledger, warmRungNowMs())

    /** [warmNewnymDue] at an explicit [nowMs] on the [warmRungNowMs] clock — tests. */
    internal fun warmNewnymDueAt(ledger: WarmNewnymLedger, nowMs: Long): Boolean {
        val darkStart = darkRunStartedAtMs ?: return false
        ledger.syncRun(darkStart)
        return shouldFireWarmNewnym(
            warmTransport = relayRoundTripCompleted,
            consecutiveFullBudgetTimeouts = consecutiveFullBudgetTimeouts,
            darkForMs = nowMs - darkStart,
            msSinceLastFireThisRun = ledger.msSinceLastFireThisRun(nowMs),
            firesThisRun = ledger.firesThisRun,
            firesInWindow = ledger.firesInWindow(nowMs),
            pairingUnderWay = pairingUnderWay(),
        )
    }

    /**
     * A pairing is under way on this transport's session: a contact setting up (this session
     * sent it a key message or announce and it is not ready yet), or the Add-contact screen
     * ticked [notePairingAwaitingPeer] within [CONTROL_CONVERGENCE_WINDOW_MS]. Known here, so
     * neither platform passes anything.
     */
    private fun pairingUnderWay(): Boolean {
        if (rat2Lock.withLock { rat2SettingUp.isNotEmpty() }) return true
        val now = controlConvergenceClockMs()
        return lastPairingWaitTickMs != 0L && now >= lastPairingWaitTickMs && now - lastPairingWaitTickMs < CONTROL_CONVERGENCE_WINDOW_MS
    }

    /** Called by the platform ladder right after it actually fired the warm
     *  rung's `SIGNAL NEWNYM`: spends the budgets and clears the timeout run, so a
     *  repeat needs FRESH timeouts (also what keeps iOS's concurrent probe loops
     *  from double-firing on the same evidence). */
    fun noteWarmNewnymFired(ledger: WarmNewnymLedger) {
        noteWarmNewnymFiredAt(ledger, warmRungNowMs())
    }

    /** [noteWarmNewnymFired] at an explicit [nowMs] — tests. */
    internal fun noteWarmNewnymFiredAt(ledger: WarmNewnymLedger, nowMs: Long) {
        ledger.noteFired(nowMs)
        consecutiveFullBudgetTimeouts = 0
    }

    /**
     * Bumped by [noteNewCircuitRequested] every time an app-fired `SIGNAL NEWNYM`
     * was accepted by Tor. A probe attempt that started under an older epoch and
     * did not get an answer was abandoned by that NEWNYM
     * ([classifyProbeAttempt]); see "NEWNYM ABORTS THE IN-FLIGHT PROBE" in the
     * companion.
     */
    @Volatile
    private var circuitResetEpoch = 0L

    /**
     * The epoch the last BOOKED probe attempt (answered, timed out or failed
     * fast — never an abandoned one) started under. Behind [circuitResetEpoch] =
     * the fresh circuits have not been probed yet, which is what makes
     * [relayHealthDelayMs] hand out one fast (1–2 s) cycle after a NEWNYM even on
     * a warm transport.
     */
    @Volatile
    private var lastProbedEpoch = 0L

    /**
     * The platform's hook, called right after an app-fired `SIGNAL NEWNYM` was
     * ACCEPTED by Tor (Android `TorManager.requestNewCircuit` got its `250`; iOS
     * the NEWNYM reply observer saw `250`) — whichever rung fired it: warm-up
     * rotation, cold rung, warm rung, stall watch. Both platforms wire it once,
     * in their TorManager, so no NEWNYM path can forget it.
     *
     * Aborts the in-flight requests that opted in (`cancelOnNewCircuit`: the
     * health probe `GET /` and the unread prime's batch `POST /peek`) and bumps
     * the epoch so their callers re-run at once instead of sitting out a 20 s
     * budget on a retired circuit. Never aborted, by design: sends, mints, cap
     * rotations, push (un)registration — not idempotent from the user's point of
     * view (a push-toggle registration that fails is REVERTED in the UI), or
     * already self-retrying on fresh streams. Thread-safe, non-blocking.
     */
    fun noteNewCircuitRequested() {
        // The NEWNYM rungs own recovery from here: no rendezvous hedge on this
        // transport any more (an in-flight one opted into the abort below).
        rendHedgeNewnymSeen = true
        abortCircuitSensitiveRequests("NEWNYM accepted — aborted in-flight relay probe/peek, re-probing")
    }

    /** Shared tail of [noteNewCircuitRequested] / [noteRelayAddressSwitched]: bump
     *  [circuitResetEpoch], abort every opted-in request, and log [phrase] — a fixed
     *  phrase, no count, no identifier — iff anything was in flight. */
    private fun abortCircuitSensitiveRequests(phrase: String) {
        circuitResetEpoch++
        val aborted = try { httpClient.cancelNewCircuitSensitive() } catch (_: Exception) { 0 }
        if (aborted > 0) platformLog(LOG_TAG, phrase)
    }

    /**
     * Bumped by [noteRelayAddressSwitched] — only to pick the panel phrase of the
     * abandoned attempt; the abort itself rides [circuitResetEpoch].
     */
    @Volatile
    private var relayAddressEpoch = 0L

    /**
     * SEVERAL ONION ADDRESSES (2026-10-23): the descriptor race ([RelayAddressRace])
     * just made a DIFFERENT address the session's relay base URL. A probe / batch
     * peek in flight is very likely queued on the LOSING address's descriptor fetch
     * — the stalled HSDir set the race exists to dodge — so abort it exactly like
     * after a NEWNYM ([noteNewCircuitRequested]: same opted-in requests, same
     * epoch, same unbooked re-run) and re-probe at once on the winner, whose
     * descriptor Tor already holds. Bound by the race itself: at most one switch
     * per race, and a race only starts with a Tor process or an accepted NEWNYM.
     * Thread-safe, non-blocking (called on the Tor event thread).
     */
    fun noteRelayAddressSwitched() {
        relayAddressEpoch++
        abortCircuitSensitiveRequests("relay address switched — aborted in-flight relay probe/peek, re-probing")
    }

    // -----------------------------------------------------------------------
    // RENDEZVOUS HEDGE (2026-10-25) — see RendezvousHedge.kt for the why, the
    // isolation-class evidence and the bounds. This transport's side: ONE
    // watcher, alive only while a cold probe attempt is in flight, and at most
    // ONE hedge GET per instance. Everything below is guarded by [rendHedgeLock].
    // -----------------------------------------------------------------------

    private enum class RendHedgeState { IDLE, WATCHING, FIRED, DONE }

    private val rendHedgeLock = SyncLock()
    private var rendHedgeState = RendHedgeState.IDLE
    /** First cold probe attempt of this transport ([DescriptorHedge.nowMs] clock). */
    private var rendHedgeColdStartMs: Long? = null
    private var rendHedgeAttemptInFlight = false
    /** A won hedge's HTTP code, waiting for the in-flight attempt to consume it. */
    private var rendHedgeAnswer: Int? = null

    @Volatile
    private var rendHedgeNewnymSeen = false

    /** Test seams: the descriptor reference time and the clock the decision reads. */
    internal var rendHedgeDescriptorAtMs: () -> Long? = { RelayEndpoints.descriptorReceivedAtMs() }
    internal var rendHedgeNowMs: () -> Long = { DescriptorHedge.nowMs() }

    /** Where the watcher and the hedge GET run (both block on nothing but the
     *  transport; never the probe's own thread). */
    // ioDispatcher, not Default: the hedge GET blocks for up to HEALTH_HTTP_TIMEOUT_SECONDS
    // and must not pin a CPU-pool thread during the connect.
    private val rendHedgeScope = CoroutineScope(SupervisorJob() + ioDispatcher)

    private fun rendHedgeStepLocked(): RendezvousHedge.Step = RendezvousHedge.decide(
        nowMs = rendHedgeNowMs(),
        attemptInFlight = rendHedgeAttemptInFlight,
        coldProbeStartedAtMs = rendHedgeColdStartMs,
        descriptorReceivedAtMs = rendHedgeDescriptorAtMs(),
        transportWarm = relayRoundTripCompleted,
        newnymSeen = rendHedgeNewnymSeen,
        spent = rendHedgeState == RendHedgeState.FIRED || rendHedgeState == RendHedgeState.DONE,
        isolationSupported = httpClient.supportsSocksIsolation,
    )

    /** A cold probe attempt is about to block on the relay: remember the first
     *  one's start and arm the watcher if none is running. Cheap when the hedge
     *  cannot apply (warm, spent, NEWNYM, non-isolating transport). */
    private fun noteColdProbeAttemptStarted() {
        val start = rendHedgeLock.withLock {
            rendHedgeAttemptInFlight = true
            if (rendHedgeColdStartMs == null) rendHedgeColdStartMs = rendHedgeNowMs()
            if (rendHedgeState != RendHedgeState.IDLE) return@withLock false
            if (rendHedgeStepLocked().action == RendezvousHedge.Action.NEVER) {
                rendHedgeState = RendHedgeState.DONE
                return@withLock false
            }
            rendHedgeState = RendHedgeState.WATCHING
            true
        }
        if (start) launchRendHedgeWatcher()
    }

    private fun noteProbeAttemptEnded() {
        rendHedgeLock.withLock { rendHedgeAttemptInFlight = false }
    }

    /** The won hedge's answer for the attempt that just returned, or null. */
    private fun takeRendezvousHedgeAnswer(): Int? = rendHedgeLock.withLock {
        val a = rendHedgeAnswer
        rendHedgeAnswer = null
        a
    }

    private fun launchRendHedgeWatcher() {
        rendHedgeScope.launch {
            while (true) {
                var fire = false
                var control = false
                var waitMs = 0L
                val keepGoing = rendHedgeLock.withLock {
                    if (rendHedgeState != RendHedgeState.WATCHING) return@withLock false
                    val step = rendHedgeStepLocked()
                    when (step.action) {
                        RendezvousHedge.Action.FIRE -> {
                            // The ONE hedge of this transport is spent here, whether
                            // it is sent or (control arm) only logged.
                            if (RendezvousHedge.isHedgeEnabled()) {
                                rendHedgeState = RendHedgeState.FIRED
                                fire = true
                            } else {
                                rendHedgeState = RendHedgeState.DONE
                                control = true
                            }
                            false
                        }
                        RendezvousHedge.Action.WAIT -> { waitMs = step.recheckInMs; true }
                        // The next cold attempt re-arms (state back to IDLE).
                        RendezvousHedge.Action.PAUSE -> { rendHedgeState = RendHedgeState.IDLE; false }
                        RendezvousHedge.Action.NEVER -> { rendHedgeState = RendHedgeState.DONE; false }
                    }
                }
                if (control) RendezvousHedge.line(RendezvousHedge.CONTROL_PHRASE)
                if (fire) sendRendezvousHedge()
                if (!keepGoing) return@launch
                delay(waitMs.coerceIn(1L, RendezvousHedge.POLL_MS))
            }
        }
    }

    /**
     * The hedge itself: the health probe's bare `GET /` under a FRESH isolation
     * credential, cold budget, opted into the NEWNYM abort. First answer wins.
     * Runs on [rendHedgeScope]; blocks only that coroutine.
     */
    private fun sendRendezvousHedge() {
        val credential = SocksIsolation.newCredential()
        val generation = SocksIsolation.generation()
        val epochAtStart = circuitResetEpoch
        val startedAtMs = currentTimeMillis()
        RendezvousHedge.line(RendezvousHedge.FIRED_PHRASE)
        val result = try {
            httpClient.get(relayBaseUrl, emptyMap(), HEALTH_HTTP_TIMEOUT_SECONDS, true, 0, credential)
        } catch (e: Exception) {
            HttpResult(-1, null, false)
        }
        val elapsedMs = currentTimeMillis() - startedAtMs
        rendHedgeLock.withLock { rendHedgeState = RendHedgeState.DONE }
        when {
            result.code > 0 && relayRoundTripCompleted -> RendezvousHedge.line(RendezvousHedge.LOST_PHRASE)
            result.code > 0 -> {
                if (!SocksIsolation.adopt(credential, generation)) {
                    RendezvousHedge.line(RendezvousHedge.STALE_PHRASE)
                    return
                }
                RendezvousHedge.line(RendezvousHedge.wonPhrase(elapsedMs))
                // Hand the answer to the attempt blocked right now (if any), then
                // abort what is parked on the slow default-class rendezvous — that
                // probe and an unread-prime POST /peek — through the NEWNYM-abort
                // path: same opted-in requests, same epoch, same unbooked re-run, so
                // the peek re-sends at once under the adopted class.
                rendHedgeLock.withLock { if (rendHedgeAttemptInFlight) rendHedgeAnswer = result.code }
                circuitResetEpoch++
                try { httpClient.cancelNewCircuitSensitive() } catch (_: Exception) {}
            }
            circuitResetEpoch != epochAtStart -> RendezvousHedge.line(RendezvousHedge.ABANDONED_PHRASE)
            else -> RendezvousHedge.line(RendezvousHedge.noAnswerPhrase(elapsedMs))
        }
    }

    /** What one health-probe attempt counts as ([classifyProbeAttempt]). */
    internal enum class ProbeAttemptOutcome { ANSWERED, ABANDONED_BY_NEWNYM, TIMEOUT, FAILED_FAST }

    /** Whole seconds the relay has been dark on this transport (0 if it is
     *  answering) — for the LogBuffer line only; never on the wire. */
    fun warmDarkForSeconds(): Long =
        darkRunStartedAtMs?.let { ((warmRungNowMs() - it) / 1000).coerceAtLeast(0) } ?: 0

    // -----------------------------------------------------------------------
    // Health-probe scheduling + mutual exclusion.
    // -----------------------------------------------------------------------

    /**
     * Consecutive FAST (cold) health-loop retries already handed out — bounded by
     * [RELAY_HEALTH_FAST_RETRY_MAX]. Owned by the platform health loop, which is a
     * single sequential coroutine/Task per transport on both platforms; a genuine
     * (re)connect builds a new MessageManager, which re-arms it at 0.
     */
    private var relayHealthFastRetries = 0

    /**
     * Monotonic per-transport health-probe counter and the last schedule mode
     * reported, both for the live connection-log panel (ConnectionLog.kt). A
     * fresh MessageManager re-arms them at 0/null, which is exactly right: the
     * panel's "probe #1" means "first probe on THIS transport".
     */
    private var healthProbeSeq = 0
    private var lastLoggedFastSchedule: Boolean? = null

    /**
     * How long the platform health loop should wait before its NEXT reachability
     * cycle. Shared so Android and iOS schedule identically (same shape as
     * [controlPollDelayMs]).
     *
     * Jittered 8–12 s in steady state; 1–2 s while this transport has never
     * completed an onion round-trip, so a cold start rotates onto fresh Tor
     * streams instead of sleeping between them — see [RELAY_HEALTH_FAST_RETRY_MAX]
     * for the bound and its rationale.
     *
     * Call it ONCE per cycle: it consumes one fast-retry credit when it hands out
     * a fast delay.
     */
    fun relayHealthDelayMs(): Long {
        val warm = relayRoundTripCompleted
        // A NEWNYM was accepted since the last booked probe attempt started: the
        // fresh circuits are unprobed, so the next cycle runs on the fast (1-2 s)
        // schedule — warm or cold — WITHOUT spending a cold fast-retry credit.
        // Once a probe attempt starts under the new epoch, this reads false.
        val newnymUnprobed = lastProbedEpoch != circuitResetEpoch
        val fast = newnymUnprobed || useFastRelayHealthRetry(warm, relayHealthFastRetries)
        // Connection-log panel: report the SCHEDULE, and only when it changes —
        // one line per transition, not one per cycle (the panel holds 300 lines).
        if (lastLoggedFastSchedule != fast) {
            lastLoggedFastSchedule = fast
            ConnectionLog.append(
                ConnectionLog.Kind.HEALTH,
                if (fast) "health schedule: fast retry (1-2 s)"
                else "health schedule: heartbeat (8-12 s)",
            )
        }
        if (fast && !newnymUnprobed) relayHealthFastRetries++ else if (!fast && warm) relayHealthFastRetries = 0
        val jitter = secureRandomInt(
            if (fast) RELAY_HEALTH_FAST_RETRY_JITTER_MS else RELAY_HEALTH_JITTER_MS
        )
        return relayHealthDelayMsFor(fast, jitter)
    }

    /**
     * At most ONE reachability GET may be in flight per transport.
     *
     * Two probes would be pointless — Tor attaches both to the same rendezvous
     * work, so the second learns nothing the first will not report a moment later —
     * and with the cold cadence now ~1–2 s they would stack: the manual Reconnect
     * (iOS `reconnectRelay`) and the health loop's own tick can both call in while
     * a 20 s cold attempt is still blocked, and the OLD job's in-flight probe
     * outlives the cancel that replaced it (a blocking transport call is not
     * cancellable on either platform).
     *
     * A caller that loses the race gets [lastHealthProbeResult] — the last thing a
     * completed probe actually observed — instead of making a second request. That
     * is honest ("nothing new to report yet") and it is the SAME direction the
     * hysteresis already handles: a stale miss costs at most one counted tick, and
     * both platforms floor those ticks on wall time, so it cannot accelerate the
     * grey-out or the stall escalation. It never fabricates a success: the value is
     * only ever written by a probe that ran.
     *
     * Deliberately NOT extended to [waitForRelayWarm]'s pre-mint GET: that gate is
     * a one-shot in front of a PoW grind, it already short-circuits on
     * [hasCompletedRelayRoundTrip], and blocking it behind a health probe would put
     * an unrelated 20 s wait in front of a mint.
     */
    private val healthProbeLock = SyncLock()
    private var healthProbeInFlight = false

    /** @see healthProbeLock */
    @Volatile
    private var lastHealthProbeResult = false

    // -----------------------------------------------------------------------
    // Update nudge — the relay's advertised "latest published version".
    // -----------------------------------------------------------------------

    /**
     * Latched true once the update check has been EVALUATED, i.e. the first
     * relay response with `code > 0` reached [observeRelayResponse]. Monotonic
     * per instance: the check is never re-run, so a relay cannot change its
     * mind mid-session by serving a different header on a later reply.
     */
    @Volatile
    private var updateCheckDone = false

    /**
     * The relay's advertised version when it is strictly newer than
     * [localAppVersion], else null. Re-RENDERED from the parsed integer triple
     * ([AppVersion.render]) — never the raw header — and never logged.
     */
    @Volatile
    private var newerRelayVersion: String? = null

    /**
     * The version string the update nudge may offer, or null (the normal case:
     * no header, an unparseable/hostile header, an equal or lower advertised
     * version, or an unparseable local version — see [isNewerVersion], which
     * fails closed on every ambiguity).
     *
     * Semantics, all deliberate:
     *  - decided by the FIRST `code > 0` response on ANY endpoint (the health
     *    probe `GET /`, the warm-circuit probe, `/peek`, a send — whichever
     *    lands first; they race on one Tor transport and nothing orders them);
     *  - MONOTONIC per MessageManager instance and NEVER re-evaluated. A new
     *    instance (Tor self-heal, re-foreground) re-arms the evaluation, which
     *    is harmless — the per-day vault throttle is the real cap;
     *  - the value is re-rendered from the parsed triple, so at most a bounded
     *    number of relay-chosen ASCII digits can travel onward, and it is never
     *    written to any log.
     *
     * Zero-arg function, not a `StateFlow`, on purpose: no coroutines type is
     * exported to Swift, and both platforms already poll this class from their
     * 8–12 s health loops (exact same shape as [hasCompletedRelayRoundTrip]).
     */
    fun newerRelayVersion(): String? = newerRelayVersion

    /**
     * The update-nudge observer wrapped around every relay response by the
     * [httpClient] delegate. Returns [result] UNCHANGED — it is a pure
     * observer, and the compute is additionally try/caught so it can never turn
     * a successful relay call into a failure.
     *
     * The check-and-set is not atomic; two responses landing concurrently on
     * the very first round-trip can both evaluate. That race is benign — both
     * are equally "the first response", and the outcome is one of the two
     * headers, never a merge.
     */
    private fun observeRelayResponse(result: HttpResult): HttpResult {
        // The relay's `theme` header (RelayTheme): latched from every answer, own try so
        // it can never fail a relay call.
        try { RelayTheme.note(result.headers) } catch (_: Exception) { }
        if (!updateCheckDone && result.code > 0) {
            updateCheckDone = true
            newerRelayVersion = try {
                isNewerVersion(result.headers[UPDATE_NUDGE_HEADER_KEY], localAppVersion)?.render()
            } catch (_: Exception) {
                null
            }
        }
        return result
    }

    /**
     * Checks whether the relay server is reachable.
     * Any real HTTP response (even 404) means the server is up.
     * Only network-level failures return false.
     *
     * Deliberately NOT subject to the "move to new device" freeze gate: it is a bare
     * `GET /` carrying no capability and naming no inbox, and the old phone's QR /
     * waiting screen needs the same connectivity signal every other screen does.
     */
    fun isRelayReachable(): Boolean {
        // One health GET at a time per transport (see healthProbeLock): a loser
        // reports what the last completed probe saw rather than opening a second
        // stream onto the same rendezvous.
        val claimed = healthProbeLock.withLock {
            if (healthProbeInFlight) false else { healthProbeInFlight = true; true }
        }
        if (!claimed) return lastHealthProbeResult
        try {
            return probeRelayReachable()
        } finally {
            healthProbeLock.withLock { healthProbeInFlight = false }
        }
    }

    /** The probe itself; callers go through [isRelayReachable]'s in-flight gate. */
    private fun probeRelayReachable(): Boolean {
        // Each call opens a FRESH Tor onion stream (Connection: close); a single
        // stream can miss the v3 rendezvous under concurrent multi-device load even
        // when the relay is up (Android's Tor and the desktop's reach it fine at the
        // same time). Retry once on a fresh stream before reporting unreachable, so
        // one unlucky stream doesn't flip the reachability signal — the caller
        // additionally applies consecutive-miss hysteresis, so a genuine outage
        // still surfaces. Any real HTTP response (even 404) means the relay is up.
        // `attempt` counts BOOKED attempts only: one a NEWNYM abandoned is re-run
        // at once without consuming a slot (bounded by PROBE_NEWNYM_REPROBE_MAX).
        var attempt = 0
        var newnymReprobes = 0
        while (attempt < RELAY_HEALTH_ATTEMPTS) {
            // Connection-log panel: number every attempt so a user reading the
            // panel can see the probe cadence. Identifier-free by construction —
            // fixed phrases, the HTTP code, and elapsed seconds. NEVER the URL,
            // the host or `result.body` (see the CODE ONLY note below).
            val probeNo = ++healthProbeSeq
            val startedAtMs = currentTimeMillis()
            val startedAtMonoMs = warmRungNowMs()
            val epochAtStart = circuitResetEpoch
            val addressEpochAtStart = relayAddressEpoch
            try {
                // EXPLICIT budget (never the 60 s message-traffic default), and
                // COLD-AWARE: the first probes of a session get room to finish the
                // one-off descriptor fetch + rendezvous, then the latch drops us to
                // the tight steady-state budget. See relayProbeTimeoutSeconds.
                val timeout = relayProbeTimeoutSeconds(relayRoundTripCompleted)
                // cancelOnNewCircuit: an app-fired NEWNYM aborts this stream at
                // once (noteNewCircuitRequested) instead of letting it sit out
                // the budget on a retired circuit.
                val firstByte = probeFirstByteTimeoutSeconds(relayRoundTripCompleted)
                // RENDEZVOUS HEDGE: a cold attempt arms the one watcher; a hedge
                // that answers while this GET is blocked cancels it and hands its
                // answer back here (consumed below, under the hedge lock).
                if (!relayRoundTripCompleted) noteColdProbeAttemptStarted()
                val result = try {
                    httpClient.get(relayBaseUrl, emptyMap(), timeout, cancelOnNewCircuit = true, firstByteTimeoutSeconds = firstByte)
                } finally {
                    noteProbeAttemptEnded()
                }
                val hedgeCode = takeRendezvousHedgeAnswer()
                val elapsedMs = currentTimeMillis() - startedAtMs
                if (hedgeCode != null && result.code <= 0) {
                    // The hedge's own (real) relay answer ends this attempt: booked
                    // exactly as an answered probe — same PROBE_OK code, same latches.
                    return bookProbeAnswered(probeNo, hedgeCode, elapsedMs, viaHedge = true)
                }
                val firstByteTimedOut = firstByte > 0 && result.code <= 0 && result.firstByteTimeout
                val outcome = classifyProbeAttempt(
                    answered = result.code > 0,
                    newnymDuringAttempt = circuitResetEpoch != epochAtStart,
                    elapsedMs = elapsedMs,
                    timeoutSeconds = timeout,
                    firstByteTimedOut = firstByteTimedOut,
                )
                if (outcome == ProbeAttemptOutcome.ABANDONED_BY_NEWNYM) {
                    // Neither a timeout nor a success: NO bookkeeping at all — the
                    // NEWNYM rungs' run, the dark-run start, the in-flight result
                    // and lastProbedEpoch are left exactly as they were — and the
                    // attempt is re-run NOW on the fresh circuits. Fixed phrase +
                    // numbers, no code (uncoded lines never reach telemetry).
                    logAbandonedProbe(probeNo, elapsedMs, addressEpochAtStart)
                    if (newnymReprobes < PROBE_NEWNYM_REPROBE_MAX) newnymReprobes++ else attempt++
                    continue
                }
                lastProbedEpoch = epochAtStart
                attempt++
                if (outcome == ProbeAttemptOutcome.ANSWERED) {
                    return bookProbeAnswered(probeNo, result.code, elapsedMs, viaHedge = false)
                }
                // A transport failure that consumed (almost) the whole budget is a
                // timeout; anything quicker is a refused/broken stream. Both are
                // numbers-only lines.
                val isTimeout = outcome == ProbeAttemptOutcome.TIMEOUT
                // Feeds the cold-transport NEWNYM rung (shouldFireEarlyNewnym):
                // only a run of FULL-BUDGET timeouts is evidence of a wedged
                // introduction point; a fast failure is a broken transport and
                // breaks the run.
                // The warm rung (shouldFireWarmNewnym) reads the same run plus
                // the dark-run start recorded here.
                if (isTimeout) noteProbeTimedOut(startedAtMonoMs) else noteProbeFailedFast()
                ConnectionLog.append(
                    ConnectionLog.Kind.HEALTH,
                    if (isTimeout && firstByteTimedOut && !isFullBudgetProbeTimeout(elapsedMs, timeout))
                        // Fixed phrase + numbers. Same PROBE_TIMEOUT code — it
                        // is the same evidence, and the code set is relay-allowlisted.
                        "probe #$probeNo: no answer $firstByte s after the stream connected"
                    else if (isTimeout)
                        "probe #$probeNo: timeout after $timeout s"
                    else
                        "probe #$probeNo: no response in ${formatSeconds(elapsedMs)} s",
                    // The FAST failure used to carry NO code at all, so a
                    // connect made of broken streams reached the relay as a
                    // timeline with a hole in it — indistinguishable from a
                    // connect where the probe loop was simply not running. The
                    // two outcomes stay SEPARATE codes because they mean
                    // different things (and are acted on differently): a
                    // full-budget timeout is a wedged rendezvous and feeds the
                    // cold NEWNYM rung, a fast failure is a broken transport and
                    // breaks that run. PROBE_FAILED is sheddable by family,
                    // PROBE_TIMEOUT deliberately is not — see
                    // ConnectTelemetry.isSheddableProbeCode.
                    if (isTimeout) ConnectionLog.Code.PROBE_TIMEOUT else ConnectionLog.Code.PROBE_FAILED,
                )
                // The probe failed WITHOUT throwing — which is the only way it
                // ever fails in production: both actuals map a transport error
                // to HttpResult(code = -1, …) instead of propagating
                // (PlatformHttpClient.android.kt's catch-all; the iOS actual
                // returns the bridge's code verbatim). So the catch below never
                // fired and every relay/Tor health failure went UNRECORDED at
                // this layer — the failure path is logged here instead.
                //
                // CODE ONLY, deliberately: on Android `body` on this path is the
                // raw OkHttp exception message, and several of those embed the
                // request host ("unexpected end of stream on http://<onion>/…",
                // UnknownHostException) — writing that into the in-app log
                // buffer would partially deanonymize the relay, which the
                // never-reveal-the-relay rule forbids (the same reason the transport logs a host-free path).
                // The code alone distinguishes the outcomes that matter: -1 =
                // transport/Tor failure, 0 = no response at all.
                platformLogWarn(
                    LOG_TAG,
                    "relay probe failed (attempt $attempt/$RELAY_HEALTH_ATTEMPTS, budget=${timeout}s): code=${result.code}"
                )
            } catch (e: Exception) {
                // A hedge answer handed to an attempt that THREW is not booked
                // here; the hedge's class is adopted, so the re-run answers fast.
                takeRendezvousHedgeAnswer()
                // An exception thrown on an attempt a NEWNYM abandoned is booked
                // like any other abandon: not at all, and re-run now.
                if (circuitResetEpoch != epochAtStart) {
                    logAbandonedProbe(probeNo, currentTimeMillis() - startedAtMs, addressEpochAtStart)
                    if (newnymReprobes < PROBE_NEWNYM_REPROBE_MAX) newnymReprobes++ else attempt++
                    continue
                }
                lastProbedEpoch = epochAtStart
                attempt++
                // Retained for defense in depth: nothing throws here today, but
                // a bridge-holder misregistration on iOS raises IllegalState
                // from PlatformHttpClient.get. Class name only — an arbitrary
                // exception's message is not vetted for relay identifiers.
                platformLogWarn(
                    LOG_TAG,
                    "relay probe threw (attempt $attempt/$RELAY_HEALTH_ATTEMPTS): ${e::class.simpleName}"
                )
                // Not a full-budget timeout (and not vetted as one) — breaks the
                // cold rung's run, same as a fast failure above.
                noteProbeFailedFast()
                // Class name only, same rule as the log line above: an arbitrary
                // exception's MESSAGE is not vetted for relay identifiers.
                ConnectionLog.append(
                    ConnectionLog.Kind.HEALTH,
                    "probe #$probeNo: error ${e::class.simpleName}",
                    ConnectionLog.Code.PROBE_ERROR,
                )
            }
        }
        lastHealthProbeResult = false
        return false
    }

    /**
     * Books an ANSWERED probe attempt (a real relay answer, the probe's own or the
     * rendezvous hedge's) and returns true for the caller to return: the PROBE_OK
     * panel line (relay-allowlisted — the phrase is byte-identical on both paths
     * apart from the hedge suffix), the round-trip latch, the in-flight result, and
     * [lastProbedEpoch] moved to the CURRENT epoch — the relay is reachable, so
     * there is nothing left for a post-NEWNYM fast cycle to find out, whichever
     * circuit carried the answer.
     */
    private fun bookProbeAnswered(probeNo: Int, code: Int, elapsedMs: Long, viaHedge: Boolean): Boolean {
        ConnectionLog.append(
            ConnectionLog.Kind.HEALTH,
            "probe #$probeNo: $code in ${formatSeconds(elapsedMs)} s${if (viaHedge) " (rendezvous hedge)" else ""}",
            ConnectionLog.Code.PROBE_OK,
        )
        markRelayRoundTripCompleted()
        lastHealthProbeResult = true
        lastProbedEpoch = circuitResetEpoch
        noteProbeAnswered()
        return true
    }

    /** The uncoded panel line for an attempt a NEWNYM / address switch abandoned. The
     *  caller does the (deliberately absent) bookkeeping: re-run without a slot. */
    private fun logAbandonedProbe(probeNo: Int, elapsedMs: Long, addressEpochAtStart: Long) {
        ConnectionLog.append(
            ConnectionLog.Kind.HEALTH,
            abandonedProbePhrase(probeNo, elapsedMs, addressSwitched = relayAddressEpoch != addressEpochAtStart),
        )
    }

    /**
     * Builds a relay inbox URL, optionally with the blob-retention query
     * parameter the relay's `POST /inbox/{id}` accepts (`?ttl=<seconds>`,
     * server-side `coerceIn(1, maxTtlSeconds)`; absent ⇒ the relay's 24 h
     * default).
     *
     * [ttlSeconds] is CLAMPED to `1..RELAY_MAX_TTL_SECONDS` and rendered as bare
     * digits, so nothing a caller passes can inject structure into the URL. It is
     * a URL parameter ONLY — never part of the sealed envelope — so the wire
     * format, the AEAD-bound `ch`/`di` fields and the counter+epoch anti-replay
     * rules are completely untouched by it. `null` (a TEXT append) emits a
     * byte-identical URL to what has always been sent.
     *
     * What that paragraph misses, and why the value is
     * now UNIFORM: the ttl is METADATA. It rides the request line in the clear, so
     * a per-kind ttl is a per-kind label the padding buckets were meant to deny the
     * relay. `?ttl=604800` + `X-No-Push: 1` used to mean "group ROSTER or LEAVE,
     * nothing else". Every control append now passes
     * [CONTROL_APPEND_TTL_SECONDS]; do not add a second ttl value to the control
     * path without re-reading this note.
     */
    private fun validatedInboxUrl(
        inboxId: String,
        suffix: String = "",
        ttlSeconds: Long? = null,
    ): String {
        require(isValidInboxId(inboxId)) { "Invalid inbox ID format" }
        val base = "$relayBaseUrl/inbox/$inboxId$suffix"
        if (ttlSeconds == null) return base
        return base + "?ttl=" + ttlSeconds.coerceIn(1L, RELAY_MAX_TTL_SECONDS)
    }

    // -----------------------------------------------------------------------
    // Inbox creation — IRL pairing only
    // -----------------------------------------------------------------------

    /** A transient mint failure (a dropped Tor round-trip) — retried by [mintInbox]. */
    /** [reason] is a fixed phrase plus a class name / HTTP code — what the retry log prints. */
    private class MintTransientFailure(val reason: String, val rateLimited: Boolean = false) : Exception(reason)

    /** Remaining PoW-grind budget (ms), shared across one [mintInbox]'s solves. */
    private class PowBudget(var remainingMs: Long)

    /**
     * Mints a fresh inbox on the relay. CPU-bound for ~1-5 seconds while
     * solving the PoW; MUST be called from a background dispatcher. Returns null
     * (does NOT throw) if [abort] is signalled before a solution — the solver's
     * [PowSolveAborted] is caught internally and mapped to a null result.
     *
     * [abort] is honoured OUTSIDE the grind too: at the top of every transient
     * retry and inside the inter-retry backoff (see [sleepAbortable]). It is NOT
     * checked mid-flight of an individual HTTP leg — those are already bounded by
     * [MINT_HTTP_TIMEOUT_SECONDS] — so the worst-case overrun past a signalled
     * abort is one in-flight POST, not the whole retry ladder.
     *
     * Returns null on transport/protocol failure (logged); caller handles
     * UX retry. On success, the caller is responsible for:
     *   1. Persisting the inbox via [VaultDatabase.insertInboxId] with the
     *      appropriate direction and cap field populated. The readCap goes
     *      on the inbound record (we hold it). The writeCap is what we
     *      hand the peer in the IRL pairing QR.
     *   2. Discarding the writeCap from local memory once handed off, if
     *      you want to minimize on-device exposure (the peer is the only
     *      party that needs it).
     *
     * No contactId here — minting is independent of pairing. The bundle is
     * bound to a contact at vault-insert time after the QR exchange.
     *
     * Deliberately NOT subject to the "move to new device" freeze gate — this is
     * what mints the move's own TRANSFER inbox ([RelayMoveTransport.mintTransferInbox]),
     * which happens after `mig_frozen` is written by construction. The PAIRING mint
     * on top of it, [mintInboxPair], IS gated; there is no other caller.
     */
    fun mintInbox(
        abort: PowAbort = PowAbort { false },
        // How many mint grinds run concurrently, so the PoW solver splits
        // the core budget and doesn't oversubscribe. mintInboxPair runs its two
        // mints sequentially, so today every caller uses the default 1.
        concurrentGrinds: Int = 1,
    ): MintedInbox? {
        // Retry the whole handshake after a TRANSIENT failure — a dropped Tor
        // round-trip (the POST threw or returned code <= 0) OR a 429 rate-limit
        // (the relay saying "slow down"). Re-grinds across retries stay bounded
        // by [MINT_TOTAL_POW_BUDGET_MS], so retrying 429 can't be abused into
        // unbounded PoW. Genuinely terminal (return null, NOT retried): PoW
        // timeout, 507 inbox-limit, hostile difficulty, caller abort.
        //
        // One PoW-grind budget shared across every solve this mint runs (across
        // both the transient retries here and the re-solve loop in
        // mintInboxOnce), so a hostile relay can't multiply the per-solve cap.
        val powBudget = PowBudget(MINT_TOTAL_POW_BUDGET_MS)
        repeat(MAX_MINT_TRANSIENT_ATTEMPTS) { attempt ->
            // The caller's abort is polled by the PoW grind but was NOT
            // consulted by this loop or by the HTTP legs, so a mint that kept hitting
            // transient failures ran to its own exhaustion — 12 attempts × (up to two
            // 25 s POSTs + a 1.5-12 s backoff) — long past the deadline/cancel the
            // caller had already signalled (ReferralManager's ACCEPT_MINT_DEADLINE_MS,
            // AddContactScreen's user-cancel flag). Check it at the TOP of every
            // iteration so an abort raised during an attempt or a backoff stops the
            // next one, and use the SAME semantics the grind's own abort has here:
            // a quiet null, never a throw (see mintInboxOnce's PowSolveAborted arm).
            if (abort.shouldAbort()) {
                platformLog(LOG_TAG, "mintInbox: aborted before attempt ${attempt + 1}")
                return null
            }
            try {
                return mintInboxOnce(abort, powBudget, concurrentGrinds)
            } catch (e: MintTransientFailure) {
                // This message is OUR text (a fixed phrase + exception class / HTTP code,
                // built in mintInboxOnce), never transport or relay text.
                platformLogWarn(
                    LOG_TAG,
                    "mintInbox: transient (${e.reason}) — retry ${attempt + 1}/$MAX_MINT_TRANSIENT_ATTEMPTS",
                )
                if (attempt < MAX_MINT_TRANSIENT_ATTEMPTS - 1) {
                    // Backoff before the next attempt. A 429 means the relay is
                    // rate-limiting inbox creation, so back off LONGER (6-12s) to
                    // let its (short, ~10-15s) window clear without hammering it;
                    // a plain Tor-drop just needs the circuit to rotate (1.5-5s).
                    // Network/backoff time is NOT counted against the PoW budget,
                    // which independently caps grind — so this rides out a rate
                    // limit without enabling a hostile 429 CPU-DoS.
                    //
                    // ABORT-AWARE: a blocking sleep of up to 12 s per retry is the
                    // single biggest place a cancelled mint used to overrun, so it is
                    // slept in short chunks and cut short the moment the abort fires.
                    if (!sleepAbortable(
                            if (e.rateLimited) jitterMs(MINT_BACKOFF_RATE_LIMITED_BASE_MS, MINT_BACKOFF_RATE_LIMITED_SPREAD_MS)
                            else jitterMs(MINT_BACKOFF_TRANSIENT_BASE_MS, MINT_BACKOFF_TRANSIENT_SPREAD_MS),
                            abort,
                        )
                    ) {
                        platformLog(LOG_TAG, "mintInbox: aborted during backoff")
                        return null
                    }
                }
            }
        }
        platformLogWarn(LOG_TAG, "mintInbox: exhausted $MAX_MINT_TRANSIENT_ATTEMPTS transient retries")
        return null
    }

    /**
     * [sleepMillis] in [ABORT_SLEEP_CHUNK_MS] slices, polling [abort] between them.
     * Returns true if the whole delay elapsed, false if it was cut short because the
     * caller aborted — so the caller can bail immediately instead of finishing a
     * backoff nobody is waiting for any more.
     *
     * Chunked rather than interruptible because [sleepMillis] is a plain blocking
     * sleep on both platforms (no cancellation token to plumb), and the mint runs on
     * a blocking dispatcher. The chunk size bounds how long an abort can be ignored;
     * it is deliberately coarse enough that a 12 s backoff costs at most a dozen
     * cheap predicate calls.
     */
    private fun sleepAbortable(totalMs: Long, abort: PowAbort): Boolean {
        var remaining = totalMs
        while (remaining > 0) {
            if (abort.shouldAbort()) return false
            val chunk = if (remaining < ABORT_SLEEP_CHUNK_MS) remaining else ABORT_SLEEP_CHUNK_MS
            sleepMillis(chunk)
            remaining -= chunk
        }
        return true
    }

    /** What one leg of the mint handshake answered — see [classifyMintResponse]. */
    private sealed class MintStep {
        /** 201: the inbox (null = the body did not parse — terminal, as before). */
        class Minted(val inbox: MintedInbox?) : MintStep()
        /** 400 with a body: a (fresh) PoW challenge. */
        class Challenge(val body: String) : MintStep()
        /** Any other real status (507 inbox limit, …): terminal, no retry. Logged. */
        object Terminal : MintStep()
    }

    /**
     * The ONE response ladder both mint legs share ([leg] = "challenge fetch" or
     * "submit", so every phrase is the one each leg logged before). A transport drop
     * (code ≤ 0) and a 429 THROW [MintTransientFailure] — transient, retried with
     * backoff by [mintInbox] (the re-grind bounded by the shared PoW budget). CODE
     * ONLY in the log, like the relay probe: the body is never logged.
     */
    private fun classifyMintResponse(r: HttpResult, leg: String): MintStep = when {
        r.code == 201 && r.body != null -> MintStep.Minted(parseMintResponse(r.body))
        r.code == 400 && r.body != null -> MintStep.Challenge(r.body)
        r.code <= 0 -> throw MintTransientFailure("$leg transport drop (code=${r.code})")
        r.code == 429 -> throw MintTransientFailure("$leg rate-limited (429)", rateLimited = true)
        else -> {
            platformLogWarn(LOG_TAG, "mintInbox: $leg code=${r.code}")
            MintStep.Terminal
        }
    }

    private fun mintInboxOnce(
        abort: PowAbort,
        powBudget: PowBudget,
        concurrentGrinds: Int = 1,
    ): MintedInbox? {
        // Phase 1: ask for a challenge. No PoW headers, empty body. Under the
        // capability protocol the relay always answers 400 with the challenge
        // body — that 400 IS the control step, not an error.
        val challengeResult = try {
            httpClient.post(
                url = "$relayBaseUrl/inbox",
                body = ByteArray(0),
                contentType = CONTENT_TYPE,
                timeoutSeconds = MINT_HTTP_TIMEOUT_SECONDS,
            )
        } catch (e: Exception) {
            // A thrown POST is a Tor transport drop — transient, worth a retry.
            throw MintTransientFailure("challenge fetch threw: ${e::class.simpleName}")
        }
        var challengeBody: String = when (val step = classifyMintResponse(challengeResult, "challenge fetch")) {
            // Defensive: a relay with PoW disabled could 201 immediately.
            is MintStep.Minted -> return step.inbox
            is MintStep.Challenge -> step.body
            MintStep.Terminal -> return null
        }

        // Phase 2: solve the current challenge and submit. The relay may reject
        // a fresh solution (expired/spent/skew) with ANOTHER 400-challenge —
        // identical on the wire to the first. Re-solve the fresh challenge,
        // bounded by MAX_MINT_SOLVE_ATTEMPTS so a hostile relay can't spin us.
        repeat(MAX_MINT_SOLVE_ATTEMPTS) { attempt ->
            val challenge = parseChallenge(challengeBody) ?: return null

            // Each solve gets the smaller of the per-solve cap and what's left
            // of this mint's aggregate budget; the actual grind time is deducted
            // in `finally` (so a timeout/abort still counts) so re-solves and
            // transient retries can't multiply the per-solve cap. Once the budget
            // is spent, solveCap is 0 and solvePow times out at once → terminal.
            val solveCap = powBudget.remainingMs.coerceIn(0L, POW_MAX_SOLVE_MILLIS)
            val solveStart = TimeSource.Monotonic.markNow()
            val counter = try {
                solvePow(nonce = challenge.nonce, difficulty = challenge.difficulty, abort = abort, maxDurationMs = solveCap, concurrentGrinds = concurrentGrinds)
            } catch (e: PowDifficultyTooHigh) {
                // Hostile/over-budget difficulty — refuse rather than burn CPU.
                platformLogWarn(LOG_TAG, "mintInbox: refusing difficulty ${e.difficulty} (> $MAX_POW_DIFFICULTY_BITS)")
                return null
            } catch (e: PowSolveAborted) {
                platformLog(LOG_TAG, "mintInbox: PoW solve aborted")
                return null
            } catch (e: PowTimedOut) {
                // The grind hit its wall-clock cap — abandon this mint cleanly.
                platformLogWarn(LOG_TAG, "mintInbox: PoW exceeded ${e.budgetMs}ms budget, giving up")
                return null
            } catch (e: Exception) {
                platformLogError(LOG_TAG, "mintInbox: PoW failed: ${e::class.simpleName}")
                return null
            } finally {
                powBudget.remainingMs -= solveStart.elapsedNow().inWholeMilliseconds
            }

            val result = try {
                httpClient.post(
                    url = "$relayBaseUrl/inbox",
                    body = ByteArray(0),
                    contentType = CONTENT_TYPE,
                    headers = mapOf(
                        POW_TOKEN_HEADER   to challenge.token,
                        POW_COUNTER_HEADER to counter.toString(),
                    ),
                    timeoutSeconds = MINT_HTTP_TIMEOUT_SECONDS,
                )
            } catch (e: Exception) {
                // Submit threw — a Tor transport drop. Transient. If the relay
                // actually created the inbox before the response was lost, the
                // retry re-solves a fresh challenge and mints a new one; the
                // orphan simply expires unused — acceptable vs failing pairing.
                throw MintTransientFailure("submit threw: ${e::class.simpleName}")
            }

            when (val step = classifyMintResponse(result, "submit")) {
                is MintStep.Minted -> return step.inbox
                // Fresh challenge handed back — re-solve on the next iteration.
                is MintStep.Challenge -> {
                    platformLog(LOG_TAG, "mintInbox: solution rejected (attempt ${attempt + 1}), re-solving")
                    challengeBody = step.body
                }
                MintStep.Terminal -> return null
            }
        }

        platformLogWarn(LOG_TAG, "mintInbox: exhausted $MAX_MINT_SOLVE_ATTEMPTS solve attempts")
        return null
    }

    /**
     * Mints the two inboxes a pairing needs — the text inbox and the control inbox
     * (v7) — SEQUENTIALLY. Each is an independent two-request PoW handshake
     * ([mintInbox]); text first, then control. (3.0 mints no third, group inbox.)
     *
     * Null when either inbox could not be minted.
     *
     * The mints run one after the other ON PURPOSE rather than in parallel.
     * Each [mintInbox] grind already fans across every CPU core, so two
     * simultaneous grinds oversubscribe the cores — on a low-core or busy
     * device each grind then makes roughly half-speed progress, doubling its
     * wall-clock and pushing it toward the per-solve timeout
     * ([POW_MAX_SOLVE_MILLIS]). Serial minting keeps a single full-speed grind
     * on the cores at a time. It also short-circuits: if the text inbox can't be
     * minted there is no point grinding the control inbox.
     *
     * This is the SINGLE entry point both platforms call, so Android and iOS
     * mint identically.
     *
     * Suspends until both finish; the blocking grind/HTTP work runs on
     * [Dispatchers.Default], so a caller on the main thread is never blocked.
     * [abort] cancels the in-flight grind.
     */
    suspend fun mintInboxPair(
        abort: PowAbort = PowAbort { false },
    ): MintedInboxPair? = withContext(Dispatchers.Default) {
        // "Move to new device" FREEZE GATE. A PAIRING mint (this is the only caller
        // shape: add-contact + the referral accept) would create inbox rows the
        // exported bundle no longer contains, i.e. a contact that exists on the old
        // phone and nowhere else. `null` is what both callers already render as
        // "could not reach the relay". Note the single-inbox [mintInbox] is
        // deliberately NOT gated — it is what mints the move's own transfer inbox.
        if (moveFrozen("pairing mint")) return@withContext null
        // Don't spend PoW + fire mint POSTs into a cold circuit — wait (cheaply)
        // for the relay to answer first, so both inboxes mint on a warm circuit.
        // Best-effort: returns even if never warm (then we mint anyway, as before),
        // but bails immediately if the caller's deadline (abort) has already passed.
        if (abort.shouldAbort()) return@withContext null
        waitForRelayWarm(abort)
        // Mint the two inboxes SEQUENTIALLY with a short-circuit. Concurrent
        // minting (tried in 6a0c138) fires both mints' POST sequences at once;
        // on Tor's single constrained circuit that is observably UNRELIABLE — on
        // a physical device the cheap warm-gate GET reached the relay (404) but
        // the concurrent mint POSTs failed "could not reach the relay" for
        // minutes. Sequential is slower but far more reliable over Tor, and it
        // also removes both regressions the concurrent change introduced: a
        // terminal FIRST-inbox failure mints no control inbox (no orphan),
        // and only one PoW grind runs at a time (no core oversubscription).
        val main = mintInbox(abort) ?: return@withContext null
        // Honour the caller's deadline/cancel BETWEEN the two mints. The
        // first mint can legitimately consume the whole budget, and without this the
        // pair still paid a SECOND full mint (a PoW grind plus up to
        // MAX_MINT_TRANSIENT_ATTEMPTS handshakes) after the deadline had already
        // passed — the ~888 s worst case against ReferralManager's 480 s. Falls into
        // the same abandonment branch as a failed ctl mint, so the just-minted (and
        // still unshared) main inbox is destroyed rather than left parked.
        val ctl = if (abort.shouldAbort()) {
            platformLog(LOG_TAG, "mintInboxPair: aborted after the main mint — not minting ctl")
            null
        } else {
            mintInbox(abort)
        }
        if (ctl == null) {
            // The main inbox WAS minted but the pair is being abandoned. That
            // inbox is unpersisted and unshared — nobody but this call frame has ever
            // held its caps — so destroying it is unambiguous (nothing can be lost)
            // and it stops a failed pairing attempt from leaving a live, drainable
            // inbox parked on the relay for its idle-TTL year. Best-effort: a failed
            // DELETE just leaves the orphan we already had.
            deleteInbox(main.inboxId, main.readCapability)
            return@withContext null
        }
        MintedInboxPair(main, ctl)
    }

    /**
     * Blocks (on the calling background dispatcher) until a cheap relay probe
     * succeeds — i.e. there's a live Tor circuit to the relay — or until either
     * [WARM_PROBE_MAX_WAIT_MS] elapses or [abort] fires. See [WARM_PROBE_TIMEOUT_
     * SECONDS] for the rationale: this front-loads the cheap "is the circuit up?"
     * check so the expensive mint runs on a warm circuit. Returns true once warm,
     * false on timeout/abort (the caller still proceeds to mint — best effort).
     */
    private fun waitForRelayWarm(abort: PowAbort): Boolean {
        // Already proven warm on this transport (the latch is monotonic for its
        // lifetime) — skip the redundant probe round-trip this gate would otherwise
        // pay before EVERY pair mint, even on a session whose health loop / earlier
        // mint already completed the one-off descriptor fetch + rendezvous.
        if (hasCompletedRelayRoundTrip()) return true
        val started = TimeSource.Monotonic.markNow()
        fun withinWarmBudget() = started.elapsedNow().inWholeMilliseconds < WARM_PROBE_MAX_WAIT_MS
        var probe = 0
        while (withinWarmBudget() && !abort.shouldAbort()) {
            val warm = try {
                httpClient.get(relayBaseUrl, timeoutSeconds = WARM_PROBE_TIMEOUT_SECONDS).code > 0
            } catch (_: Exception) {
                false
            }
            if (warm) {
                // Same evidence the health probe latches on: a completed .onion
                // round-trip (see hasCompletedRelayRoundTrip). It is also the same
                // request, so it refreshes the verdict a concurrent health probe
                // would hand a loser (see healthProbeLock) — the mint gate and the
                // health loop must never disagree about the relay being lit.
                markRelayRoundTripCompleted()
                lastHealthProbeResult = true
                if (probe > 0) platformLog(LOG_TAG, "mint warm-gate: circuit up after ${probe + 1} probe(s)")
                return true
            }
            probe++
            // Brief jittered backoff between probes so a flaky guard has time to
            // rotate; cheap GETs, so this isn't a CPU/PoW cost. Bail early if the
            // remaining budget is short rather than oversleeping past the cap.
            if (withinWarmBudget() && !abort.shouldAbort()) {
                sleepMillis(jitterMs(WARM_GATE_POLL_BASE_MS, WARM_GATE_POLL_SPREAD_MS))
            }
        }
        platformLogWarn(LOG_TAG, "mint warm-gate: relay not warm after $probe probe(s) — minting anyway")
        return false
    }

    /** A relay-issued PoW challenge, parsed from the 400 body of POST /inbox. */
    internal class PowChallenge(val nonce: String, val token: String, val difficulty: Int)

    /**
     * Parses the relay's 400 PoW-challenge body. Pragmatic regex, matching the
     * rest of this file. Expected shape (extra fields ignored):
     *
     *   {"error":"…","nonce":"<b64url>","token":"<opaque>","difficulty":N,
     *    "ttlSeconds":N,"algorithm":"sha256","preimage":"nonce:counter"}
     *
     * We need exactly three fields: [nonce] (preimage input, used verbatim),
     * [token] (echoed back unmodified), and [difficulty] (grind target).
     * Returns null on any structural mismatch.
     */
    internal fun parseChallenge(body: String): PowChallenge? = try {
        // Parse via the non-regex depth-1 scanner (parseTopLevelJson),
        // like every envelope/control parser. This is the PRE-AUTH mint handshake on
        // a relay-controlled body, and Kotlin/Native's regex engine is the exact
        // crash-prone path the codebase moved all other parsers off. Same fields,
        // same validation.
        // Via the guarded entry point — this is the PRE-AUTH handshake, so a
        // body that is over the parse bounds (or that kills the scanner) must fail
        // the mint exactly like a malformed one, never the process. null ⇒ every
        // field below reads as absent ⇒ the "malformed or unsafe" branch.
        val m = parseRelayJsonOrNull(body)
        val nonce = m?.get("nonce")?.takeIf { it.isString }?.text
        val token = m?.get("token")?.takeIf { it.isString }?.text
        val diff  = m?.get("difficulty")?.text?.toIntOrNull()
        // Reject control chars (CR/LF/etc.) in relay-controlled fields: the token
        // is echoed verbatim into the X-PoW-Token HTTP header, so a hostile relay
        // embedding CRLF could inject headers/requests on the iOS raw-HTTP
        // transport (OkHttp rejects such values on Android).
        // Bound the LENGTH too — these relay-controlled fields are echoed
        // verbatim into HTTP headers, so an unbounded token/nonce is a parse /
        // header-amplification vector (caps are already length-capped; PoW fields
        // weren't). 256 is far above any legitimate value.
        fun fieldSafe(s: String) = s.length <= MAX_POW_FIELD_LEN && s.none { it.code < 0x20 || it.code == 0x7F }
        if (nonce != null && token != null && diff != null &&
            fieldSafe(token) && fieldSafe(nonce)) {
            PowChallenge(nonce = nonce, token = token, difficulty = diff)
        } else {
            platformLogWarn(LOG_TAG, "mintInbox: malformed or unsafe challenge body")
            null
        }
    } catch (e: Exception) {
        platformLogError(LOG_TAG, "mintInbox: challenge parse failed: ${e::class.simpleName}")
        null
    }

    /**
     * Parses the relay's 201 POST /inbox response. Uses the non-regex depth-1
     * scanner (parseTopLevelJson), like every other parser; this
     * is a pre-auth relay-controlled body. The expected shape is:
     *
     *   {"inboxId":"…","readCapability":"…","writeCapability":"…","expiresAt":N}
     *
     * Both capabilities are shape-checked ([isValidCapability]) so a malformed
     * or truncated relay response can't seed an unusable contact (the
     * old parser accepted any non-empty cap). Returns null on any structural
     * mismatch — caller logs and bails.
     */
    private fun parseMintResponse(body: String): MintedInbox? = try {
        // Guarded entry point, same reason as [parseChallenge] — pre-auth,
        // relay-controlled, and a refusal must read as "malformed response body".
        val m   = parseRelayJsonOrNull(body)
        val id  = m?.get("inboxId")?.takeIf { it.isString }?.text
        val rc  = m?.get("readCapability")?.takeIf { it.isString }?.text
        val wc  = m?.get("writeCapability")?.takeIf { it.isString }?.text
        val ex  = m?.get("expiresAt")?.text?.toLongOrNull()
        if (id != null && rc != null && wc != null && ex != null &&
            isValidInboxId(id) && isValidCapability(rc) && isValidCapability(wc)
        ) {
            MintedInbox(inboxId = id, readCapability = rc, writeCapability = wc, expiresAt = ex)
        } else {
            platformLogWarn(LOG_TAG, "mintInbox: malformed response body")
            null
        }
    } catch (e: Exception) {
        platformLogError(LOG_TAG, "mintInbox: parse failed: ${e::class.simpleName}")
        null
    }

    // -----------------------------------------------------------------------
    // Send — into the peer's inbox using their writeCap
    // -----------------------------------------------------------------------

    /**
     * Sends a message to the contact's outbound inbox (the inbox THEY
     * minted on their device and gave us via QR). Requires the peer's
     * writeCap on the outbound [InboxIdRecord].
     *
     * [noPush] is the sender's opt-in-push-suppression choice (docs/RELAY_SPEC.md,
     * `X-No-Push`): when true, the outbound append carries `X-No-Push: 1` so the relay
     * skips the contentless wake-push it would otherwise enqueue for a
     * registered destination inbox. Default false = the relay's normal push
     * (unaffected by whether the recipient has push registered at all).
     */
    fun sendMessage(contactId: String, plaintext: String, noPush: Boolean = false): Boolean =
        sendEnvelope(contactId, plaintext, extraFieldsJson = "", noPush = noPush)

    /**
     * Announces OUR inbound inboxes to the peer, in-band:
     * `{"ib":…,"wc":…[,"cib":…,"cwc":…],"rv":"2"}` inside the
     * AEAD envelope with control kind "inbox" (no group id).
     *
     * This is what makes the instant-QR pairing flow close: the first QR a
     * device shows carries only its secret half (so it renders with no mint
     * wait), and the device that scanned the peer's FULL code delivers its
     * own (inboxId, writeCap) through the peer's inbox afterwards. The
     * announce is authenticated by the pairwise AEAD and replay-protected by
     * the normal counters, so a peer can only ever (re)direct THEIR OWN
     * channel — it also doubles as an inbox-rotation mechanism.
     *
     * [peerWriteCap] is the write capability the PEER will use on our inbox
     * (from our own mint result — held in memory at pairing time; it is not
     * persisted in the vault). Each pair is optional and only "at least one complete
     * pair" is required. 3.0 announces no group inbox: an announce never carries
     * `gib`/`gwc` (the per-contact group inbox is gone).
     *
     * PUSH IS ALWAYS SUPPRESSED here — there is no `noPush` parameter to
     * override it (removed: the one shipped Swift caller no longer passes
     * one — see the send below, and the per-kind noPush table in
     * PushRegistration.kt).
     */
    fun sendInboxAnnounce(
        contactId: String,
        // OPTIONAL: our own inbound WRITE cap is never persisted (it is held in RAM at
        // pairing only). Both-or-neither.
        myInboxId: String?,
        peerWriteCap: String?,
        // Our CONTROL inbox pair (v7) — optional so pre-v7 callers/tests
        // still work; both-or-neither, like everywhere else.
        myCtlInboxId: String? = null,
        peerCtlWriteCap: String? = null,
    ): Boolean {
        fun pairOk(id: String?, cap: String?, what: String): Boolean {
            if ((id == null) != (cap == null)) {
                platformLogWarn(LOG_TAG, "inbox announce refused: half-present $what pair")
                return false
            }
            if (id != null && cap != null && (!isValidInboxId(id) || !isValidCapability(cap))) {
                platformLogWarn(LOG_TAG, "inbox announce refused: malformed $what inbox/cap")
                return false
            }
            return true
        }
        if (!pairOk(myInboxId, peerWriteCap, "text")) return false
        if (!pairOk(myCtlInboxId, peerCtlWriteCap, "ctl")) return false
        val textPart = if (myInboxId != null && peerWriteCap != null) {
            """"ib":${jsonEscape(myInboxId)},"wc":${jsonEscape(peerWriteCap)}"""
        } else ""
        val ctlPart = if (myCtlInboxId != null && peerCtlWriteCap != null) {
            """"cib":${jsonEscape(myCtlInboxId)},"cwc":${jsonEscape(peerCtlWriteCap)}"""
        } else ""
        val pairs = listOf(textPart, ctlPart).filter { it.isNotEmpty() }
        if (pairs.isEmpty()) {
            // An announce that declares nothing is not a message; the receiver would
            // drop it anyway (see [applyInboxAnnounce]'s "at least one pair" rule).
            platformLogWarn(LOG_TAG, "inbox announce refused: no complete pair to announce")
            return false
        }
        // The optional role-rule marker. Unconditional (this build always
        // runs rule v2) and LAST, so the existing fields are byte-identical for any
        // reader; every older parser reads bodies field-by-field through
        // [firstStringFieldAnywhere] and simply never asks for it. Costs 10 bytes inside a
        // padded envelope, i.e. nothing on the wire.
        val body = "{" + pairs.joinToString(",") +
            ""","$ROLE_RULE_FIELD":${jsonEscape(ROLE_RULE_V2)}}"""
        return sendEnvelope(
            contactId, "",
            extraFieldsJson = ""","k":${jsonEscape(CONTROL_KIND_INBOX)},"b":${jsonEscape(body)}""",
            chan = Chan.CTL,
            // An announce rewrites the PEER's routing, so
            // once the text ratchet is live it MUST ride the ratchet (still posted
            // to the control inbox) — the static sharedSecret key has no
            // post-compromise security, and a vault image would otherwise let an
            // attacker redirect the peer forever. See sendEnvelopeSerialized.
            announce = true,
            // UNCONDITIONALLY suppressed, not merely defaulted: inbound CONTROL
            // inboxes are now part of the push surface ([allPushableInboxes]), and
            // an announce is silent pairing maintenance — both users are already
            // in-app finishing a QR exchange, so a wake buys nothing and an APNs
            // wake is an ALERT push (visible banner + sound), not a silent one.
            // Forced here rather than left to the caller because the one shipped
            // Swift caller passes `noPush: false` explicitly.
            noPush = true,
            // Every control append carries the SAME ttl, so the retention hint
            // stops being a plaintext kind classifier. An announce is rare and small;
            // the extra retention buys the relay nothing it does not already hold.
            ttlSeconds = CONTROL_APPEND_TTL_SECONDS,
        )
    }

    /**
     * Sends a relay-group CONTROL message to one contact ([GROUP_V2_CONTROL_KINDS]), sealed
     * on the ratchet like every send but the channel-lost notice. [bodyJson] is carried as
     * an escaped JSON string in the "b" field so the pragmatic regex envelope parser never
     * has to handle nested JSON structure.
     */
    internal fun sendGroupControl(
        contactId: String,
        groupId: String,
        kind: String,
        bodyJson: String,
        membershipHash: String,
        noPush: Boolean = false,
        // Relay retention override (`?ttl=`), same affordance as [sendDirectControl].
        // null = the relay's 24 h default.
        ttlSeconds: Long? = null,
    ): Boolean = sendEnvelope(
        contactId, "",
        extraFieldsJson = ""","g":${jsonEscape(groupId)},"h":${jsonEscape(membershipHash)},"k":${jsonEscape(kind)},"b":${jsonEscape(bodyJson)}""",
        chan = Chan.CTL,
        noPush = noPush,
        ttlSeconds = ttlSeconds,
    )

    /**
     * Sends a DIRECT (non-group) control message — used by ReferralManager for
     * the relayed referral handshake (referral.md). Same envelope shape as the
     * inbox announce (`"k"`/`"b"`, no group id), on the control channel.
     *
     * [noPush] defaults to `false` (= the relay may fire its contentless wake for
     * a push-registered destination inbox). That default is now LOAD-BEARING
     * rather than incidental: since inbound CONTROL inboxes joined the push
     * surface ([allPushableInboxes]), a control kind's wake behaviour is a
     * per-kind product decision made at the CALL SITE — the referral offer/accept
     * legs deliberately wake (they are the half of an introduction the user is
     * waiting on), while the screenshot notice deliberately does not. Every
     * caller states its choice explicitly; see the per-kind table in
     * PushRegistration.kt.
     *
     * [ttlSeconds] asks the relay to retain this blob for that long instead of
     * its 24 h default (`?ttl=`, clamped in [validatedInboxUrl]). `null` = today's
     * behaviour. Referral passes 7 days so the blob cannot expire while the
     * handshake record that consumes it is still alive.
     */
    fun sendDirectControl(
        contactId: String,
        kind: String,
        bodyJson: String,
        noPush: Boolean = false,
        ttlSeconds: Long? = null,
    ): Boolean = sendEnvelope(
        contactId, "",
        extraFieldsJson = ""","k":${jsonEscape(kind)},"b":${jsonEscape(bodyJson)}""",
        chan = Chan.CTL,
        noPush = noPush,
        ttlSeconds = ttlSeconds,
        statusNotice = isRat2StatusNoticeKind(kind),
        channelLost = kind == CONTROL_KIND_CHANNEL_LOST,
    )

    /**
     * Tells [contactId] that we just took a screenshot of their 1:1 conversation
     * ([CONTROL_KIND_SCREENSHOT]). Body-less: the pairwise channel is the
     * attribution, and the receiver stamps its own local time.
     *
     * BEST-EFFORT, FIRE-AND-FORGET. It rides the ordinary control-envelope
     * pipeline — same AEAD, same counter+epoch anti-replay, same `ch`/`di`
     * binding, same padding buckets, same transient-retry — and returns whether
     * the relay accepted the append purely so tests/logs can see it. A caller
     * must NEVER surface a `false` as a conversation error: a lost notice costs
     * only the notice. Blocking (network) — call from a background dispatcher,
     * like every other send.
     *
     * Non-throwing: any failure below (no contact, no inbox, transport) is already
     * a `false` from [sendEnvelope]; the catch is belt-and-braces so a notice can
     * never take down the caller's send flow.
     *
     * Push is SUPPRESSED (`noPush`): a screenshot notice must not wake the peer's
     * device or produce a "new message" banner for something that is not a
     * message. Moot on a v7
     * pairing (push tokens are registered on inbound TEXT inboxes only, so the
     * relay pushes nothing for a control append) — it matters on the pre-v7
     * fallback, where control traffic rides the main text inbox.
     */
    fun sendScreenshotNotice(contactId: String): Boolean = try {
        // Uniform control ttl (see [CONTROL_APPEND_TTL_SECONDS]). A notice the
        // peer drains days late is still a true statement and is expiry-anchored on
        // THEIR receive clock (ScreenshotNoticeStore), so retention cannot resurrect
        // a notice that already aged out on the receiver.
        sendDirectControl(contactId, CONTROL_KIND_SCREENSHOT, "{}", noPush = true, ttlSeconds = CONTROL_APPEND_TTL_SECONDS)
    } catch (e: Exception) {
        platformLogWarn(LOG_TAG, "screenshot notice send failed: ${e::class.simpleName}")
        false
    }

    /**
     * Tells [contactId] whether this device is at the MAXIMUM protection tier
     * ([CONTROL_KIND_PLEVEL], body per [MaximumShieldPolicy.bodyFor]). Only ever
     * called by [MaximumShield.reconcile], which decides WHEN (steady state sends
     * nothing). Same pipeline and the same contract as [sendScreenshotNotice]:
     * push-suppressed, uniform control TTL, best-effort, non-throwing, blocking.
     */
    fun sendMaximumAnnouncement(contactId: String, max: Boolean): Boolean = try {
        sendDirectControl(contactId, CONTROL_KIND_PLEVEL, MaximumShieldPolicy.bodyFor(max), noPush = true, ttlSeconds = CONTROL_APPEND_TTL_SECONDS)
    } catch (e: Exception) {
        platformLogWarn(LOG_TAG, "level announcement send failed: ${e::class.simpleName}")
        false
    }

    /**
     * Applies a received [CONTROL_KIND_PLEVEL] announcement. The contact must still
     * exist (a delete during a poll must not resurrect its `plvl-*` rows); everything
     * else — the tier gate, strict payload validation, the convergence rule — is
     * [MaximumShield.onAnnouncement]. Never throws.
     */
    private fun applyMaximumAnnouncement(contactId: String, body: String?) {
        val shield = maximumShield ?: return
        try {
            if (!contactExists(contactId)) return
            shield.onAnnouncement(contactId, body)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "level announcement not applied: ${e::class.simpleName}")
        }
    }

    /**
     * One send's out-of-band status, for the caller that needs more than a
     * Boolean. Today exactly one does: [sendMessageWithOutcome] reads
     * [transportFailed] to tell "the relay was unreachable" from any other failure.
     * [inboxGone] is still set on a relay 404 but nothing reads it since 3.0 (its
     * reader was 2.0's group-inbox fallback, gone with the group inbox).
     *
     * An out-parameter rather than a richer return type on purpose: every one of
     * [sendEnvelopeSerialized]'s dozen refusal paths already returns `false`, and
     * re-shaping all of them would be a large hunk across the single most
     * security-critical function here for one caller's benefit.
     */
    private class SendStatus {
        /** The relay answered 404 for the destination inbox (gone / wrong cap /
         *  locked — the relay collapses all three). Never set by a transport
         *  failure, a local refusal or any other status. */
        var inboxGone: Boolean = false
        /** [postWithTransientRetry] returned null: every attempt died on the
         *  transport (threw / no HTTP status) or the transport was known down.
         *  Never set by a relay response of any status or by a local refusal. */
        var transportFailed: Boolean = false
    }

    // -----------------------------------------------------------------------
    // A relay 404 on a SEND is evidence that the peer's inbox is gone
    // ([PeerInboxGonePolicy] holds the rule and its bounds). Fed by the two POST
    // sites ([sendEnvelopeSerialized], [postRat2Wire]); read by every queued
    // item that re-drives on failure, which ends its retry on a GONE verdict instead
    // of re-POSTing to a missing inbox for the life of its record.
    // -----------------------------------------------------------------------

    /** Clock for the send-404 evidence; injectable for tests (production: wall clock). */
    internal var peerInboxEvidenceClockMs: () -> Long = { currentTimeMillis() }

    /**
     * When the relay last PROVED it holds our state: an authenticated 2xx on one of
     * our existing inboxes (a drain, a control peek, a batch-peek count) or an
     * accepted append to an existing peer inbox — never a mint, which an emptied
     * relay also answers. RAM-only, per transport. A 404 counts as evidence only within
     * [PeerInboxGonePolicy.RELAY_PROOF_MAX_AGE_MS] of it — a relay that came back with
     * an empty shell table 404s our own inboxes too and so never refreshes it.
     */
    @Volatile
    private var relayProvedOurStateAtMs: Long = Long.MIN_VALUE

    private fun noteRelayProvedOurState() {
        relayProvedOurStateAtMs = peerInboxEvidenceClockMs()
    }

    private fun relayRecentlyProvedOurState(now: Long): Boolean {
        val at = relayProvedOurStateAtMs
        return at != Long.MIN_VALUE && now >= at && now - at <= PeerInboxGonePolicy.RELAY_PROOF_MAX_AGE_MS
    }

    /**
     * Records what the relay answered to one append on [inboxId] (a PEER's inbox).
     * 2xx clears that inbox's evidence; a 404 may count (see [PeerInboxGonePolicy]);
     * a transport failure or any other status changes nothing. Runs inside the
     * per-contact send lock, so two sends to one contact never race the row. Never
     * writes for a contact deleted mid-send (that would resurrect a purged key).
     * Best effort; never throws. Log lines carry counts only.
     */
    private fun notePeerInboxAnswer(contactId: String, inboxId: String, result: HttpResult?) {
        if (result == null) return
        try {
            val now = peerInboxEvidenceClockMs()
            if (result.isSuccess) noteRelayProvedOurState()
            if (!result.isSuccess && result.code != 404) return
            val key = PeerInboxGonePolicy.keyFor(contactId)
            val raw = databaseManager.getMeta(key)
            if (raw == null && result.isSuccess) return   // steady state: one keyed read
            val before = PeerInboxGonePolicy.decode(raw)
            val tag = PeerInboxGonePolicy.inboxTag(inboxId)
            val after = if (result.isSuccess) {
                PeerInboxGonePolicy.afterAccepted(before, tag)
            } else {
                PeerInboxGonePolicy.afterNotFound(before, tag, now, relayRecentlyProvedOurState(now))
            }
            if (after === before) return
            if (!contactExists(contactId)) return
            val encoded = PeerInboxGonePolicy.encode(after)
            if (encoded == null) databaseManager.deleteMeta(key) else databaseManager.putMeta(key, encoded)
            if (!result.isSuccess) {
                val count = after.firstOrNull { it.tag == tag }?.count ?: 0
                if (count >= PeerInboxGonePolicy.GONE_AFTER_COUNTED_404S) {
                    platformLogWarn(LOG_TAG, "peer inbox answered 404 on repeated sends — automatic retries to it end")
                } else {
                    platformLogWarn(LOG_TAG, "peer inbox answered 404 on a send ($count of ${PeerInboxGonePolicy.GONE_AFTER_COUNTED_404S})")
                }
            }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "send-404 evidence not recorded: ${e::class.simpleName}")
        }
    }

    /**
     * The verdict for the next AUTOMATIC send to [contactId] on [chan] — the
     * destination row resolved exactly as [sendEnvelopeSerialized] resolves it (a
     * missing non-MAIN row falls back to MAIN). Fails toward
     * [PeerInboxVerdict.SEND] on any read error or a missing row. For re-drive
     * loops only: a user-initiated send never consults it.
     */
    internal fun peerInboxVerdict(contactId: String, chan: Chan = Chan.CTL): PeerInboxVerdict = try {
        val raw = databaseManager.getMeta(PeerInboxGonePolicy.keyFor(contactId))
        if (raw == null) {
            PeerInboxVerdict.SEND
        } else {
            val row = (if (chan == Chan.MAIN) null else databaseManager.getInboxIdForContact(contactId, chan.outDir))
                ?: databaseManager.getInboxIdForContact(contactId, "outbound")
            if (row == null) PeerInboxVerdict.SEND
            else PeerInboxGonePolicy.verdict(
                PeerInboxGonePolicy.decode(raw), PeerInboxGonePolicy.inboxTag(row.inboxId), peerInboxEvidenceClockMs(),
            )
        }
    } catch (_: Exception) {
        PeerInboxVerdict.SEND
    }

    /** [peerInboxVerdict] on the CONTROL channel, for callers outside this file's
     *  [Chan] (the control-kind re-drives). */
    internal fun controlInboxVerdict(contactId: String): PeerInboxVerdict = peerInboxVerdict(contactId, Chan.CTL)

    private fun sendEnvelope(
        contactId: String,
        plaintext: String,
        // Extra envelope fields as a PRE-ESCAPED JSON fragment, spliced verbatim
        // between the fixed fields and "m": either "" or a fragment that STARTS WITH a
        // comma (`,"g":…,"h":…`, `,"k":…,"b":…`). Group fields, control kind/body —
        // and, on the ratchet branch, the cap adverts prepended to it.
        extraFieldsJson: String,
        // Which of the pairing's two channels this envelope belongs to. CTL falls
        // back to MAIN when the peer has no control outbound row (a shape from before
        // the control channel), and the row, the counter space and the sealed `ch`
        // tag then ALL come from the channel actually used.
        chan: Chan = Chan.MAIN,
        // docs/RELAY_SPEC.md `X-No-Push`: sender-side push suppression for this one append.
        noPush: Boolean = false,
        // Relay blob-retention override (`?ttl=`), URL-only — see
        // [validatedInboxUrl]. null = the relay's default.
        ttlSeconds: Long? = null,
        // This envelope is an inbox announce — the one control kind that is
        // allowed (and, once dr-on, required) to take the ratchet branch.
        announce: Boolean = false,
        // @see SendStatus
        status: SendStatus? = null,
        // A status notice ([isRat2StatusNoticeKind]): rides the ratchet for a RAT2 contact.
        statusNotice: Boolean = false,
        // The channel-lost notice: the one kind still sent static, to any contact.
        channelLost: Boolean = false,
    ): Boolean {
        // "Move to new device" FREEZE GATE. THE single choke point for every
        // contact-facing send — [sendMessage], [sendInboxAnnounce],
        // [sendGroupControl] (group control + the membership redrive),
        // [sendDirectControl] (referral handshake) and [sendScreenshotNotice] all
        // funnel through here — so one check covers all of them and none of them can
        // advance the sending ratchet chain after `mig_frozen` is written.
        //
        // Placed BEFORE the send lock and before any vault read, so a frozen send
        // costs nothing and can neither bump the outbound counter nor step the
        // ratchet. `false` is exactly what every caller already handles as "the relay
        // refused it" (the UI shows "not sent"); nothing here throws.
        if (moveFrozen("send")) return false
        // Serialize all sends to this contact (1:1 / group /
        // control all funnel through here) so POST order == counter order. See
        // sendOrderLock for why this is safe against the receive path + deadlock.
        val sent = sendOrderLock(contactId).withLock {
            sendEnvelopeSerialized(contactId, plaintext, extraFieldsJson, chan, noPush, ttlSeconds, announce, status, statusNotice, channelLost)
        }
        // RAT2: a send refused for readiness may have asked for the held announce to go
        // again; it is sent here, after the lock is released (it takes the lock itself).
        resendHeldRat2AnnounceIfAsked(contactId)
        return sent
    }

    private fun sendEnvelopeSerialized(
        contactId: String,
        plaintext: String,
        extraFieldsJson: String,
        chan: Chan,
        noPush: Boolean = false,
        ttlSeconds: Long? = null,
        announce: Boolean = false,
        status: SendStatus? = null,
        statusNotice: Boolean = false,
        channelLost: Boolean = false,
    ): Boolean {
        // Freeze gate again, one layer in. [sendEnvelope] is the only caller today,
        // so this is redundant BY DESIGN: it is what keeps a future direct caller of
        // the serialized path (a new send kind, a refactor that skips the lock
        // wrapper) from re-opening the fork hazard silently. One volatile read.
        if (moveFrozen("send")) return false
        // Do NOT log the plaintext length — the padding scheme hides message
        // length from observers; logging the exact char count would defeat it
        // for that record.
        platformLog(LOG_TAG, "sendMessage (${chan.logLabel})")
        val contact = databaseManager.getContact(contactId)
        if (contact == null) { platformLogWarn(LOG_TAG, "send: no contact"); return false }
        // [contact] is a FRESH decode (both actuals) carrying the pairing secret; it is
        // used only inside this send (the static key below, the ratchet branch), so its
        // copy is wiped on every exit instead of waiting for GC.
        try {
            // Channel selection, ONE decision for all five derived values (see [Chan]):
            // a non-MAIN channel wants its own outbound row; absent (a pre-v7 shape) it
            // falls back to MAIN, and the
            // counter space and the sealed `ch` tag below then come from the channel
            // ACTUALLY used, never from the one the caller asked for.
            val wantedRecord =
                if (chan == Chan.MAIN) null else databaseManager.getInboxIdForContact(contactId, chan.outDir)
            val useChan = if (wantedRecord != null) chan else Chan.MAIN
            val inboxRecord = wantedRecord ?: databaseManager.getInboxIdForContact(contactId, "outbound")
            if (inboxRecord == null) { platformLogWarn(LOG_TAG, "send: no outbound inbox"); return false }
            val writeCap = inboxRecord.cap
            if (writeCap.isNullOrEmpty()) {
                platformLogWarn(LOG_TAG, "outbound inbox has no writeCap — re-pair required")
                return false
            }
            // Defense-in-depth: validate the STORED cap (not just rotated ones)
            // before it goes into the X-Write-Capability header, so a corrupt/legacy
            // row with control chars can never reach raw HTTP/1.1 header
            // construction (CRLF/header injection).
            if (!capValidForHeader(writeCap)) {
                platformLogWarn(LOG_TAG, "outbound writeCap fails header validation — refused")
                return false
            }
            // Validate the inbox ID up-front. validatedInboxUrl() throws on
            // a legacy/corrupt ID and is called only AFTER the anti-replay counter
            // is bumped+persisted below — so without this guard every failed send
            // to such a contact would permanently inflate the counter.
            if (!isValidInboxId(inboxRecord.inboxId)) {
                platformLogWarn(LOG_TAG, "outbound inbox ID not valid — re-pair required")
                return false
            }
            // Reject an over-ceiling message BEFORE any crypto
            // or counter bump — but check the SERIALIZED envelope, not the raw plaintext.
            // A single source byte can escape to \uXXXX (6×) via jsonEscape, so a raw size
            // that passed the old `raw + 128 <= cap` check could still overflow padMessage
            // AFTER escaping — failing the send while an already-persisted anti-replay
            // counter stays bumped (spurious loss + wasted counter on pathological input).
            // epoch/channelTag are hoisted so this probe mirrors the real envelope built
            // below; Long.MAX_VALUE placeholders for the not-yet-known counter/timestamp
            // make it a strict upper bound (real digits are never wider).
            val epoch = messageEpoch(contact.sharedSecret)
            val channelTag = useChan.tag
            // The capability advert every envelope carries (see
            // [CTL_RATCHET_CAP_FIELD]). In the size probe too, so the probe stays a strict
            // upper bound on the legacy envelope; the ratchet envelope (which may add the
            // ≤ 27-byte watermark) drops e/c/ch/di, so it is always smaller than this.
            val capAdvert = ""","$CTL_RATCHET_CAP_FIELD":"1""""
            val sizeProbeEnvelope =
                """{"e":${jsonEscape(epoch)},"c":${Long.MAX_VALUE},"t":${Long.MAX_VALUE},"ch":"$channelTag","di":${jsonEscape(inboxRecord.inboxId)}$capAdvert$extraFieldsJson,"m":${jsonEscape(plaintext)}}"""
            if (utf8SizeOf(sizeProbeEnvelope) > MAX_PADDED_PAYLOAD_BYTES) {
                platformLogWarn(LOG_TAG, "message too large to send")
                return false
            }

            // 3.0: everything but the channel-lost notice rides the RAT2 ratchet, or fails —
            // visibly (`false`), never the static envelope. The contact must be a v3 row
            // (the persisted row flag, never a `_meta` read) whose stored state is RAT2 and
            // not waiting for the peer's update; a lost channel ("pair again") refuses too.
            // Refused before anything is sealed or written. The channel-lost notice is the
            // one static kind: the state that would seal it is what is gone.
            if (!channelLost) {
                val refusal = when {
                    !contact.ratchetBootstrapV3 -> "send refused: an older pairing is not used by this version"
                    else -> when (ratchetManager.storedStateKind(contactId, RATCHET_TEXT_CHANNEL)) {
                        RatchetManager.StateKind.RAT2 -> {
                            // Fails closed: a state that cannot be read as "not waiting" refuses.
                            val v3 = contactV3State(contactId)
                            if (v3 == null) "send refused: the contact's ratchet state could not be read or is damaged"
                            else if (v3.waiting) "send refused: waiting for the contact's app to update"
                            else if (channelLostBlocksSend(contactId)) "send refused: the secure channel with this contact is lost — pair again"
                            else null
                        }
                        RatchetManager.StateKind.OTHER -> "send refused: this contact is not upgraded yet"
                        // Present but not decodable: the ratchet's load below proves it corrupt,
                        // latches "pair again" and owes the peer the notice; nothing is sealed.
                        RatchetManager.StateKind.CORRUPT ->
                            if (channelLostBlocksSend(contactId)) "send refused: the secure channel with this contact is lost — pair again"
                            else null
                        RatchetManager.StateKind.UNKNOWN -> "send refused: the contact's ratchet state could not be read"
                    }
                }
                if (refusal != null) {
                    platformLogWarn(LOG_TAG, refusal)
                    return false
                }
                // Non-MAIN → post to the resolved row while the ratchet seals it (the announce
                // and control onto the control inbox).
                val postTo = if (chan == Chan.MAIN) null else inboxRecord
                // `cr` and the outbound control counter as `crw`: the bytes every 3.0
                // envelope has carried since the sealed-control change. Kept unchanged on
                // the wire; nothing on the receive side reads them any more.
                val fresh = try {
                    databaseManager.getContact(contactId)?.let { r -> r.sharedSecret.secureWipe(); r.outboundCtlCounter }
                } catch (_: Exception) { null }
                val committedFrom = maxOf(contact.outboundCtlCounter, fresh ?: 0L).coerceAtLeast(0L)
                val advert = capAdvert + ""","$CTL_RATCHET_WATERMARK_FIELD":"$committedFrom""""
                val sent = sendOverRat2(
                    contactId, ratchetEnvelopeJson(plaintext, advert + extraFieldsJson),
                    // The announce is its own message class (allowed on any chain); text and
                    // control are CONTENT.
                    if (announce) Rat2MessageClass.ANNOUNCE else Rat2MessageClass.CONTENT,
                    noPush, postTo, ttlSeconds, status,
                    announceFields = if (announce) extraFieldsJson else null,
                    statusNotice = statusNotice,
                )
                if (!sent) {
                    platformLogWarn(LOG_TAG, "ratchet send did not land (refused, or the relay or transport failed)")
                    return false
                }
                if (chan == Chan.CTL) armControlConvergence(progress = true)
                return true
            }
            // The channel-lost notice is opened only on the peer's CONTROL inbox. With no
            // outbound control row the channel resolved to the text inbox above, where the
            // receiver drops a static blob unopened: refused before anything is sealed or the
            // counter moves, so the redrive keeps it owed instead of recording it as sent.
            if (useChan != Chan.CTL) {
                platformLogWarn(LOG_TAG, "send refused: the channel-lost notice needs the contact's control inbox")
                return false
            }
            // Anti-replay: stamp a per-contact monotonic counter and
            // the shared-secret epoch inside the GCM envelope. Persist the
            // bumped counter to the vault BEFORE sending so a crash can only
            // skip a counter (receiver tolerates gaps), never reuse one (which
            // the receiver would reject as a replay).
            // Fail CLOSED if the bumped counter can't be persisted. iOS now THROWS
            // on a vault write failure (execChecked); returning false here means
            // we neither send nor advance the counter, rather than crashing the app
            // (uncaught Kotlin->Swift exception = SIGABRT) or sending with an
            // unpersisted counter a later crash could reuse (replay). Mirrors the
            // inbound counter-persist guard.
            // Derive+persist the counter under the per-contact lock, re-reading
            // the row fresh INSIDE the lock. The `contact` snapshot above was read
            // before this critical section, so a concurrent send/poll could have
            // advanced a counter since; using the stale value would reuse an outbound
            // counter (receiver drops as replay) or clobber a sibling counter.
            val counter: Long?
            try {
                counter = counterLock(contactId).withLock {
                    // Re-read under the lock; if the contact was DELETED
                    // between the snapshot at the top of this send and here, ABORT rather than
                    // fall back to the stale snapshot and RESURRECT it (re-persisting its key
                    // material). Small window on send (no network in between), but the same
                    // resurrection class as the poll path — fixed on both for sibling parity.
                    val fresh = databaseManager.getContact(contactId) ?: return@withLock null
                    try {
                        val next = useChan.outCounterOf(fresh) + 1
                        databaseManager.insertContact(useChan.withOutCounter(fresh, next))
                        next
                    } finally {
                        // The insert has bound the bytes; this decoded copy is dead.
                        fresh.sharedSecret.secureWipe()
                    }
                }
            } catch (e: Exception) {
                platformLogError(LOG_TAG, "outbound counter persist failed — not sending: ${e::class.simpleName}")
                return false
            }
            if (counter == null) {
                platformLogWarn(LOG_TAG, "contact gone mid-send — not sending (not resurrecting)")
                return false
            }

            // Derived only AFTER the counter-persist exits above, so every early `return false`
            // leaves no live copy of the static key/AAD in RAM: from here on the only exit is
            // the encrypt below, whose `finally` wipes both.
            val encryptionKey = sha256(contact.sharedSecret)
            val aeadContext = sha256WithLabel(encryptionKey, "message-aead".encodeToByteArray())

            // Format: {"e":"<epoch>","c":<counter>,"t":<millis>,"ch":"<m|c|g>","di":"<inbox>"[,group fields][,"cr"/"crw" adverts],"m":"<text>"}
            // "ch" binds the blob to the inbox-channel it was sealed for; "di"
            // binds it to the DESTINATION inbox id so the relay can't cross-splice/reflect it
            // between this pairing's inboxes. Both are sealed inside the AEAD.
            // (epoch + channelTag hoisted above for the size probe.)
            // `capAdvert` ("cr") rides every legacy envelope too — it is how a peer
            // that has not engaged the ratchet yet still learns we accept sealed control.
            // The watermark never rides a legacy envelope: a static-key forger could mint
            // one, so the receiver honours it only off a ratchet blob.
            val envelope =
                """{"e":${jsonEscape(epoch)},"c":$counter,"t":${roundTimestampToMinute(currentTimeMillis())},"ch":"$channelTag","di":${jsonEscape(inboxRecord.inboxId)}$capAdvert$extraFieldsJson,"m":${jsonEscape(plaintext)}}"""

            val encryptedBlob = try {
                withPaddedText(envelope) { padded ->
                    aesGcmEncrypt(plaintext = padded, key = encryptionKey, associatedData = aeadContext)
                }
            } catch (e: Exception) {
                platformLogError(LOG_TAG, "encrypt failed: ${e::class.simpleName}")
                return false
            } finally {
                // Wipe the derived legacy key + AAD once consumed,
                // matching DoubleRatchet's key hygiene (the ratchet wipes every key in
                // finally; the static-key path left them live in RAM on every send).
                encryptionKey.secureWipe()
                aeadContext.secureWipe()
            }

            val inboxId = inboxRecord.inboxId
            val url = validatedInboxUrl(inboxId, ttlSeconds = ttlSeconds)
            platformLog(LOG_TAG, "sending ${encryptedBlob.size}b to the ${useChan.logLabel} inbox")

            // Idempotent transient retry via the shared helper — the SAME discipline
            // the ratchet text path uses, so no send path can silently drop. The
            // monotonic counter was sealed + persisted above, so re-POSTing the same
            // blob is replay-safe.
            val result = postWithTransientRetry(url, encryptedBlob, sendHeaders(writeCap, noPush), useChan.logLabel)
            // Transport-class failure (no HTTP status at all).
            if (result == null) status?.transportFailed = true
            // The relay ACCEPTED an append to this outbound inbox — positive proof it
            // still holds it, so the row's informational lease may be re-stamped. Only on
            // a real 2xx; a 404 (inbox reaped) must keep falling through to the re-pair
            // signal instead.
            if (result?.isSuccess == true) noteInboxProvenLive(inboxRecord)
            // Report a 404 for THIS destination inbox to the caller that asked.
            // Only a real 404 — a transport drop leaves it false, because "unreachable"
            // is not evidence that an inbox is gone.
            if (result?.code == 404) status?.inboxGone = true
            // The same answer, as durable evidence about THIS destination inbox (a 404
            // may end the automatic re-drives to it; a 2xx clears it). See
            // [notePeerInboxAnswer] — it never deletes, re-inits or wipes anything.
            notePeerInboxAnswer(contactId, inboxId, result)
            // A successful control send opens a convergence window: we now expect a
            // reply (roster/join ack), so the poll loop follows up FAST instead of
            // idling (see [controlPollDelayMs]). OUR OWN send, so it counts as
            // PROGRESS — the episode bound exists to stop a hostile PEER from
            // pinning the fast cadence, never to throttle work this device initiated.
            if (chan == Chan.CTL && result?.isSuccess == true) armControlConvergence(progress = true)
            return result?.isSuccess == true
        } finally {
            contact.sharedSecret.secureWipe()
        }
    }

    /**
     * Builds the outbound POST /inbox headers: the write cap plus, when
     * [noPush] is set, `X-No-Push: 1` (docs/RELAY_SPEC.md) so the relay
     * skips the contentless wake-push it would otherwise enqueue for a
     * registered destination inbox. Omitted (not "0") when false so a relay
     * that only checks header presence sees identical bytes to pre-Phase-3
     * clients.
     */
    private fun sendHeaders(writeCap: String, noPush: Boolean): Map<String, String> =
        if (noPush) mapOf(WRITE_CAP_HEADER to writeCap, NO_PUSH_HEADER to "1")
        else mapOf(WRITE_CAP_HEADER to writeCap)

    /**
     * POST [body] to [url] with idempotent transient-retry (Tor-resilience). A
     * dropped POST — an exception or code <= 0 — would otherwise SILENTLY LOSE
     * the copy (the group fan-out never re-sends a failed member copy; a ratchet
     * text has already advanced its chain, so the plaintext is unrecoverable).
     * Re-POSTing the SAME bytes up to [SEND_TRANSIENT_ATTEMPTS] is safe ONLY
     * because every caller passes a REPLAY-SAFE body: the static envelope seals a
     * persisted monotonic counter, and a ratchet wire carries a header the
     * receiver drops on replay — so a duplicate that two arrivals produce is
     * dropped receive-side. Only a transport drop retries; a real HTTP response
     * (2xx/4xx/5xx) is terminal. Returns that final [HttpResult], or null once
     * transient retries are exhausted.
     */
    private fun postWithTransientRetry(
        url: String, body: ByteArray, headers: Map<String, String>,
        // A fixed word naming the destination ("text" / "control" / "group" / "move")
        // — never an inbox id.
        logLabel: String,
    ): HttpResult? {
        // Bound the WALL CLOCK, not just the attempt
        // count. This whole loop runs inside sendOrderLock(contactId) — held to keep
        // POST order == counter order — so on a cold/dead circuit four attempts at
        // the 60 s HTTP timeout plus backoff could hold that per-contact lock for
        // ~4 minutes, stalling every other send to the same contact (including each
        // group fan-out copy) behind one wedged circuit. Attempts still stop early
        // on their own; this only caps how long a caller can be made to wait.
        val deadline = currentTimeMillis() + SEND_TRANSIENT_BUDGET_MS
        repeat(SEND_TRANSIENT_ATTEMPTS) { attempt ->
            // K-03: every attempt, the FIRST included, belongs to the unlocked session this
            // instance was built in. Once that has ended (lock / wipe) none starts; the one
            // already on the wire cannot be recalled.
            if (sessionEnded()) {
                platformLogWarn(LOG_TAG, "send stopped after ${attempt} attempt(s) ($logLabel): the session ended")
                return null
            }
            if (attempt > 0 && currentTimeMillis() >= deadline) {
                platformLogWarn(
                    LOG_TAG,
                    "send budget spent after ${attempt} attempt(s) ($logLabel) — releasing the send lock",
                )
                return null
            }
            // COLD-AWARE per-attempt budget, evaluated PER ATTEMPT rather than once
            // per call: the latch is flipped by whichever cheap GET completes the
            // first rendezvous (the health loop, the mint warm-gate, a control
            // peek), any of which can land WHILE this loop is retrying — and the
            // very next attempt should then get the full steady-state budget. See
            // [SEND_COLD_TIMEOUT_SECONDS].
            val timeout =
                if (hasCompletedRelayRoundTrip()) DEFAULT_RELAY_HTTP_TIMEOUT_SECONDS
                else SEND_COLD_TIMEOUT_SECONDS
            // Monotonic: a wall-clock correction during the POST must not fake a long or short attempt.
            val attemptStarted = TimeSource.Monotonic.markNow()
            val result = try {
                httpClient.post(url, body, CONTENT_TYPE, headers, timeout)
            } catch (e: Exception) {
                // Class name only: a transport exception's MESSAGE can embed the relay
                // host (see the CODE ONLY note in the relay probe).
                platformLogWarn(LOG_TAG, "send threw ($logLabel, attempt ${attempt + 1}/$SEND_TRANSIENT_ATTEMPTS, budget=${timeout}s): ${e::class.simpleName}")
                null
            }
            if (result != null && result.code > 0) {
                platformLog(
                    LOG_TAG,
                    // CODE ONLY, like the relay probe: the body is never logged.
                    "send → code=${result.code} ($logLabel)",
                )
                return result
            }
            // KNOWN-DOWN fail-fast (resilience:tor-death): the owner has told this
            // instance its transport is gone, so the remaining attempts would only
            // hit a dead SOCKS port and spend the budget the user waits on. Stop
            // after the attempt that just failed — the user's manual Retry owns
            // recovery. Checked AFTER an attempt, never before the first one, so a
            // stale flag still costs exactly one cheap attempt rather than a
            // silent refusal. Fixed phrase + a count; no identifier.
            if (transportLost) {
                platformLogWarn(
                    LOG_TAG,
                    "send stopped after ${attempt + 1} attempt(s) — transport is known down",
                )
                return null
            }
            // Transport drop (threw or code <= 0) → brief backoff, re-POST same bytes.
            // No backoff after an attempt that itself took at least the longest backoff
            // ([sendRetryPauseMs]): the user has already waited, and Tor replaces a dead
            // circuit while the next attempt connects.
            if (attempt < SEND_TRANSIENT_ATTEMPTS - 1) {
                val pause = sendRetryPauseMs(
                    failedAttemptMs = attemptStarted.elapsedNow().inWholeMilliseconds,
                    backoffMs = jitterMs(SEND_RETRY_BACKOFF_BASE_MS, SEND_RETRY_BACKOFF_SPREAD_MS),
                )
                if (pause > 0L) sendRetrySleep(pause)
                else platformLog(LOG_TAG, "send retry at once — the failed attempt already took longer than a backoff ($logLabel)")
            }
        }
        platformLogWarn(LOG_TAG, "send exhausted $SEND_TRANSIENT_ATTEMPTS transient retries ($logLabel)")
        return null
    }

    // -----------------------------------------------------------------------
    // Poll — out of our own inbox using our readCap
    // -----------------------------------------------------------------------

    /**
     * Polls our inbound inbox for new messages.
     *
     * The relay's GET /inbox/{id} drains the queue but does NOT destroy the
     * inbox; the inbox lives on across drains and the peer's writeCap stays
     * valid indefinitely. (This is the persistent-channel behaviour: one IRL
     * pairing enables ongoing messaging.)
     *
     * On 404 we back off silently. The new server collapses NOT_FOUND,
     * UNAUTHORIZED, and LOCKED into one identical 404 response, so we can
     * neither distinguish nor self-heal. A persistent 404 means the inbox is
     * really gone (expired or deleted) or our cap was rotated out from under
     * us by an attacker — either way the only fix is re-pair IRL.
     *
     * On 429 we back off silently too (rate-limited or transient lock-out).
     */
    fun pollMessages(contactId: String): List<ReceivedMessage> = pollChannel(contactId, Chan.MAIN)

    /**
     * Drains the CONTROL inbox for [contactId] (group control + announces).
     * Safe to call any time — control traffic has no relay-retention
     * requirement, unlike texts. No ctl inbox (pre-v7 pairing) → no-op.
     */
    fun pollControlMessages(contactId: String): List<ReceivedMessage> = pollChannel(contactId, Chan.CTL)

    // Wall-clock (ms) of the last control-channel ARM — a successful control send
    // (sendEnvelopeSerialized) or the Add-contact scan-back screen
    // ([notePairingAwaitingPeer]). Drives the fast/idle
    // poll cadence decision. Injectable clock seam, same pattern and same reason as
    // [relayLostClockMs]: the episode bound is a 10-minute property and a unit
    // test must drive it without real waits.
    private var lastControlActivityAtMs: Long = 0L

    // When the CURRENT fast episode began. An episode starts on the first arm
    // after the window lapsed, and is re-anchored by an arm that carried PROGRESS.
    private var fastEpisodeStartedAtMs: Long = 0L

    internal var controlConvergenceClockMs: () -> Long = { currentTimeMillis() }

    /**
     * Delay (ms) the platform control-poll loop should wait before its NEXT
     * cycle. FAST (jittered, a few seconds — [CONTROL_POLL_FAST_BASE_MS]) while a
     * convergence round-trip is active, IDLE (jittered 60–90 s, the anti-traffic-
     * analysis default) once quiet. [convergingNow] is the caller's per-cycle
     * signal — true when THIS cycle received control traffic or a group
     * conversation is open ([GroupManager.isGroupConversationForeground]); a recent
     * control SEND (marked in sendEnvelope) also keeps the window open to catch the
     * reply. Shared so Android and iOS poll identically.
     *
     * [convergingNow] decides THIS cycle only and never RE-ARMS the persistent
     * window (2026-09-16): `received` is true for ANY drained blob, and arming a
     * global window off that let one paired contact hold the device in 2.5–5 s sweeps
     * forever — and hold [isControlConverging] true, which disables the
     * peek-before-drain for every contact.
     */
    fun controlPollDelayMs(convergingNow: Boolean): Long {
        val converging = convergingNow || isControlConverging()
        return if (converging)
            jitterMs(CONTROL_POLL_FAST_BASE_MS, CONTROL_POLL_FAST_JITTER_MS)
        else
            jitterMs(CONTROL_POLL_IDLE_BASE_MS, CONTROL_POLL_IDLE_JITTER_MS)
    }

    /**
     * True while the control channel is inside its CONVERGENCE window — the state
     * [controlPollDelayMs] uses to pick the FAST cadence (a control send, or a
     * QUALIFYING received control message, within [CONTROL_CONVERGENCE_WINDOW_MS])
     * AND inside the [CONTROL_FAST_EPISODE_MAX_MS] episode bound.
     *
     * READ-ONLY, and that is the point: the only writers are [armControlConvergence]'s
     * callers (a control send, [notePairingAwaitingPeer]),
     * so this can be used as a predicate. The control sweep asks it to
     * decide whether a `/peek` before the drain is worth an extra round-trip: while
     * converging, traffic is EXPECTED, so the probe would only add an RTT per hop.
     * See [GroupManager.pollAllControls].
     *
     * The SECOND term is the absolute episode bound. Without it, an arm every 50 s
     * keeps the 60 s window permanently open — "bounded by a window that any arm re-opens" is not a bound. An episode
     * therefore expires [CONTROL_FAST_EPISODE_MAX_MS] after it started **regardless
     * of re-arms**, and only two things restart it: the window genuinely lapsing
     * (no arm for [CONTROL_CONVERGENCE_WINDOW_MS]) or an arm that carried PROGRESS
     * — this device's own control send. Peer noise produces neither.
     */
    internal fun isControlConverging(): Boolean {
        val now = controlConvergenceClockMs()
        // Fail toward FAST on a backward clock step (the pre-episode-cap behaviour): a
        // cadence must never be frozen idle by an NTP correction, and the bound
        // exists to stop a remote pin, not to police the clock.
        if (now < lastControlActivityAtMs || now < fastEpisodeStartedAtMs) return true
        // A RAT2 pairing or introduction still setting up keeps it fast, bounded the same way.
        if (rat2SetupKeepsFast(now)) return true
        if (now - lastControlActivityAtMs >= CONTROL_CONVERGENCE_WINDOW_MS) return false
        return now - fastEpisodeStartedAtMs < CONTROL_FAST_EPISODE_MAX_MS
    }

    // When the Add-contact scan-back screen last ticked [notePairingAwaitingPeer];
    // a gap of [CONTROL_CONVERGENCE_WINDOW_MS] or more separates two VISITS.
    private var lastPairingWaitTickMs: Long = 0L
    // The contact that screen is waiting on (its [notePairingAwaitingPeer] argument);
    // read by the control sweep to peek that contact first — see [pairingAwaitingContactId].
    private var pairingAwaitingContactId: String? = null

    /**
     * The Add-contact "Almost there" (scan-back) screen ticks this — once a second,
     * only while that state is showing — on both platforms (iOS `AddContactView`'s
     * 1 Hz timer, Android `AddContactScreen`'s announce-watch loop).
     *
     * **Why (2026-09-27, `pairing-two-scan.multi.spec.ts`, measured 69 s on a
     * hermetic relay):** in the two-scan flow the pairing completes OFF-SCREEN —
     * the peer scans our full code and their inbox reaches us as an in-band
     * [CONTROL_KIND_INBOX] announce applied by the background control sweep. The
     * announce lands on the relay within a second, but nothing on the waiting side
     * armed the fast cadence, so the user sat on that screen for a whole idle
     * interval (60–90 s) plus a Tor round-trip. This arm opens the fast window;
     * [controlPollIdleWaitShouldEnd] lets a loop already asleep in its idle wait
     * act on it at once.
     *
     * **Bound:** only the FIRST tick of a visit is PROGRESS — it is a local,
     * user-attended event, the same standing as our own control send — and every
     * later tick inside the same visit is a bare arm. One visit therefore gets the
     * fast cadence for at most [CONTROL_FAST_EPISODE_MAX_MS] and then falls back to
     * the idle loop, exactly the ceiling peer noise gets; a user who leaves the
     * screen up for an hour is not a permanent 2.5–5 s Tor beacon. A visit begins
     * when the previous tick is at least [CONTROL_CONVERGENCE_WINDOW_MS] old (the
     * screen was left and the window lapsed), so pairing a second contact later is
     * a fresh episode. Costs nothing on the wire by itself.
     */
    fun notePairingAwaitingPeer() = notePairingAwaitingPeer(null)

    /**
     * [contactId] (2026-10-26): the half-paired contact the screen is waiting on,
     * so the control sweep can peek THAT inbox first instead of wherever the
     * shuffle put it — measured on a production pairing: the announce sat on the
     * relay 8 s into a 21 s sweep over 13 contacts. Null keeps the old behaviour.
     */
    fun notePairingAwaitingPeer(contactId: String?) {
        val now = controlConvergenceClockMs()
        val newVisit = now < lastPairingWaitTickMs ||
            now - lastPairingWaitTickMs >= CONTROL_CONVERGENCE_WINDOW_MS
        lastPairingWaitTickMs = now
        pairingAwaitingContactId = contactId
        armControlConvergence(progress = newVisit)
    }

    /**
     * The contact the Add-contact scan-back screen is waiting on, or null when
     * that screen is not showing (no tick within [CONTROL_CONVERGENCE_WINDOW_MS])
     * or it never named one. Read by `GroupManager.pollAllControls` to order the
     * sweep; a RAM hint only, never persisted.
     */
    internal fun pairingAwaitingContactId(): String? {
        val id = pairingAwaitingContactId ?: return null
        val now = controlConvergenceClockMs()
        return if (now >= lastPairingWaitTickMs && now - lastPairingWaitTickMs < CONTROL_CONVERGENCE_WINDOW_MS) id else null
    }

    /**
     * Asked by the platform control loops ONCE A SECOND while they sleep out a
     * delay [controlPollDelayMs] handed them: true means "end the wait now and run
     * the next sweep". It is true only for an IDLE wait (one at or above
     * [CONTROL_POLL_IDLE_BASE_MS]) during which the convergence window opened —
     * [notePairingAwaitingPeer], or our own control send from the UI mid-sleep. A
     * FAST wait is never cut: [isControlConverging] is true for its whole duration
     * by construction, so cutting it would collapse the 2.5–5 s cadence into a 1 s
     * busy loop. A quiet idle wait runs its full jittered course, so the idle
     * cadence a traffic observer sees is unchanged.
     *
     * [fastWantedNow] is the caller's per-slice view of the PER-CYCLE fast
     * conditions that live outside this class — today only the fourth arming
     * condition, `GroupManager.isGroupConversationForeground()` (2026-10-01): a
     * device asleep in a 60–90 s idle wait must sweep within a slice of the user
     * opening a group conversation. It is read, never stored: it arms nothing, so
     * [isControlConverging] and the peek-before-drain are untouched, and the same
     * IDLE-only rule applies (the FAST wait the next cycle then picks is never cut).
     * Kotlin default arguments do not cross the Swift bridge, so iOS passes it
     * explicitly.
     */
    // Also true ONCE per newly marked sealed-control catch-up (see
    // [sealedControlCatchUp]) — same IDLE-only rule, so a FAST wait is never cut.
    // Also true when the user went back from a conversation to the contact list
    // ([UnreadSweepWake], coalesced and floored there) — same IDLE-only rule.
    fun controlPollIdleWaitShouldEnd(chosenDelayMs: Long, fastWantedNow: Boolean = false): Boolean =
        chosenDelayMs >= CONTROL_POLL_IDLE_BASE_MS &&
            // A sealed-control catch-up wake is consumed LAST and only when
            // nothing else already ends the wait, so it fires at most once per mark.
            (fastWantedNow || isControlConverging() || UnreadSweepWake.due() || consumeSealedControlWake())

    // Callers: a CTL send/receive, [notePairingAwaitingPeer], the sealed-control
    // catch-up. `internal` for the cadence tests.
    internal fun armControlConvergence(progress: Boolean) {
        val now = controlConvergenceClockMs()
        val lapsed = now < lastControlActivityAtMs || now - lastControlActivityAtMs >= CONTROL_CONVERGENCE_WINDOW_MS
        if (progress || lapsed) fastEpisodeStartedAtMs = now
        lastControlActivityAtMs = now
    }

    /**
     * Non-destructively asks the relay how many blobs are queued in
     * [contactId]'s INBOUND TEXT inbox, via `GET /inbox/{id}/peek`. Returns
     * the count, or null on any failure (no inbox, stale cap, 404/429, parse
     * error) — null means "unknown", never treat it as zero-with-confidence.
     *
     * Unlike [pollMessages], peek does NOT drain: unread texts deliberately
     * survive on the relay until their conversation is opened (an app exit
     * must not destroy them), and peek preserves that — it is purely an
     * "is there something waiting?" probe for the contact-list unread badge.
     * This method never peeks the control inbox (control is not user-visible
     * "unread"); the control sweep's peek-before-drain is [peekControlPending].
     */
    fun peekInbox(contactId: String): Int? {
        // Freeze gate: `null` is the documented "unknown" answer every caller already
        // handles by showing no badge. A peek does not drain and does not step the
        // ratchet, but it is a capability-authenticated call on a CONTACT inbox the
        // new phone is about to own, and the iOS unread sweep makes it on this object
        // directly (AppState.swift), bypassing the session-layer provider gate.
        if (moveFrozen("unread peek")) return null
        if (!contactExists(contactId)) return null
        val inboxRecord = databaseManager.getInboxIdForContact(contactId, "inbound") ?: return null
        val readCap = inboxRecord.cap ?: return null
        val outcome = peekOnce(inboxRecord.inboxId, readCap)
        if (!outcome.live) return null
        // A 2xx peek proves this inbound TEXT inbox is alive. It matters that peek
        // is a refresh point at all: a contact whose conversation is never opened is
        // only ever peeked (the text inbox is deliberately not drained), so without
        // this its lease would be the one nothing renews.
        noteInboxProvenLive(inboxRecord)
        return outcome.pending
    }

    /**
     * The PURE-HTTP `/peek` against an ALREADY-RESOLVED inbox ref: byte-for-byte the
     * same request [peekInbox] makes (same `/peek` path, same `X-Read-Capability`
     * header, same cap/inbox-id validation before either enters a header, same
     * depth-1 body parse) — both delegate to [peekOnce], so the two can never drift
     * — with every vault-touching side effect removed:
     *
     *  - **NO vault read.** The `(inboxId, readCap)` pair comes from the caller's
     *    up-front snapshot ([inboundTextPeekTargets]). That is what makes several of
     *    these safe to run CONCURRENTLY: `VaultDatabase` thread-safety under
     *    genuinely concurrent access is unproven on both platforms, and the parallel
     *    prime must not become its first concurrent caller.
     *  - **NO vault write.** The lease re-stamp ([noteInboxProvenLive]) is
     *    deliberately skipped — it is roughly once-a-year hygiene which the
     *    steady-state [peekInbox] sweep still performs on these very same inboxes.
     *  - **NO relay-loss bookkeeping, NO re-pair flagging, NO retries.** An in-flight
     *    read-capability rotation makes a peek 404 TRANSIENTLY (the union
     *    {record cap, pending marker} holds the live cap, and the reconcile settles
     *    it on the next poll). That is harmless here only because this records no
     *    404 streak ([noteRelay404]) and its caller emits nothing on a null — do not
     *    "improve" it with retries or streak marking; those two absences ARE the
     *    safety property.
     *
     * Returns the pending-blob count, or null on ANY failure (404 / 429 / transport
     * timeout / malformed body). Blocking — call from a dispatcher that tolerates
     * blocking I/O. See [GroupManager.primeUnreadCounts], the only caller.
     */
    internal fun peekInboxRef(inboxId: String, readCap: String): Int? {
        // Freeze gate on the connect-time unread prime's PURE-HTTP peek. Its caller
        // ([GroupManager.primeUnreadCounts]) already sits behind the session-layer
        // provider gate, but this method takes a pre-resolved (inboxId, readCap) pair
        // and therefore needs no vault at all — exactly the shape that outlives a
        // teardown. `null` = "unknown", which the prime emits nothing for.
        if (moveFrozen("unread prime peek")) return null
        return peekOnce(inboxId, readCap).pending
    }

    /**
     * What one peek of an inbox answered: [pending] (the plain count, exactly what
     * [peekInboxRef] returns) and [loud], how many of those blobs were posted WITHOUT
     * `X-No-Push: 1` (RELAY_SPEC 3.5 / 3.6), or null when not known — an older relay
     * sends no such field, and an absent, non-number, negative or larger-than-[pending]
     * value is "not known" too, never an error. Counts only, no identifier.
     */
    internal class PeekCounts(val pending: Int, val loud: Int?)

    /**
     * [peekInboxRef] plus the loud count: the same request, the same gates, the same
     * absence of side effects. Null exactly when [peekInboxRef] answers null. Used for
     * the relay-group delivery inboxes, whose dot is the loud count when the relay
     * says it ([GroupManager] `refreshRelayGroupUnread`).
     */
    internal fun peekInboxRefCounts(inboxId: String, readCap: String): PeekCounts? {
        if (moveFrozen("unread prime peek")) return null
        val o = peekOnce(inboxId, readCap)
        val p = o.pending ?: return null
        return PeekCounts(p, o.loud)
    }

    /**
     * One `/peek` outcome. [live] is true iff the relay answered 2xx WITH a body —
     * the proof-of-life that justifies the lease re-stamp; [pending] is the
     * parsed count, null when the body carried no readable `pending` field;
     * [loud] see [PeekCounts.loud] (null whenever [pending] is).
     */
    private class PeekOutcome(val live: Boolean, val pending: Int?, val loud: Int? = null)

    /**
     * The single request shape behind [peekInbox] and [peekInboxRef]. Validates the
     * stored cap + inbox id before either reaches an HTTP header / [validatedInboxUrl]
     * (the CRLF-injection + uncaught-throw guard every relay call site applies), then
     * `GET /inbox/{id}/peek` and reads `pending` off the body.
     *
     * NEVER a bare `GET /inbox/{id}` — that DRAINS the inbox, which would silently
     * destroy exactly the queued messages this probe exists to count. Touches no
     * vault state at all, so it is safe from several coroutines at once.
     */
    private fun peekOnce(inboxId: String, readCap: String): PeekOutcome {
        if (readCap.isEmpty() || !capValidForHeader(readCap)) return PeekOutcome(false, null)
        if (!isValidInboxId(inboxId)) return PeekOutcome(false, null)
        val url = validatedInboxUrl(inboxId, "/peek")
        val result = try {
            httpClient.get(url, headers = mapOf(READ_CAP_HEADER to readCap))
        } catch (e: Exception) {
            platformLog(LOG_TAG, "peek failed: ${e::class.simpleName}")
            return PeekOutcome(false, null)
        }
        // 404 (gone/wrong cap/locked) and 429 (rate limited) are both "unknown".
        if (!result.isSuccess || result.body == null) return PeekOutcome(false, null)
        // Non-regex parse — this is a raw MALICIOUS-RELAY response on
        // every background poll, exactly the surface the codebase keeps off
        // Kotlin/Native's recursive regex engine. parseTopLevelJson is depth-1 and
        // stack-safe.
        // …and bounded, via the guarded entry point. A refused or failed parse
        // is a RELAY ERROR — the same PeekOutcome(false, null) a non-2xx yields, so
        // it is never read as "empty", never re-stamps the lease, and can never
        // be an OutOfMemoryError that escapes the poll path's Exception catches.
        val fields = parseRelayJsonOrNull(result.body) ?: return PeekOutcome(false, null)
        val pending = fields["pending"]?.text?.toIntOrNull()
        return PeekOutcome(true, pending, loudCount(fields, pending))
    }

    /**
     * The optional `"loud"` field of a peek answer (RELAY_SPEC 3.5 / 3.6): a JSON number
     * L with 0 ≤ L ≤ [pending]. Anything else — absent (an older relay), a string, a
     * fraction, negative, above [pending], or no usable [pending] — is null = not known.
     * A malicious relay gains nothing new from it: it could already withhold the blobs.
     */
    private fun loudCount(fields: Map<String, JsonScalar>, pending: Int?): Int? {
        if (pending == null || pending < 0) return null
        // A JSON integer only (`0` or `[1-9][0-9]*`): toIntOrNull alone takes `+0`, `00`, `01`, `-0`.
        val t = fields["loud"]?.takeIf { !it.isString }?.text ?: return null
        if (t.isEmpty() || t.length > 9 || t.any { it !in '0'..'9' } || (t.length > 1 && t[0] == '0')) return null
        val l = t.toIntOrNull() ?: return null
        return l.takeIf { it in 0..pending }
    }

    // -----------------------------------------------------------------------
    // BATCH peek — one round trip for the whole connect-time unread prime
    // (2026-09-20). See
    // [GroupManager.primeUnreadCounts], the only caller.
    // -----------------------------------------------------------------------

    /**
     * ONE inbox for [peekInboxesBatch]: the id plus the read capability, both
     * RESOLVED BY THE CALLER on one thread before any request exists — the same
     * snapshot-then-request rule [inboundTextPeekTargets] and
     * [inboundControlPeekTargets] already follow, and for the same reason
     * (`DatabaseManager` / `IosVaultDatabase` thread-safety under concurrent
     * access is unproven, so nothing downstream of the snapshot may touch the
     * vault).
     *
     * [controlContactId] is set ONLY for a CONTROL inbox, and it is what makes the
     * batch carry exactly the side effects the two single peeks carry and no
     * others: a control ref that positively answers gets [noteRelayHealthy] (what
     * [peekControlRef] does — a 2xx on this inbox under the cap we hold clears the
     * control channel's 404 streak), while a TEXT ref passes `null` and gets none
     * (the deliberate ABSENCE that is [peekInboxRef]'s safety property). Neither
     * ever records a 404 of its own.
     */
    internal class PeekRef(
        val inboxId: String,
        val readCap: String,
        val controlContactId: String? = null,
    ) {
        // The read cap is the inbox OWNER capability — same redaction rule as
        // [PeekTarget] / [InboundInboxRef].
        override fun toString() =
            "PeekRef(inboxId=[redacted], readCap=[redacted], control=${controlContactId != null})"
    }

    /**
     * What one [peekInboxesBatch] pass learned. The three cases are deliberately
     * distinct, because "the route is missing" and "the request failed" need
     * OPPOSITE handling and neither may ever be read as "the inboxes are empty".
     */
    internal sealed class BatchPeekOutcome {
        /**
         * The relay answered one of [BATCH_PEEK_UNSUPPORTED_CODES] — it does not
         * implement the batch route. The caller runs the per-inbox path it has
         * always run, and [isBatchPeekUnsupported] is latched for this transport so
         * no later pass pays for the discovery again.
         */
        object Unsupported : BatchPeekOutcome()

        /**
         * Transport error, timeout, non-2xx, unreadable body, or a frozen (move)
         * device. UNKNOWN for every ref — never "assume 0". The caller falls back
         * to the per-inbox path, which re-asks.
         */
        object Failed : BatchPeekOutcome()

        /**
         * The relay answered. [byInboxId] maps an inbox id to its queued-blob count,
         * or to **null = UNKNOWN** for an item the relay answered with a `status`
         * (404 unknown/bad cap, 429 rate-limited) — exactly what a null from
         * [peekInboxRef] / [peekControlPending] means. An inbox MISSING from the map
         * is equally unknown: a caller must treat `null` and absent identically
         * (`byInboxId[id] ?: <unknown>`), and must never treat either as zero.
         *
         * [loudByInboxId] holds, ONLY for an inbox whose count is in [byInboxId] and
         * whose item carried a valid `"loud"` (RELAY_SPEC 3.6: a number 0 ≤ L ≤ pending),
         * how many of its pending blobs were posted without `X-No-Push: 1`. An inbox
         * missing from it is "not known" (an older relay, or a malformed value) and
         * its count above keeps its full meaning; no caller may read absence as 0.
         */
        class Counts(
            val byInboxId: Map<String, Int?>,
            val loudByInboxId: Map<String, Int> = emptyMap(),
        ) : BatchPeekOutcome()
    }

    /**
     * Per-TRANSPORT latch: this relay answered the batch route with one of
     * [BATCH_PEEK_UNSUPPORTED_CODES], so nothing on this transport should ask
     * again. It is an instance field on purpose — a `MessageManager` is rebuilt
     * whenever the transport is (Tor self-heal, a new SOCKS port, a fresh session),
     * which is precisely when a relay could have been upgraded under us, so the
     * latch clears exactly then and never needs an explicit reset.
     */
    @Volatile
    private var batchPeekUnsupported = false

    /** @see batchPeekUnsupported */
    internal fun isBatchPeekUnsupported(): Boolean = batchPeekUnsupported

    /**
     * Asks the relay for the queued-blob count of MANY inboxes in ONE round trip:
     * `POST {relay}/peek`, `{"v":1,"items":[{"id":…,"rc":…},…]}`, answered
     * `{"v":1,"results":[{"id":…,"pending":N} | {"id":…,"status":C},…]}`.
     *
     * It is the connect-time unread prime's whole network phase: the prime used to
     * spend one sequential control round trip per group member plus a 3-wide `/peek`
     * fan-out over every contact, all on the coldest circuit of the session, which
     * is what the user waits through before the contact list appears.
     *
     * **Exactly the single peek's side effects, and no others.** Pure HTTP plus:
     *  - [noteRelayHealthy] for each CONTROL ref that positively answered (see
     *    [PeekRef.controlContactId]) — never for a text ref;
     *  - the [hasCompletedRelayRoundTrip] latch on any 2xx, because a `/peek` that
     *    answered IS a completed `.onion` round trip, the same evidence
     *    [peekControlRef] latches on.
     * **NEVER a vault write, never a vault READ** — every id/cap comes from the
     * caller's snapshot — and never any 404 bookkeeping ([noteRelay404]), for the
     * same reason the two single peeks skip it: an unknown answer DRAINS, and that
     * drain owns the streak.
     *
     * **The relay is UNTRUSTED and nothing destructive rides on its answer.** A
     * relay that lies `pending: 0` withholds one unread dot / delays one control
     * drain by a sweep — exactly what it can already do by simply not returning the
     * blobs, and exactly the cost the single `/peek` already carries. Results are
     * matched **by index** (the relay answers one per item, in request order) with
     * the echoed id as a cross-check, so a reordered or forged echo yields UNKNOWN
     * rather than a count attributed to the wrong inbox; an over-long results array
     * fails the whole batch closed.
     *
     * **Only refs the caller would have single-peeked anyway.** A wrong read cap
     * inside a batch feeds the same per-inbox read-strike lockout on the relay as a
     * wrong cap on `GET /inbox/{id}/peek`, so this must never be handed a
     * speculative capability. Its caller's snapshots are the same ones the single
     * peeks use, including the read-cap rotation reconcile
     * ([inboundControlPeekTargets]).
     *
     * **Body shape.** The ids and caps are validated ([isValidInboxId] /
     * [capValidForHeader]) BEFORE they enter the JSON, and an invalid ref is
     * dropped rather than sent — the same gate [peekOnce] applies before either
     * value reaches a header. The body is NOT padded: request bodies are padded
     * only where the payload is CIPHERTEXT ([padMessage] pads the plaintext inside
     * the envelope), and this body's one length-bearing fact — how many inboxes
     * this device holds — is the very thing the relay is being told, so padding
     * would buy nothing from the party that reads it.
     *
     * Chunked at [BATCH_PEEK_MAX_ITEMS]; an [Unsupported] or [Failed] chunk ends
     * the whole call with that outcome (a partial map would make the caller's
     * fallback ambiguous, and a peek is non-destructive, so re-asking costs
     * nothing). Same per-request timeout as the single peek (the transport
     * default). Blocking — call from a dispatcher that tolerates blocking I/O.
     */
    internal fun peekInboxesBatch(refs: List<PeekRef>): BatchPeekOutcome {
        // Freeze gate, same as [peekInboxRef] / [inboundTextPeekTargets]: a frozen
        // phone must reach the relay zero times. FAILED, never UNSUPPORTED — the
        // relay said nothing, so nothing may be latched about it.
        if (moveFrozen("unread prime batch peek")) return BatchPeekOutcome.Failed
        if (batchPeekUnsupported) return BatchPeekOutcome.Unsupported
        // Validate + de-duplicate, order-preserving. A malformed ref is simply not
        // asked about (absent = unknown), exactly as the snapshots already skip one.
        val items = mutableListOf<PeekRef>()
        val seen = mutableSetOf<String>()
        for (ref in refs) {
            if (ref.readCap.isEmpty() || !capValidForHeader(ref.readCap)) continue
            if (!isValidInboxId(ref.inboxId)) continue
            if (!seen.add(ref.inboxId)) continue
            items.add(ref)
        }
        if (items.isEmpty()) return BatchPeekOutcome.Counts(emptyMap())
        val out = mutableMapOf<String, Int?>()
        val loud = mutableMapOf<String, Int>()
        for (chunk in items.chunked(BATCH_PEEK_MAX_ITEMS)) {
            when (val outcome = peekBatchOnce(chunk)) {
                is BatchPeekOutcome.Counts -> { out.putAll(outcome.byInboxId); loud.putAll(outcome.loudByInboxId) }
                else -> return outcome
            }
        }
        return BatchPeekOutcome.Counts(out, loud)
    }

    /** ONE `POST /peek` for at most [BATCH_PEEK_MAX_ITEMS] refs. See [peekInboxesBatch]. */
    private fun peekBatchOnce(items: List<PeekRef>): BatchPeekOutcome {
        val body = StringBuilder("{\"v\":1,\"items\":[")
        for ((index, ref) in items.withIndex()) {
            if (index > 0) body.append(',')
            body.append("{\"id\":").append(jsonEscapeString(ref.inboxId))
            body.append(",\"rc\":").append(jsonEscapeString(ref.readCap)).append('}')
        }
        body.append("]}")
        val bytes = body.toString().encodeToByteArray()
        // NEWNYM ABORT: opted in (read-only, non-destructive — re-asking costs
        // nothing), so an app-fired NEWNYM cancels a POST parked on a retired
        // circuit. An abandoned POST is re-sent ONCE at once on the fresh circuits
        // rather than reported Failed: Failed would send the prime down the full
        // pre-batch path (control pre-drain + per-inbox fan-out), far slower.
        var result: HttpResult? = null
        for (round in 0..1) {
            val epochAtStart = circuitResetEpoch
            val r = try {
                httpClient.post(
                    "$relayBaseUrl/peek", bytes, BATCH_PEEK_CONTENT_TYPE, emptyMap(),
                    DEFAULT_RELAY_HTTP_TIMEOUT_SECONDS, suppressLog = false, cancelOnNewCircuit = true,
                )
            } catch (e: Exception) {
                if (round == 0 && circuitResetEpoch != epochAtStart) continue
                // Class/message only — never an id, a cap or a url.
                platformLogWarn(LOG_TAG, "batch peek threw: ${e::class.simpleName}")
                return BatchPeekOutcome.Failed
            }
            if (round == 0 && r.code <= 0 && circuitResetEpoch != epochAtStart) {
                platformLog(LOG_TAG, "batch peek abandoned for fresh circuits (NEWNYM or relay address switch) — re-sending once")
                continue
            }
            result = r
            break
        }
        if (result == null) return BatchPeekOutcome.Failed
        if (result.code in BATCH_PEEK_UNSUPPORTED_CODES) {
            batchPeekUnsupported = true
            platformLog(
                LOG_TAG,
                "batch peek unsupported by this relay (code=${result.code}) — per-inbox peeks for this transport",
            )
            return BatchPeekOutcome.Unsupported
        }
        if (!result.isSuccess || result.body == null) {
            platformLogWarn(LOG_TAG, "batch peek failed (code=${result.code})")
            return BatchPeekOutcome.Failed
        }
        // Raw MALICIOUS-RELAY input: non-regex, non-recursive, element-capped at what
        // we asked for (the same rules parseStringArrayField follows).
        val objects = parseObjectArrayField(result.body, "results", items.size)
            ?: return BatchPeekOutcome.Failed
        val counts = mutableMapOf<String, Int?>()
        val louds = mutableMapOf<String, Int>()
        for ((index, element) in objects.withIndex()) {
            if (index >= items.size) break            // the element cap already refused it
            val ref = items[index]
            // The element CAP above bounds how many results the relay may send,
            // not how big ONE of them is — a single 16 MiB element of short keys is
            // the same OOM as the whole-body case, so this parse is guarded too. A
            // refusal leaves every field absent, which lands on `pending = null` =
            // UNKNOWN for that inbox — never a count, and never "empty".
            val fields = parseRelayJsonOrNull(element) ?: emptyMap()
            // MATCH BY INDEX, never by the echo: the relay answers one result per
            // item in REQUEST ORDER and echoes the id verbatim, so the echo is a
            // CROSS-CHECK only. A result whose echoed id is not this position's is a
            // misordered (or forged) answer, and the only safe reading of it is
            // UNKNOWN — never a count attributed to the wrong inbox.
            val echoed = fields["id"]?.takeIf { it.isString }?.text
            // A `status` item is the relay saying what the single GET /peek would
            // have said (404 gone/bad cap, 429 rate-limited) ⇒ UNKNOWN. So is a
            // missing / unparsable / negative `pending`. All of them are null here;
            // none of them is ever zero.
            val pending = when {
                echoed != null && echoed != ref.inboxId -> null
                fields.containsKey("status") -> null
                else -> fields["pending"]?.takeIf { !it.isString }?.text?.toIntOrNull()?.takeIf { it >= 0 }
            }
            counts[ref.inboxId] = pending
            // Optional (RELAY_SPEC 3.6): only next to a count this method accepted, and only
            // when valid; anything else leaves the inbox out of [louds] = not known.
            loudCount(fields, pending)?.let { louds[ref.inboxId] = it }
            if (pending != null && ref.controlContactId != null) {
                // Exactly [peekControlRef]'s side effect, for exactly its refs.
                noteRelayHealthy(ref.controlContactId, Chan.CTL)
                noteRelayProvedOurState()
            }
        }
        // A 2xx from the relay over `.onion` IS a completed round trip — the same
        // evidence [peekControlRef] and the health probe latch on.
        markRelayRoundTripCompleted()
        return BatchPeekOutcome.Counts(counts, louds)
    }

    /**
     * Non-destructively asks the relay how many blobs are queued in [contactId]'s
     * INBOUND CONTROL inbox, so the background control sweep can decide whether the
     * drain is worth making at all.
     *
     * Why the sweep needs it: every drain is a LEASED retrieve (`?lease=1`, settled by
     * `POST /ack`, see [prepareDrain]), so a drain whose response is lost on a
     * cold/wedged circuit costs a re-delivery once the lease lapses, not the messages
     * — but on a cold circuit that GET can block its full transport budget, and it
     * carries the lease/ack round trip. The overwhelmingly common case is an EMPTY
     * control inbox, where `/peek` costs one cheap GET and saves that round trip.
     *
     * Layered strictly ABOVE [peekOnce] — same request, same cap/inbox-id validation
     * — plus exactly the three side effects the control channel's own poll performs
     * and the parallel unread prime deliberately must not (see [peekInboxRef], whose
     * ABSENCE of these is its safety property):
     *
     *  1. the read-cap rotation reconcile FIRST, the same call [pollChannel] makes, so the
     *     cap this probes with is the reconciled one;
     *  2. [noteRelayHealthy] on success — a healthy peek clears this channel's 404
     *     streak exactly as a healthy drain would;
     *  3. the [hasCompletedRelayRoundTrip] latch on success — a `/peek` that answered
     *     IS a completed `.onion` round-trip, the same evidence the health probe
     *     latches on.
     *
     * Returns the queued-blob count, or **null = UNKNOWN** (contact/inbox gone,
     * missing or unusable cap, 404, 429, transport failure, unreadable body). A
     * caller MUST treat null conservatively — drain anyway — never as zero: a failed
     * peek says nothing about what is waiting, and reading it as "empty" would starve
     * control delivery behind a transient failure. It deliberately records NO 404 of
     * its own: an unknown outcome drains, and that drain's own 404 branch does the
     * [noteRelay404] bookkeeping, so the streak keeps counting one 404 per cycle
     * instead of two.
     *
     * Blocking (vault + network) — background dispatcher only.
     */
    internal fun peekControlPending(contactId: String): Int? {
        // Freeze gate. `null` is this method's documented UNKNOWN, which the caller
        // answers by draining anyway — and that drain is [pollChannel], gated too, so
        // the conservative fall-through stays correct and still reaches the relay
        // zero times. Bridged straight to Swift (IosAppController.peekControlPending),
        // so the session-layer provider gate does not cover it.
        if (moveFrozen("control peek")) return null
        // No control inbox at all is the normal PRE-V7 pairing: unknown rather
        // than zero, and the drain it falls through to is itself a no-op there.
        val inboxRecord = readOwnedInboxRecord(contactId, DIR_INBOUND_CTL, "control peek") ?: return null
        val readCap = inboxRecord.cap ?: return null
        val outcome = peekOnce(inboxRecord.inboxId, readCap)
        if (!outcome.live) return null
        // A 2xx on THIS inbox under the cap we hold is the same proof the drain's own
        // 200 carries, so it clears the control channel's 404 streak; without this,
        // skipping the drain on an idle cycle would leave a stale streak standing.
        noteRelayHealthy(contactId, Chan.CTL)
        noteRelayProvedOurState()   // see the drain's 2xx branch
        markRelayRoundTripCompleted()
        return outcome.pending
    }

    /**
     * SNAPSHOT for the control sweep's BOUNDED-PARALLEL peek phase
     * (2026-09-16) — the same per-contact resolution [peekControlPending] does,
     * for a whole contact set, on ONE coroutine, BEFORE any fan-out exists.
     *
     * Everything that touches the vault lives here: the contact row check, the
     * read-cap reconcile (`maybeReconcileReadCap`, which can WRITE), the
     * inbound-ctl row read and the cap/inbox-id shape checks. The workers then
     * call [peekControlRef], which touches no vault at all — the same
     * snapshot-then-fan-out discipline [inboundTextPeekTargets] /
     * [peekInboxRef] established, and for the same reason: `DatabaseManager` /
     * `IosVaultDatabase` thread-safety under genuinely concurrent access is
     * unproven on both platforms and must not acquire a second concurrent
     * caller.
     *
     * A contact that resolves to nothing (unknown contact, pre-v7 pairing with
     * no control inbox, missing/malformed cap, malformed inbox id) is SKIPPED,
     * and the caller must treat a missing entry as UNKNOWN — i.e. drain — never
     * as "nothing queued". That is the same fall-through [peekControlPending]'s
     * nulls produce.
     *
     * Order is preserved (the caller already CSPRNG-shuffled it). Blocking
     * (vault) — background dispatcher only.
     */
    internal fun inboundControlPeekTargets(contactIds: List<String>): List<PeekTarget> =
        // Freeze gate (inside), same as [inboundTextPeekTargets]: this snapshot hands
        // LIVE read capabilities to workers that have no vault of their own, so a
        // frozen phone must not produce it at all. Empty ⇒ every contact is
        // unknown ⇒ the caller falls through to the drain, which is itself
        // freeze-gated and reaches the relay zero times.
        ownedInboxPeekTargets(contactIds, DIR_INBOUND_CTL, "control peek snapshot")

    /**
     * The shared body of [inboundControlPeekTargets] and [inboundGroupPeekTargets]:
     * per contact, the contact-row check, the read-cap reconcile (BEFORE the cap is
     * read, exactly as [pollChannel] does), the [direction] row read and the cap /
     * inbox-id shape checks. A contact that resolves to nothing is skipped (UNKNOWN
     * to the caller). [label] is both the freeze-gate op and the log phrase.
     */
    private fun ownedInboxPeekTargets(contactIds: List<String>, direction: String, label: String): List<PeekTarget> {
        if (moveFrozen(label)) return emptyList()
        val out = mutableListOf<PeekTarget>()
        for (contactId in contactIds) {
            try {
                if (!contactExists(contactId)) continue
                maybeReconcileReadCap(contactId, direction)
                val rec = databaseManager.getInboxIdForContact(contactId, direction) ?: continue
                val cap = rec.cap
                if (cap.isNullOrEmpty() || !capValidForHeader(cap)) continue
                if (!isValidInboxId(rec.inboxId)) continue
                out.add(PeekTarget(contactId, rec.inboxId, cap))
            } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "$label failed: ${e::class.simpleName}")
            }
        }
        return out
    }

    /**
     * The resolve step of [peekControlPending]
     * (their side effects stay at the call sites): the contact-row check, then the
     * self-heal — finish any INTERRUPTED read-cap rotation BEFORE the cap is used, so
     * a peek can't 404 merely because we still hold the pre-rotation candidate
     * (cheap-gated on one `_meta` lookup) — then the [direction] row. null = UNKNOWN
     * (no contact, no row, or the read threw — logged under [logPhrase]).
     */
    private fun readOwnedInboxRecord(contactId: String, direction: String, logPhrase: String): InboxIdRecord? {
        if (!contactExists(contactId)) return null
        maybeReconcileReadCap(contactId, direction)
        return try {
            databaseManager.getInboxIdForContact(contactId, direction)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "$logPhrase: inbox read failed: ${e::class.simpleName}")
            null
        }
    }

    /**
     * The PURE-HTTP half of [peekControlPending], against an ALREADY-RESOLVED
     * target from [inboundControlPeekTargets] — byte-for-byte the same `/peek`
     * request, with every VAULT access removed so several of these can run at
     * once.
     *
     * It keeps the two RAM-only side effects the control peek owns and the
     * parallel unread prime deliberately does not — [noteRelayHealthy] (a 2xx on
     * this inbox under the cap we hold clears the control channel's 404 streak
     * exactly as a healthy drain would) and the [hasCompletedRelayRoundTrip]
     * latch — because both are lock-guarded RAM, not vault state. It records NO
     * 404 of its own, for the same reason [peekControlPending] does not: the
     * drain an unknown answer falls through to does that bookkeeping, and
     * counting it twice would trip the re-pair badge in half the cycles.
     *
     * Returns the queued-blob count, or null = UNKNOWN (drain anyway).
     */
    internal fun peekControlRef(target: PeekTarget): Int? {
        if (moveFrozen("control peek")) return null
        val outcome = peekOnce(target.inboxId, target.readCap)
        if (!outcome.live) return null
        noteRelayHealthy(target.contactId, Chan.CTL)
        noteRelayProvedOurState()   // see the drain's 2xx branch
        markRelayRoundTripCompleted()
        return outcome.pending
    }

    /**
     * Peeks every contact's inbound text inbox and returns a map of contactId
     * → pending blob count, for contacts with at least one waiting (count
     * drives an OS-style numeric unread badge). Shuffled order + small
     * inter-request jitter, matching the control poll's traffic discipline so
     * an observer can't align the sweep across cycles. Blocking — call from a
     * background dispatcher. Contacts whose peek is "unknown" (null) are
     * omitted (no badge rather than a wrong one).
     */
    fun peekUnreadCounts(blockedContactIds: Set<String> = emptySet()): Map<String, Int> =
        peekUnreadSweep(blockedContactIds).text

    /**
     * What one steady-state unread sweep learned. [text] is exactly what
     * [peekUnreadCounts] has always returned — the 1:1 TEXT inbox depths, and the
     * ONLY input to a contact's unread dot.
     *
     * [complete] (2026-10-14) is true ONLY when every peek this sweep issued got a
     * definite answer and the sweep was not refused by the move freeze. The one
     * consumer (Android's late-FCM-wake suppression,
     * `PushWakeFreshness`) may only claim "the app has seen every inbox" on proof.
     * It never feeds a count.
     *
     * [textAnswered] (2026-11-18) is every TEXT-inbox depth the relay ANSWERED,
     * a genuine 0 included, and [swept] is every contact the sweep walked. A
     * contact in [swept] but not in [textAnswered] is UNKNOWN (its peek failed),
     * which [text] alone cannot tell apart from an answered 0: the contact-dot carry
     * rule ([GroupManager.contactUnreadSweep]) keeps the dot already on screen for an
     * unknown peek. A move-frozen sweep walks nothing, so both are empty.
     *
     * [peekStamps] (2026-12-06) is, per swept contact, [ReadStamps.current]
     * read just before that contact's text peek: the publish drops an answer above 0
     * whose contact was read after it ([ContactUnreadSweep.applyTo]).
     */
    internal class UnreadPeek(
        val text: Map<String, Int>,
        val complete: Boolean = false,
        val textAnswered: Map<String, Int> = emptyMap(),
        val swept: Set<String> = emptySet(),
        val peekStamps: Map<String, Long> = emptyMap(),
    )

    /**
     * The steady-state unread sweep over every non-blocked contact's TEXT inbox, in a
     * CSPRNG-shuffled order with the usual inter-request jitter.
     */
    internal fun peekUnreadSweep(blockedContactIds: Set<String>): UnreadPeek {
        // Freeze gate BEFORE the contact walk, so a frozen phone pays neither the
        // vault enumeration nor the 100–400 ms inter-request sleeps. [peekInbox] is
        // gated too; this one only makes the refusal cheap.
        if (moveFrozen("unread sweep")) return UnreadPeek(emptyMap())
        // Only the ids are used below: wipe every decoded secret at once.
        val contacts = databaseManager.getAllContacts()
            .onEach { it.sharedSecret.secureWipe() }
            .filter { it.contactId !in blockedContactIds }  // never poll a blocked inbox
            .toMutableList()
        contacts.secureShuffle()  // CSPRNG Fisher–Yates — non-predictable sweep order
        val counts = mutableMapOf<String, Int>()
        val answered = mutableMapOf<String, Int>()
        val peekStamps = mutableMapOf<String, Long>()
        var requests = 0
        var complete = true
        for (c in contacts) {
            jitterBeforeRequest(requests); requests++
            // Before the request, so a read that lands while it is in flight is newer.
            peekStamps[c.contactId] = ReadStamps.current()
            val n = peekInbox(c.contactId)
            if (n == null) complete = false
            // Unknown (null) is NOT zero: absent from [answered] too.
            if (n != null) answered[c.contactId] = n
            if (n != null && n > 0) counts[c.contactId] = n
        }
        return UnreadPeek(counts, complete, answered, contacts.mapTo(mutableSetOf()) { it.contactId }, peekStamps)
    }

    /** The sweep's inter-request traffic discipline: 100–400 ms of jitter before every
     *  request except the very first ([requestsSoFar] == 0) of a pass. */
    private fun jitterBeforeRequest(requestsSoFar: Int) {
        if (requestsSoFar > 0) sleepMillis(jitterMs(RELAY_REQUEST_JITTER_BASE_MS, RELAY_REQUEST_JITTER_SPREAD_MS))
    }

    /**
     * One contact's inbound TEXT inbox, pre-resolved and pre-validated so a
     * `/peek` can be issued against it with NO further vault access. See
     * [inboundTextPeekTargets].
     */
    internal class PeekTarget(val contactId: String, val inboxId: String, val readCap: String) {
        // The read cap is the inbox OWNER capability (drain / DELETE / rotate BOTH
        // caps / push register), so never let a stray log or string interpolation
        // print it — same redaction rule as [InboundInboxRef].
        override fun toString() =
            "PeekTarget(contactId=[redacted], inboxId=[redacted], readCap=[redacted])"
    }

    /**
     * SNAPSHOT for the connect-time unread prime: every non-blocked contact's
     * inbound TEXT inbox as a (contactId, inboxId, readCap) triple, resolved with
     * exactly the per-contact lookup + shape checks [peekInbox] performs
     * (`getInboxIdForContact(id, "inbound")`, non-empty header-safe cap, valid inbox
     * id). Same rules as [allInboundTextInboxes] uses for push registration; this
     * one additionally carries the contactId the unread badge is keyed by, which
     * that enumeration deliberately drops.
     *
     * It exists so the parallel prime does ALL of its vault I/O here, once, on the
     * CALLING coroutine, BEFORE any fan-out — the workers then run pure HTTP
     * ([peekInboxRef]) and never touch the vault. `DatabaseManager` /
     * `IosVaultDatabase` thread-safety under genuinely concurrent access is
     * unproven, so this ordering is what keeps the prime from becoming its first
     * concurrent caller.
     *
     * A contact with no resolvable / malformed inbound inbox is silently SKIPPED —
     * there is nothing to peek, and a skipped contact simply gets no emission
     * (merge-only; see [GroupManager.primeUnreadCounts]). A per-contact vault read
     * that throws skips that contact rather than failing the snapshot. Blocking
     * (vault reads) — call from a background dispatcher.
     */
    internal fun inboundTextPeekTargets(blockedContactIds: Set<String> = emptySet()): List<PeekTarget> {
        // Freeze gate. No network here, but this snapshot hands LIVE read
        // capabilities to workers that then run with no vault of their own — so a
        // frozen phone must not produce it at all rather than rely on the per-worker
        // gate in [peekInboxRef]. Empty = nothing to fan out; the prime emits nothing.
        if (moveFrozen("unread prime")) return emptyList()
        val out = mutableListOf<PeekTarget>()
        // Only the ids are used below: wipe every decoded secret at once.
        for (contact in databaseManager.getAllContacts().onEach { it.sharedSecret.secureWipe() }) {
            val contactId = contact.contactId
            if (contactId in blockedContactIds) continue   // never poll a blocked inbox
            val rec = try {
                databaseManager.getInboxIdForContact(contactId, "inbound")
            } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "unread prime: inbox read failed: ${e::class.simpleName}")
                null
            } ?: continue
            val cap = rec.cap
            if (cap.isNullOrEmpty() || !capValidForHeader(cap)) continue
            if (!isValidInboxId(rec.inboxId)) continue
            out.add(PeekTarget(contactId, rec.inboxId, cap))
        }
        return out
    }

    // --- Relay-loss detection (control channel) -------------------------------
    // A PERSISTENT 404 on a contact's control inbox (the relay is up — it answered
    // 404 — but no longer knows the inbox) means the relay lost that contact's
    // inboxes. Inbox IDs are relay-minted, so a lost ID can't be re-registered:
    // the only recovery is re-pair, which we surface per-contact. Written from
    // both the control-poll and the on-demand message-poll coroutines (which can
    // run concurrently on different dispatchers), so access is lock-guarded; the
    // platform layer reads it right after the sweep and hands it to the UI via a
    // StateFlow / @Published.
    internal val RELAY_LOST_404_STREAK = 4   // internal so RelayLossTest pins the exact threshold
    // A 404 streak must ALSO persist for this wall-clock window before
    // it flags "relay-lost" — a burst of 404s (a fast-poll/converging window, or a
    // hostile relay 404-ing rapidly) then can't force a spurious "tap to re-pair"
    // badge; a genuine inbox-gone persists across it. `relayLostClockMs` is an
    // injectable clock seam so RelayLossTest drives the window without real waits.
    internal val RELAY_LOST_MIN_WINDOW_MS = 180_000L   // 3 min
    internal var relayLostClockMs: () -> Long = { currentTimeMillis() }
    // Each channel keeps its own 404 streak. A contact is "relay-lost" when a
    // BADGING channel's streak crosses the threshold, and the flag clears only
    // once every channel is healthy again. Plain maps/sets are not thread-safe
    // (on Kotlin/Native an unguarded race can corrupt/crash, not merely
    // interleave), so every read and write goes through [relayLossLock].
    private val relayLossLock = SyncLock()
    // Per-channel streak + the wall-clock (ms) of the FIRST 404 in that channel's
    // CURRENT streak. One map each, keyed by (channel, contactId), so a third
    // channel cannot be added by forgetting a fourth map.
    private val relay404Streak = mutableMapOf<Chan, MutableMap<String, Int>>()
    private val relay404FirstMs = mutableMapOf<Chan, MutableMap<String, Long>>()
    private val relayLostSet = mutableSetOf<String>()

    /**
     * The channels whose persistent 404 raises the "tap to re-pair" badge.
     *
     * Both 3.0 channels badge (the 2.0 group inbox is gone, see [Chan]).
     */
    private val badgingChannels = listOf(Chan.MAIN, Chan.CTL)

    /** contactIds whose inbox the relay has persistently 404'd — flag for re-pair. */
    fun relayLostContacts(): Set<String> = relayLossLock.withLock { relayLostSet.toSet() }

    /** Streak / first-ms map for one channel, created on first use. */
    private fun streakMap(chan: Chan) = relay404Streak.getOrPut(chan) { mutableMapOf() }
    private fun firstMsMap(chan: Chan) = relay404FirstMs.getOrPut(chan) { mutableMapOf() }

    /** A channel trips only when its streak has BOTH crossed the
     *  count threshold AND persisted for [RELAY_LOST_MIN_WINDOW_MS]. */
    private fun channelTripped(chan: Chan, contactId: String, now: Long): Boolean {
        val cnt = relay404Streak[chan]?.get(contactId) ?: 0
        val since = relay404FirstMs[chan]?.get(contactId)
        return cnt >= RELAY_LOST_404_STREAK && since != null && now - since >= RELAY_LOST_MIN_WINDOW_MS
    }

    /** Record a 404 on [contactId]'s [chan] inbox; flag past the streak. */
    private fun noteRelay404(contactId: String, chan: Chan) = relayLossLock.withLock {
        val m = streakMap(chan)
        val prev = m[contactId] ?: 0
        if (prev == 0) firstMsMap(chan)[contactId] = relayLostClockMs()   // first 404 of a fresh streak
        m[contactId] = prev + 1
        val now = relayLostClockMs()
        if (badgingChannels.any { channelTripped(it, contactId, now) }) relayLostSet.add(contactId)
    }

    /**
     * The relay has PROVEN [record]'s inbox alive — a 2xx on that exact inbox id,
     * authenticated with the capability we hold for it. That is the ONLY evidence
     * that justifies re-stamping the row's informational `expiresAt`, so this is
     * never reachable from a 404/429/transport-failure path: a genuinely reaped inbox
     * must keep falling through to the persistent-404 → re-pair signal, not be papered
     * over here.
     *
     * Steady state costs nothing (a comparison on a row the caller already read); the
     * write only happens inside the last [INBOX_LEASE_RENEW_BEFORE_MS] of the stamp,
     * or on a vault whose rows are already past it (the one-time repair). The write
     * itself is a forward-only single-column UPDATE keyed by the primary key, so it
     * can neither clobber a concurrently-rotated `cap` nor resurrect a deleted row.
     */
    private fun noteInboxProvenLive(record: InboxIdRecord) {
        val now = currentTimeMillis()
        if (record.expiresAt > now + INBOX_LEASE_RENEW_BEFORE_MS) return
        val renewed = now + VaultSeedDefaults.INBOX_LIFETIME_MS
        if (renewed <= record.expiresAt) return   // never walk the stamp backward
        try {
            databaseManager.touchInboxExpiry(record.inboxId, renewed)
        } catch (e: Exception) {
            // Best-effort hygiene — a failure changes nothing operational.
            platformLogWarn(
                LOG_TAG,
                "inbox lease re-stamp failed: ${e::class.simpleName}",
            )
        }
    }

    /** Record a healthy poll on one channel; clear the flag only if EVERY badging
     *  channel is healthy. */
    private fun noteRelayHealthy(contactId: String, chan: Chan) = relayLossLock.withLock {
        streakMap(chan).remove(contactId)
        firstMsMap(chan).remove(contactId)   // reset streak start
        if (badgingChannels.all { (relay404Streak[it]?.get(contactId) ?: 0) < RELAY_LOST_404_STREAK }) {
            relayLostSet.remove(contactId)
        }
    }

    // -----------------------------------------------------------------------
    // Double Ratchet (text channel). Engaged only when `dr-on/{id}` is set;
    // everything above (the static AES-GCM envelope + epoch/counter anti-replay)
    // is the unchanged legacy path for every other contact. See [ratchetManager].
    // -----------------------------------------------------------------------

    /** Ratchet-channel envelope — the static one MINUS epoch/counter, since the
     *  ratchet itself supplies message ordering and replay rejection. */
    private fun ratchetEnvelopeJson(plaintext: String, extraFieldsJson: String) =
        """{"t":${roundTimestampToMinute(currentTimeMillis())}$extraFieldsJson,"m":${jsonEscape(plaintext)}}"""

    // --- RAT2 (build spec 3.0 stage 2) -----------------------------------------
    //
    // A QR pairing made by 3.0 is born on the RAT2 ratchet (PairingVault): an ML-KEM-768
    // step in every DH step. Three message classes, sealed inside the AEAD: KEY (zero fill to the bucket,
    // carries the chain's KEM key / ciphertext), ANNOUNCE (the inbox announce) and
    // CONTENT (everything the user or the app sends). CONTENT goes only on a
    // content-ready chain, so a fresh pairing first exchanges an announce and up to
    // three key messages, which this manager sends on its own:
    //  - after every drain (and every commit of a screen drain), one KEY message when
    //    the state says one is owed, or when a fresh pairing has no traffic at all yet
    //    ([DoubleRatchet.rat2OpeningKeyDue]); posted to the peer's control inbox with
    //    X-No-Push, never a banner;
    //  - a user's content send that the chain refuses for readiness sends a KEY message
    //    instead (at most one per contact per [RAT2_READINESS_KEY_MIN_INTERVAL_MS]) and
    //    FAILS: the text stays in the existing send loop (three tries over a few
    //    seconds) and then on the failed bubble with its manual Retry. Nothing is
    //    written to disk (messages are never persisted);
    //  - an announce sealed on a chain that was not content-ready is sent once more as
    //    soon as the sending chain is content-ready, so the peer can confirm the
    //    address (see [drAnnounceConfirmedKey]). Its fields are kept in RAM only.
    // -----------------------------------------------------------------------

    private val rat2Lock = SyncLock()
    /** contactId → when a readiness key message was last sent. RAM only, scrubbed. */
    private val rat2ReadinessKeyAt = mutableMapOf<String, Long>()
    /** contactId → (announce fields, tries left) of an announce owed again on a ready chain. RAM only, scrubbed. */
    private val rat2AnnounceToConfirm = mutableMapOf<String, Pair<String, Int>>()
    /** Contacts whose held announce goes again at the end of the current send ([sendEnvelope]). RAM only, scrubbed. */
    private val rat2AnnounceResendAsked = mutableSetOf<String>()
    /**
     * Upgraded contacts whose kept hello was POSTed in this session (build spec 3.4 rule 1:
     * the same bytes once per session until the peer's first RAT2 message marks the state).
     * RAM only, scrubbed: a new session (a new unlock) posts it again.
     */
    private val upgradeHelloPosted = mutableSetOf<String>()

    /**
     * Contacts [serviceOwedUpgradeHellos] found owing no hello in this session (not an
     * upgraded, unmarked state). Nothing makes a state upgraded and unmarked inside a
     * session (the first unlock and a move import both come before it), so one look per
     * session is enough. RAM only, scrubbed.
     */
    private val upgradeHelloNotOwed = mutableSetOf<String>()

    /**
     * Upgraded contacts whose hello this session posted, or whose peer's first RAT2 message
     * this session opened, and that are not ready yet: the three hops of the upgrade
     * (hello, key message, key message) keep the control poll fast. Bounded like
     * [rat2SettingUp]: at most [CONTROL_FAST_EPISODE_MAX_MS] from when the latest contact
     * joined, and a contact joins at most once per session, so a peer still on 2.0 (which
     * never answers) cannot hold the poll fast past that bound or re-arm it each sweep.
     * Kept apart from [rat2SettingUp] because that one also means "a pairing is under way"
     * to the warm NEWNYM rung, which an upgrade waiting on an old peer must not. RAM only, scrubbed.
     */
    private val upgradeExchange = mutableSetOf<String>()
    private var upgradeExchangeStartedAtMs = 0L

    /** Why the next announce of a contact goes (for its debug line); absent = its first one. RAM only, scrubbed. */
    private val rat2AnnounceTriggerNext = mutableMapOf<String, Rat2ControlTrigger>()

    /**
     * Contacts this session sent a key message or an announce to that are not content-ready
     * yet (a pairing or introduction still setting up). While one is listed the control poll
     * stays fast, for at most [CONTROL_FAST_EPISODE_MAX_MS] from when the latest contact
     * joined the list. RAM only, scrubbed.
     */
    private val rat2SettingUp = mutableSetOf<String>()

    /** Contacts whose channel-lost notice this session owed again ([reoweChannelLostNoticeOnRat2]). RAM only, scrubbed. */
    private val channelLostReowed = mutableSetOf<String>()
    private var rat2SetupEpisodeStartedAtMs = 0L

    /** What a RAT2 control send is, for its one debug line. */
    internal enum class Rat2ControlKind(val label: String) { ANNOUNCE("announce"), KEY("key"), HELLO("hello"), NOTICE("notice") }

    /** Why a RAT2 control send goes, for its one debug line. */
    internal enum class Rat2ControlTrigger(val label: String) {
        BIRTH("birth"), AFTER_OPEN("after-open"), REFUSED_SEND("refused-send"), RESEND("resend"), STATUS("status"),
    }

    /**
     * After a RAT2 control send: one debug line (kind, trigger, outcome; never an
     * identifier: [platformLog] reaches only the debug-build log and the Debug-mode log
     * buffer), and for a landed key message, announce or hello the control fast poll.
     */
    private fun noteRat2ControlSend(contactId: String, kind: Rat2ControlKind, trigger: Rat2ControlTrigger, ok: Boolean) {
        platformLog(LOG_TAG, "rat2 control send: ${kind.label}, trigger ${trigger.label}, ${if (ok) "sent" else "not sent"}")
        if (!ok || kind == Rat2ControlKind.NOTICE) return
        val now = controlConvergenceClockMs()
        // A bare arm: it opens the window (a new episode when it had lapsed) but never
        // re-anchors a running one, so repeated key messages cannot hold it open.
        armControlConvergence(progress = false)
        if (kind == Rat2ControlKind.KEY || kind == Rat2ControlKind.ANNOUNCE) {
            rat2Lock.withLock { if (rat2SettingUp.add(contactId)) rat2SetupEpisodeStartedAtMs = now }
        }
    }

    /**
     * True while a listed contact is still setting up, or an upgrade exchange is under way,
     * and that episode is inside its bound.
     */
    private fun rat2SetupKeepsFast(now: Long): Boolean = rat2Lock.withLock {
        fun inside(listed: Boolean, startedAt: Long) =
            listed && (now < startedAt || now - startedAt < CONTROL_FAST_EPISODE_MAX_MS)
        inside(rat2SettingUp.isNotEmpty(), rat2SetupEpisodeStartedAtMs) ||
            inside(upgradeExchange.isNotEmpty(), upgradeExchangeStartedAtMs)
    }

    /** [contactId] joins [upgradeExchange]; only its first join in a session starts an episode. */
    private fun noteUpgradeExchange(contactId: String) {
        val now = controlConvergenceClockMs()
        rat2Lock.withLock { if (upgradeExchange.add(contactId)) upgradeExchangeStartedAtMs = now }
    }

    /**
     * Per contact: a digest of the stored state the value was read from, and the value. A
     * state write changes the stored value, so a stale entry is never returned (whoever
     * wrote it: a send, a drain, a pairing, a move import); no write path has to invalidate.
     * Contact ids (social-graph state): cleared by [scrubInMemory].
     */
    private val v3StateCache = HashMap<String, Pair<ByteArray, ContactV3State?>>()
    private val v3StateCacheLock = SyncLock()

    /**
     * The screens' view of [contactId]'s 3.0 state ([ContactV3State]); null when it has no
     * RAT2 state (an older contact, none yet, or a read that failed). Never throws.
     *
     * Cost: one vault meta read and a SHA-256 of the stored value (a few KB) on every call;
     * the state is decoded only when the stored value changed since the last call for that
     * contact. Takes no ratchet lock (it reads what is committed), so it never waits on a
     * drain or a send. Call it off the main thread (it reads the vault).
     *
     * [ContactV3State.settingUp] is set here, not in the cached value: it also reads the lost
     * latch (one more meta read), and a lost contact is never "setting up".
     */
    fun contactV3State(contactId: String): ContactV3State? {
        val value = contactV3StateFromStoredState(contactId) ?: return null
        if (value.ready || value.waiting) return value
        val lost = try { databaseManager.getMeta(drLostKey(contactId)) != null } catch (_: Exception) { true }
        return if (lost) value else value.copy(settingUp = true)
    }

    private fun contactV3StateFromStoredState(contactId: String): ContactV3State? {
        val stored = try {
            databaseManager.getMeta(VaultRatchetStore.stateKey(contactId, RATCHET_TEXT_CHANNEL))
        } catch (_: Exception) { null }
        if (stored.isNullOrEmpty()) {
            v3StateCacheLock.withLock { v3StateCache.remove(contactId) }
            return null
        }
        val storedBytes = stored.encodeToByteArray()
        val digest = try { sha256(storedBytes) } finally { storedBytes.secureWipe() }
        v3StateCacheLock.withLock {
            v3StateCache[contactId]?.let { (d, v) -> if (constantTimeEquals(d, digest)) return v }
        }
        var blob: ByteArray? = null
        var live: DoubleRatchet? = null
        val value = try {
            val b = decodeBase64(stored)
            blob = b
            if (b.isEmpty()) null
            else if (b[0] != DoubleRatchet.SER_VERSION_RAT2) waitingForUpgradeOrNull(contactId)
            else DoubleRatchet.deserialize(b).also { live = it }.rat2Status()?.let { ContactV3State.of(it) }
        } catch (_: Exception) {
            null
        } finally {
            live?.wipe()
            blob?.secureWipe()
        }
        v3StateCacheLock.withLock { v3StateCache[contactId] = digest to value }
        return value
    }

    /**
     * A v3 contact whose stored state is not RAT2 yet (its upgrade has not run, or could
     * not run in this session): shown as waiting, birth "upgrade" (build spec 14). An older
     * (pre-v3) contact answers null: it is not upgraded, it is removed.
     */
    private fun waitingForUpgradeOrNull(contactId: String): ContactV3State? {
        val v3 = try {
            databaseManager.getContact(contactId)?.let { r -> r.sharedSecret.secureWipe(); r.ratchetBootstrapV3 }
        } catch (_: Exception) { null }
        return if (v3 == true) ContactV3State(ContactV3State.BIRTH_UPGRADE, ready = false, marked = false, waiting = true) else null
    }

    /** Where the after-drain key message is sent. Test seam, like [ackLauncher]:
     *  production runs it on an IO coroutine, never on the drain's thread. */
    internal var rat2KeyLauncher: (() -> Unit) -> Unit = { work -> ackScope.launch { work() } }

    /** The clock of the readiness key message's rate limit. Test seam. */
    internal var rat2NowMs: () -> Long = { currentTimeMillis() }

    /** POSTs one sealed RAT2 [wire] (whole: the magic is part of its header). */
    private fun postRat2Wire(
        contactId: String, target: InboxIdRecord, writeCap: String, wire: ByteArray,
        noPush: Boolean, ttlSeconds: Long?, status: SendStatus?,
        control: Pair<Rat2ControlKind, Rat2ControlTrigger>? = null,
    ): Boolean {
        val url = validatedInboxUrl(target.inboxId, ttlSeconds = ttlSeconds)
        val posted = postWithTransientRetry(url, wire, sendHeaders(writeCap, noPush),
            Chan.entries.firstOrNull { it.outDir == target.direction }?.logLabel ?: "text")
        if (posted?.code == 404) status?.inboxGone = true
        notePeerInboxAnswer(contactId, target.inboxId, posted)
        if (posted == null) status?.transportFailed = true
        val ok = posted?.isSuccess == true
        // An accepted append proves this outbound inbox alive (see [noteInboxProvenLive]).
        if (ok) noteInboxProvenLive(target)
        control?.let { (kind, trigger) -> noteRat2ControlSend(contactId, kind, trigger, ok) }
        return ok
    }

    /** Seals one message on the contact's RAT2 state and posts it. Caller holds [sendOrderLock]. */
    private fun sendOverRat2(
        contactId: String, envelopeJson: String, messageClass: Rat2MessageClass, noPush: Boolean,
        postTo: InboxIdRecord?, ttlSeconds: Long?, status: SendStatus?, announceFields: String?,
        statusNotice: Boolean = false,
    ): Boolean {
        val target = postTo ?: databaseManager.getInboxIdForContact(contactId, "outbound") ?: return false
        val writeCap = target.cap
        if (writeCap.isNullOrEmpty() || !capValidForHeader(writeCap) || !isValidInboxId(target.inboxId)) {
            platformLogWarn(LOG_TAG, "ratchet send: outbound writeCap invalid")
            return false
        }
        val outcome = try {
            ratchetManager.tryEncryptRat2(contactId, RATCHET_TEXT_CHANNEL, messageClass, envelopeJson)
        } catch (e: Exception) {
            platformLogError(LOG_TAG, "ratchet encrypt failed: ${e::class.simpleName}")
            return false
        }
        return when (outcome) {
            is Rat2SendOutcome.Sealed -> {
                val control = when {
                    messageClass == Rat2MessageClass.ANNOUNCE -> Rat2ControlKind.ANNOUNCE to
                        (rat2Lock.withLock { rat2AnnounceTriggerNext.remove(contactId) } ?: Rat2ControlTrigger.BIRTH)
                    statusNotice -> Rat2ControlKind.NOTICE to Rat2ControlTrigger.STATUS
                    else -> null
                }
                val ok = postRat2Wire(contactId, target, writeCap, outcome.wire, noPush, ttlSeconds, status, control)
                if (messageClass == Rat2MessageClass.ANNOUNCE && announceFields != null && ok) {
                    rat2Lock.withLock {
                        if (outcome.chainWasContentReady) rat2AnnounceToConfirm.remove(contactId)
                        else rat2AnnounceToConfirm[contactId] = announceFields to RAT2_ANNOUNCE_CONFIRM_TRIES
                    }
                }
                ok
            }
            Rat2SendOutcome.NotContentReady -> {
                if (messageClass == Rat2MessageClass.ANNOUNCE) rat2Lock.withLock { rat2AnnounceTriggerNext.remove(contactId) }
                if (statusNotice) {
                    // A status notice before readiness is skipped quietly: no key message and no
                    // announce go because of it (the setup is driven by the drains and the user's
                    // own sends, so nothing crosses in the same round).
                    platformLog(LOG_TAG, "status notice skipped: the secure channel is still being set up")
                    return false
                }
                // Counts only, no identifier.
                platformLogWarn(LOG_TAG, "send not made yet: the secure channel is still being set up — a key message goes first")
                sendRat2KeyForReadinessLocked(contactId)
                false
            }
            Rat2SendOutcome.TooLarge -> { platformLogWarn(LOG_TAG, "message too large to send"); false }
            else -> { platformLogWarn(LOG_TAG, "ratchet send: the RAT2 state refused to seal"); false }
        }
    }

    /**
     * Seals and POSTs one KEY message (zero fill, bucket-sized) to the peer's control inbox (else its text
     * inbox) with X-No-Push. Caller holds [sendOrderLock]. [keepUncommittedAdvance]: an
     * app-initiated key message never discards a screen's uncommitted advance (it is
     * owed again after the commit). Never throws.
     */
    private fun sendRat2KeyLocked(contactId: String, keepUncommittedAdvance: Boolean, trigger: Rat2ControlTrigger): Boolean = try {
        // Never on an unmarked upgraded state (build spec 13.4): only its kept hello goes
        // until the peer's first RAT2 message marks it. An unreadable status sends nothing.
        val unmarkedOrUnknown = ratchetManager.rat2Status(contactId, RATCHET_TEXT_CHANNEL)?.first?.unmarked != false
        if (acksClosed || moveFrozen("send") || unmarkedOrUnknown) false else {
            val ctl = databaseManager.getInboxIdForContact(contactId, DIR_OUTBOUND_CTL)
            val target = ctl ?: databaseManager.getInboxIdForContact(contactId, "outbound")
            val cap = target?.cap
            if (target == null || cap.isNullOrEmpty() || !capValidForHeader(cap) || !isValidInboxId(target.inboxId)) false
            else {
                val outcome = ratchetManager.tryEncryptRat2(
                    contactId, RATCHET_TEXT_CHANNEL, Rat2MessageClass.KEY, null, keepUncommittedAdvance,
                )
                if (outcome !is Rat2SendOutcome.Sealed) false
                else postRat2Wire(
                    contactId, target, cap, outcome.wire, noPush = true,
                    ttlSeconds = if (ctl != null) CONTROL_APPEND_TTL_SECONDS else null, status = null,
                    control = Rat2ControlKind.KEY to trigger,
                )
            }
        }
    } catch (e: Exception) {
        platformLogWarn(LOG_TAG, "ratchet: key message failed: ${e::class.simpleName}")
        false
    }

    /**
     * POSTs the hello an upgraded, unmarked state keeps (build spec 3.4 rule 1, 13.4 a): the
     * SAME stored bytes, to the peer's control inbox (else its text inbox), with X-No-Push,
     * at most once per session. Nothing is sealed and nothing is written. A peer still on
     * 2.0 acknowledges and drops it; a duplicate at a 3.0 peer is refused before any
     * crypto. Caller holds [sendOrderLock]. Never throws.
     */
    private fun postUpgradeHelloLocked(contactId: String) {
        try {
            if (acksClosed || moveFrozen("send")) return
            if (rat2Lock.withLock { contactId in upgradeHelloPosted }) return
            val hello = ratchetManager.storedUnmarkedHello(contactId, RATCHET_TEXT_CHANNEL) ?: return
            try {
                val ctl = databaseManager.getInboxIdForContact(contactId, DIR_OUTBOUND_CTL)
                val target = ctl ?: databaseManager.getInboxIdForContact(contactId, "outbound")
                val cap = target?.cap
                if (target == null || cap.isNullOrEmpty() || !capValidForHeader(cap) || !isValidInboxId(target.inboxId)) return
                val ok = postRat2Wire(
                    contactId, target, cap, hello, noPush = true,
                    ttlSeconds = if (ctl != null) CONTROL_APPEND_TTL_SECONDS else null, status = null,
                    // The same kept bytes every session until the peer answers: always a resend of the upgrade's hello.
                    control = Rat2ControlKind.HELLO to Rat2ControlTrigger.RESEND,
                )
                if (ok) {
                    rat2Lock.withLock { upgradeHelloPosted.add(contactId) }
                    // The answer is a key message on our control inbox: poll fast for it.
                    noteUpgradeExchange(contactId)
                }
            } finally {
                hello.secureWipe()
            }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "ratchet: upgrade hello failed: ${e::class.simpleName}")
        }
    }

    /**
     * A content send refused for readiness: one KEY message, rate-limited per contact.
     * When this side still holds an announce sealed on a chain that was not ready, the
     * announce goes again instead (after the lock, see [resendHeldRat2AnnounceIfAsked]):
     * it steps the peer the same way, and a peer that scanned only this side's
     * secret-only code cannot answer anything until it has the address (a lost first
     * announce would otherwise stall the pairing). Caller holds [sendOrderLock].
     */
    private fun sendRat2KeyForReadinessLocked(contactId: String) {
        val now = rat2NowMs()
        val (due, announceHeld) = rat2Lock.withLock {
            val last = rat2ReadinessKeyAt[contactId]
            if (last != null && now >= last && now - last < RAT2_READINESS_KEY_MIN_INTERVAL_MS) false to false
            else {
                rat2ReadinessKeyAt[contactId] = now
                val held = rat2AnnounceToConfirm.containsKey(contactId)
                if (held) rat2AnnounceResendAsked.add(contactId)
                true to held
            }
        }
        if (due && !announceHeld) sendRat2KeyLocked(contactId, keepUncommittedAdvance = false, trigger = Rat2ControlTrigger.REFUSED_SEND)
    }

    /** Sends the held announce once when [sendRat2KeyForReadinessLocked] asked for it. Never under [sendOrderLock]. Never throws. */
    private fun resendHeldRat2AnnounceIfAsked(contactId: String) {
        try {
            val fields = rat2Lock.withLock {
                if (!rat2AnnounceResendAsked.remove(contactId)) null else rat2AnnounceToConfirm[contactId]?.first
            } ?: return
            rat2Lock.withLock { rat2AnnounceTriggerNext[contactId] = Rat2ControlTrigger.REFUSED_SEND }
            sendEnvelope(
                contactId, "", fields, chan = Chan.CTL, noPush = true,
                ttlSeconds = CONTROL_APPEND_TTL_SECONDS, announce = true,
            )
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "ratchet: held announce failed: ${e::class.simpleName}")
        }
    }

    /**
     * After a drain of a v3 contact (and after a screen drain's commit): if its STORED
     * state is RAT2 and owes something — a key message, the opening key message of a
     * fresh pairing, or the second announce — the work is launched on [rat2KeyLauncher].
     * A cheap probe when nothing is owed. Never throws.
     */
    private fun afterRat2Drain(contactId: String) {
        if (acksClosed) return
        try {
            val (status, openingDue) = ratchetManager.rat2Status(contactId, RATCHET_TEXT_CHANNEL) ?: return
            // Ready: it no longer keeps the control poll fast.
            val ready = status.sendChainContentReady && !status.unmarked
            if (ready) rat2Lock.withLock { rat2SettingUp.remove(contactId); upgradeExchange.remove(contactId) }
            // An upgraded state the peer's first RAT2 message (its hello) has just marked: the
            // key messages still to come are worth the fast poll, on this side too.
            else if (status.birth == Rat2Birth.UPGRADE && !status.unmarked) noteUpgradeExchange(contactId)
            val confirmDue = status.sendChainContentReady && rat2Lock.withLock { rat2AnnounceToConfirm.containsKey(contactId) }
            // Upgrade in place: the kept hello is posted once per session while unmarked,
            // and dropped from the state once marked.
            val helloDue = status.hasStoredHello &&
                (!status.unmarked || rat2Lock.withLock { contactId !in upgradeHelloPosted })
            if (!status.pendingKeyMessage && !openingDue && !confirmDue && !helloDue) return
            rat2KeyLauncher { serviceRat2Obligations(contactId) }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "ratchet: after-drain key check failed: ${e::class.simpleName}")
        }
    }

    /**
     * Called by the control sweep ([GroupManager.pollAllControls]) after its drains: every
     * upgraded, unmarked contact whose hello this session has not posted gets it posted
     * now, without waiting for a drain of that contact. The sweep peeks before it drains,
     * so an empty control inbox is never drained, and the text inbox is drained only by an
     * open conversation: with nothing waiting on either side, no drain would ever come and
     * neither side's hello would go (both phones updated, contact list open: "waiting"
     * for good). Nothing is drained here. A contact found owing nothing is not looked at
     * again this session; one whose post failed is tried again at the next sweep (the
     * post itself is once per session, [postUpgradeHelloLocked]). Never throws.
     */
    internal fun serviceOwedUpgradeHellos(contactIds: List<String>) {
        if (acksClosed) return
        for (contactId in contactIds) {
            try {
                if (rat2Lock.withLock { contactId in upgradeHelloPosted || contactId in upgradeHelloNotOwed }) continue
                // Null: not a RAT2 state (an older contact, a state of another form) or none.
                val status = ratchetManager.rat2Status(contactId, RATCHET_TEXT_CHANNEL)?.first
                if (status == null || !status.unmarked || !status.hasStoredHello) {
                    rat2Lock.withLock { upgradeHelloNotOwed.add(contactId) }
                    continue
                }
                rat2KeyLauncher { serviceRat2Obligations(contactId) }
            } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "ratchet: owed hello check failed: ${e::class.simpleName}")
            }
        }
    }

    /** The work [afterRat2Drain] launches. Re-checks the state under the send lock, so two
     *  drains that both saw a key owed send it once. Never throws. */
    private fun serviceRat2Obligations(contactId: String) {
        try {
            if (acksClosed) return
            var announceFields: String? = null
            sendOrderLock(contactId).withLock {
                val (status, openingDue) = ratchetManager.rat2Status(contactId, RATCHET_TEXT_CHANNEL) ?: return
                if (status.hasStoredHello) {
                    if (status.unmarked) postUpgradeHelloLocked(contactId)
                    // Marked: the peer answered on RAT2, so the kept bytes are never needed again.
                    else if (ratchetManager.dropHelloOfMarkedState(contactId, RATCHET_TEXT_CHANNEL)) {
                        platformLog(LOG_TAG, "ratchet: upgrade answered — the kept hello is dropped")
                    }
                }
                if (status.pendingKeyMessage || openingDue) {
                    sendRat2KeyLocked(
                        contactId, keepUncommittedAdvance = true,
                        trigger = if (openingDue) Rat2ControlTrigger.BIRTH else Rat2ControlTrigger.AFTER_OPEN,
                    )
                }
                if (status.sendChainContentReady) {
                    announceFields = rat2Lock.withLock {
                        val entry = rat2AnnounceToConfirm[contactId] ?: return@withLock null
                        if (entry.second <= 1) rat2AnnounceToConfirm.remove(contactId)
                        else rat2AnnounceToConfirm[contactId] = entry.first to (entry.second - 1)
                        entry.first
                    }
                }
            }
            // Outside the lock: [sendEnvelope] takes it. A success on the ready chain
            // removes the entry ([sendOverRat2]).
            announceFields?.let { fields ->
                rat2Lock.withLock { rat2AnnounceTriggerNext[contactId] = Rat2ControlTrigger.RESEND }
                sendEnvelope(
                    contactId, "", fields, chan = Chan.CTL, noPush = true,
                    ttlSeconds = CONTROL_APPEND_TTL_SECONDS, announce = true,
                )
            }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "ratchet: owed key work failed: ${e::class.simpleName}")
        }
    }

    // --- v3: "secure channel lost — pair again" (docs/ratchet-bootstrap-plan.md §3.5) ---

    /**
     * True when the one-time-bootstrap ("v3") secure channel with [contactId] is gone
     * and the contact must be paired again — on THIS phone (its stored ratchet state
     * was proven corrupt) or on the PEER's (it told us). While true, text, the inbox
     * announce and the sealed control kinds to this contact FAIL instead of being sent;
     * nothing falls back to the static envelope. Cleared only by deleting the contact
     * (a re-pair).
     *
     * The platform surface for step B of the plan, worded "secure channel lost — pair
     * again". Never throws;
     * an unreadable vault answers false (it is a display hint — the send gate does
     * its own read).
     */
    fun secureChannelLost(contactId: String): Boolean = try {
        databaseManager.getMeta(drLostKey(contactId)) != null
    } catch (_: Exception) { false }

    /** True when [contactId] was paired with the one-time ratchet bootstrap (the
     *  contact-row flag). Never throws; an unreadable row answers false, so it is never
     *  the input of the older-contact removal ([V3FirstUnlock.removeOlderContacts] reads
     *  the record itself). */
    fun isRatchetBootstrapV3(contactId: String): Boolean = try {
        databaseManager.getContact(contactId)?.let { c -> c.sharedSecret.secureWipe(); c.ratchetBootstrapV3 } ?: false
    } catch (_: Exception) { false }

    /**
     * The v3 send gate: true = do NOT send ratchet traffic to this contact.
     *
     * What an unreadable marker does depends on the platform, because `getMeta` has no
     * "could not read" answer:
     *  - Android: a failed read THROWS, so the send is refused (fail closed) — one
     *    transient read costs a visible retry;
     *  - iOS: a failed read returns null, indistinguishable from "not lost", so the
     *    send PROCEEDS. If the channel really is lost, each send made during the read
     *    failure is one ratchet-sealed message the peer cannot read (lost, not exposed),
     *    and if OUR state is the corrupt one the send fails anyway at the state load.
     * Making iOS fail closed here would need a tri-state `_meta` read in VaultDatabase.
     */
    /**
     * This side lost its state and already sent the channel-lost notice, yet the contact
     * still writes on RAT2 (a hello or any RAT2 message): it did not get the notice, or could
     * not open it (it was still on 2.0, holding the old row secret). The notice is owed
     * again, so the next control sweep sends it ([redriveChannelLostNotices]). Bound: once
     * per contact per session (an unlock). Never throws.
     */
    private fun reoweChannelLostNoticeOnRat2(contactId: String, blobs: List<String>) {
        try {
            if (rat2Lock.withLock { contactId in channelLostReowed }) return
            if (databaseManager.getMeta(drLostKey(contactId)) != DR_LOST_NOTICE_SENT) return
            if (blobs.none { b -> try { isRat2Wire(decodeBase64(b)) } catch (_: Exception) { false } }) return
            rat2Lock.withLock { channelLostReowed.add(contactId) }
            putMetaBestEffort(drLostKey(contactId), DR_LOST_NOTICE_OWED)
            platformLog(LOG_TAG, "channel-lost notice owed again: the contact still writes on the new ratchet")
        } catch (_: Exception) { /* best effort: the next drain tries again */ }
    }

    private fun channelLostBlocksSend(contactId: String): Boolean = try {
        databaseManager.getMeta(drLostKey(contactId)) != null
    } catch (_: Exception) { true }

    /**
     * Latches [drLostKey] with [value] if it is not set yet. Never overwrites: the
     * first cause wins (ours, or the peer's notice). Best effort — the corrupt state
     * that caused it is still there, so the next operation latches again. False only
     * when a read or the write threw (the latch is not known to be there); a latch
     * already set, or a contact that is gone, is true.
     */
    private fun latchChannelLost(contactId: String, value: String): Boolean {
        return try {
            if (databaseManager.getMeta(drLostKey(contactId)) != null) return true
            if (!contactExists(contactId)) return true   // never resurrect a deleted contact's state
            databaseManager.putMeta(drLostKey(contactId), value)
            // Counts only — never an identifier.
            platformLogWarn(LOG_TAG, "secure channel lost for one contact (${if (value == DR_LOST_BY_PEER) "peer" else "local"}) — pair again")
            true
        } catch (_: Exception) { false /* best effort — re-latched by the next operation */ }
    }

    /**
     * Applies a received [CONTROL_KIND_CHANNEL_LOST] notice: the peer's v3 state is
     * gone, so nothing we send it on the ratchet can be read — show the same "pair
     * again" state here. Only for a v3 contact (a legacy pairing re-initialises on
     * its own and has no such state). Never throws. False when the contact read or the
     * latch threw: the static drain then leaves the notice on the relay (not acked, the
     * baseline not moved) so the next drain applies it.
     */
    private fun applyChannelLostNotice(contactId: String): Boolean {
        return try {
            val c = databaseManager.getContact(contactId) ?: return true
            val v3 = c.ratchetBootstrapV3
            c.sharedSecret.secureWipe()
            if (!v3) {
                platformLogWarn(LOG_TAG, "drop: channel-lost notice for a non-v3 pairing")
                return true
            }
            latchChannelLost(contactId, DR_LOST_BY_PEER)
        } catch (_: Exception) { false }
    }

    /**
     * Sends every owed "channel lost" notice ([DR_LOST_NOTICE_OWED] → [DR_LOST_NOTICE_SENT]
     * on a landed append). Rides the control sweep (SessionManagers), so it needs no
     * timer of its own and never runs under a ratchet or send lock. The notice is a
     * static-envelope chatty control kind with an empty body — it carries no secret
     * and rides no ratchet (the state it reports is gone). Returns how many were sent.
     * Never throws.
     */
    fun redriveChannelLostNotices(): Int {
        var sent = 0
        try {
            // Only v3 contacts can owe a notice; a vault without one reads no `_meta`.
            val v3Ids = databaseManager.getAllContacts().mapNotNull { c ->
                c.sharedSecret.secureWipe()
                if (c.ratchetBootstrapV3) c.contactId else null
            }
            for (contactId in v3Ids) {
                val key = drLostKey(contactId)
                if (databaseManager.getMeta(key) != DR_LOST_NOTICE_OWED) continue
                // A peer whose control inbox the relay keeps answering 404 for has
                // deleted us (or its inbox expired): the notice cannot land, so stop
                // re-POSTing it every sweep. Nothing is written — the notice stays
                // owed and goes out if a later send to that inbox ever lands (the
                // evidence clears on any 2xx, and ages out after a week).
                if (controlInboxVerdict(contactId) != PeerInboxVerdict.SEND) continue
                val ok = try {
                    sendDirectControl(contactId, CONTROL_KIND_CHANNEL_LOST, "{}", noPush = true, ttlSeconds = CONTROL_APPEND_TTL_SECONDS)
                } catch (_: Exception) { false }
                if (ok) {
                    // Re-checked: the contact may have been deleted (re-pair) meanwhile.
                    if (contactExists(contactId)) putMetaBestEffort(key, DR_LOST_NOTICE_SENT)
                    sent++
                }
            }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "channel-lost notice redrive failed: ${e::class.simpleName}")
        }
        if (sent > 0) platformLog(LOG_TAG, "channel-lost notice sent to $sent contact(s)")
        return sent
    }

    // --- v3 key confirmation (docs/ratchet-bootstrap-plan.md §4.1 last bullet) ---------

    /**
     * Records what one v3 ratchet drain proved about the bootstrap: any wire that
     * DECRYPTED ⇒ confirmed (sticky, never reverts); otherwise, wires that were looked
     * at and refused (not deferred, not left for the next drain) ⇒ the first such moment
     * is stamped. Best effort; never throws.
     */
    private fun noteKeyConfirmation(contactId: String, decrypted: List<ByteArray?>, report: RatchetManager.DecryptBatchReport) {
        try {
            val key = drKeyConfirmKey(contactId)
            val cur = databaseManager.getMeta(key)
            if (cur == KEY_CONFIRMED) return
            // RAT2: a KEY message (or CONTENT from a not-ready chain) authenticated too.
            if (decrypted.any { it != null } || report.decrypted.isNotEmpty()) {
                databaseManager.putMeta(key, KEY_CONFIRMED)
                return
            }
            // A RAT2 large-gap refusal is decided from the header alone (one forged header
            // is enough), so it is no evidence about the pairing's keys (build spec 13.11).
            val refused = decrypted.indices.any {
                decrypted[it] == null && it !in report.deferred && it !in report.notProcessed &&
                    report.rat2Refusals[it] != Rat2Refusal.LARGE_GAP_BEYOND_BUDGET
            }
            if (refused && cur == null && contactExists(contactId)) {
                databaseManager.putMeta(key, currentTimeMillis().toString())
            }
        } catch (_: Exception) { /* best effort — the next drain records it */ }
    }

    /**
     * The stripped-`ek` half of key confirmation (docs/ratchet-bootstrap-plan.md §5.4):
     * a static blob on a v3 contact's CONTROL inbox that the row's static key did not
     * open, while this side is still PENDING (no outbound text row — it waits for the
     * announce). A peer that saved this pairing LEGACY (our full code reached it
     * without `ek`) announces on the static envelope under the halves secret, which a
     * v3 row does not hold, so its announce can never open here and would otherwise
     * leave this side waiting forever. Stamps the first such moment exactly like a
     * refused ratchet wire, so [pairingKeyConfirmationFailed] answers after the same
     * grace and a later decrypting ratchet wire still flips it to confirmed.
     *
     * Records only: the blob stays rejected, nothing is applied, reset or deleted.
     * Gated to the wait: never once the marker is present (confirmed is sticky, the
     * first stamp wins), never for a side that already holds the peer's rows. Who can
     * provoke it: the same senders as the ratchet-junk stamp (the relay, or anyone
     * holding this side's control write cap from the full code it shows). An
     * authentic static chatty kind from a v3 peer opens under the row key and never
     * reaches here. Best effort; never throws; no identifier logged.
     */
    private fun noteUnopenedStaticWhilePending(contactId: String) {
        try {
            val key = drKeyConfirmKey(contactId)
            if (databaseManager.getMeta(key) != null) return
            if (databaseManager.getInboxIdForContact(contactId, "outbound") != null) return
            if (!contactExists(contactId)) return
            databaseManager.putMeta(key, currentTimeMillis().toString())
            platformLogWarn(LOG_TAG, "v3 pairing: a static control blob this pairing cannot open arrived while waiting for the announce")
        } catch (_: Exception) { /* best effort — the next drain records it */ }
    }

    /**
     * True when a v3 pairing has provably FAILED: ratchet traffic from the peer has
     * been arriving for at least [KEY_CONFIRM_GRACE_MS] and none of it has ever
     * decrypted — the two phones derived different keys. The UI shows "pairing failed
     * — start again" (the pending side would otherwise wait forever for an announce it
     * cannot read). See [pairingKeyConfirmationFailed] (companion) for the rule.
     */
    fun pairingKeyConfirmationFailed(contactId: String): Boolean =
        pairingKeyConfirmationFailed(databaseManager, contactId)

    /** The relay base URL this instance sends to right now (relay groups share it). */
    internal fun currentRelayBaseUrl(): String = relayBaseUrl

    // --- Deferred sealed control -----------------------------------------------
    // The wire is ratchet ciphertext only — no key material; the ratchet state that
    // opens it is in the same vault anyway.

    /** One deferred sealed-control wire: when it was first deferred, how long it may
     *  stay deferred, and the ratchet ciphertext itself. */
    internal class DeferredCtl(val stampMs: Long, val maxAgeMs: Long, val wire: ByteArray)

    // Stored as `<stampMs>:<maxAgeMs>:<base64 wire>` entries joined by ',' (none of
    // the separators is in the base64 alphabet).
    private fun loadDeferredCtl(contactId: String): List<DeferredCtl> = try {
        val raw = databaseManager.getMeta(drCtlDeferredKey(contactId))
        if (raw.isNullOrEmpty()) emptyList()
        else raw.split(',').mapNotNull { e ->
            val parts = e.split(':')
            if (parts.size != 3) return@mapNotNull null
            val stamp = parts[0].toLongOrNull() ?: return@mapNotNull null
            val age = parts[1].toLongOrNull()?.coerceIn(0L, CTL_DEFER_MAX_AGE_MS) ?: return@mapNotNull null
            val wire = try { decodeBase64(parts[2]) } catch (_: Exception) { null }
            if (wire == null || wire.isEmpty()) null else DeferredCtl(stamp, age, wire)
        }.sortedBy { it.stampMs }
    } catch (_: Exception) { emptyList() }

    /** Does [contactId] hold deferred sealed control? The control sweep drains
     *  such a contact even when its peek answers 0, so the deferral is retried / aged. */
    internal fun hasDeferredSealedControl(contactId: String): Boolean = hasDeferredCtl(contactId)

    /**
     * Must the control sweep DRAIN [contactId] even though its control inbox
     * peeked empty? Only when a deferral is actually DUE — a held entry whose hold has
     * expired (or is over the count bound), or a retry the text path requested after
     * draining texts. A deferral merely being held is NOT a reason: draining and
     * re-peeking every sweep would be a steady per-contact pattern on the wire.
     */
    internal fun sealedControlDrainDue(contactId: String): Boolean {
        if (!hasDeferredCtl(contactId)) return false
        if (sealedControlCatchUpLock.withLock { contactId in deferredRetryRequested }) return true
        val entries = loadDeferredCtl(contactId)
        val now = currentTimeMillis()
        val forcedCount = entries.size - minOf(entries.size, MAX_DEFERRED_CTL_RETRY)
        return entries.withIndex().any { (i, d) -> deferralForced(i, forcedCount, d, now) }
    }

    /** A stored deferral that must be processed now: over the retry bound, past its
     *  own hold, or stamped in the FUTURE (clock stepped back — fail toward processing,
     *  never toward a deferral that could outlive its bound). */
    private fun deferralForced(index: Int, forcedCount: Int, d: DeferredCtl, nowMs: Long): Boolean =
        index < forcedCount || nowMs < d.stampMs || nowMs - d.stampMs >= d.maxAgeMs

    private fun hasDeferredCtl(contactId: String): Boolean = try {
        !databaseManager.getMeta(drCtlDeferredKey(contactId)).isNullOrEmpty()
    } catch (_: Exception) { false }

    /** Replaces the stored deferral list with [entries], keeping the NEWEST within
     *  [MAX_DEFERRED_CTL_STORED] entries and [MAX_DEFERRED_CTL_BYTES] wire bytes; the
     *  oldest beyond [MAX_DEFERRED_CTL_RETRY] are force-processed by the next drain. */
    private fun storeDeferredCtl(contactId: String, entries: List<DeferredCtl>) {
        try {
            if (!contactExists(contactId)) return   // never resurrect
            val kept = deferralsToKeep(entries)
            if (kept.size < entries.size) {
                platformLogWarn(LOG_TAG, "sealed control: deferral store full — ${entries.size - kept.size} oldest blob(s) dropped")
            }
            if (kept.isEmpty()) databaseManager.deleteMeta(drCtlDeferredKey(contactId))
            else databaseManager.putMeta(
                drCtlDeferredKey(contactId),
                kept.joinToString(",") { "${it.stampMs}:${it.maxAgeMs}:${encodeBase64(it.wire)}" },
            )
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "sealed control: deferral store write failed: ${e::class.simpleName}")
        }
    }

    /** Undrained blobs waiting in [contactId]'s TEXT inbox, by non-destructive peek;
     *  null = unknown (the peek failed). */
    private fun peekUndrainedTextCount(contactId: String): Int? {
        val now = currentTimeMillis()
        sealedControlCatchUpLock.withLock {
            undrainedPeekCache[contactId]?.let { (at, n) ->
                if (now >= at && now - at < UNDRAINED_PEEK_CACHE_MS) return n
            }
        }
        val n = peekUndrainedTextCountUncached(contactId)
        // Only a definite answer is cached; an unknown one is re-asked next time.
        if (n != null) sealedControlCatchUpLock.withLock {
            if (undrainedPeekCache.size >= MAX_SEALED_CONTROL_CATCH_UPS) {
                undrainedPeekCache.keys.firstOrNull()?.let { undrainedPeekCache.remove(it) }
            }
            undrainedPeekCache[contactId] = now to n
        }
        return n
    }

    private fun peekUndrainedTextCountUncached(contactId: String): Int? {
        return try { peekInbox(contactId) } catch (_: Exception) { null }
    }

    /** Decode magic-stripped ratchet wire blobs into displayable messages,
     *  advancing/persisting the ratchet per blob. Tampered / replayed /
     *  undecryptable blobs drop. */
    private fun receiveOverTextRatchet(
        contactId: String, contact: ContactRecord, wires: List<ByteArray>,
        // WHICH inbox these wires were drained from. Both channels ride the one
        // ratchet, so the chain cannot tell them apart — this is what applies the
        // per-inbox routing rules:
        //   CTL       — the inbox announce, the referral handshake, the relay-group kinds
        //     and the status notices legitimately ride the control inbox; anything else
        //     is a relay splice.
        // A dropped blob still consumed its ratchet message key, which is the same
        // outcome as the relay having dropped it.
        chan: Chan = Chan.MAIN,
        // Invoked once if ANY wire in this drain authenticated.
        onRatchetDecrypted: () -> Unit = {},
        // Defer (never decrypt) wires that would destroy undrained text
        // keys — see [RatchetManager.decryptBatch]. Their indices land in [report].
        deferDamaging: Boolean = false,
        report: RatchetManager.DecryptBatchReport? = null,
        // Retrieve-ack: a conversation screen's drain keeps the advance uncommitted
        // (see [RatchetManager.decryptBatch]); [drainGroup] is its drain group — an
        // opaque identity token for one screen poll, unrelated to group messaging.
        drainGroup: Any? = null,
        // The drain's one large-gap allowance (see [RatchetManager.decryptBatch]).
        largeGap: LargeGapAllowance? = null,
    ): List<ReceivedMessage> {
        val batchReport = report ?: RatchetManager.DecryptBatchReport()
        val out = mutableListOf<ReceivedMessage>()
        // UI id ("dr-{n}", see [receiveDedupeId]): ratchet messages have no sender
        // counter, so n comes from the process-wide RAM [RatchetReceiveIds] — never
        // persisted (the old per-contact `dr-rxc` lifetime count was message volume at
        // rest). The relay can re-deliver under the lease; a re-delivered blob whose key
        // the ratchet already consumed fails decrypt as a replay and takes no id.
        var consumedIds = false
        // Decrypt the WHOLE drain against one ratchet load (not one
        // SQLCipher reload + deserialize per blob), so a relay can't amplify per-poll
        // DB/CPU/battery by stuffing thousands of forged ratchet blobs. Drops
        // (tamper / replay / malformed / too short) come back as null, in order.
        val decrypted = try {
            ratchetManager.decryptBatch(
                contactId, RATCHET_TEXT_CHANNEL, wires,
                deferDamaging = deferDamaging,
                report = batchReport,
                maxDeferrableWireBytes = MAX_DEFERRABLE_CTL_WIRE_BYTES,
                persist = drainGroup == null,
                drainGroup = drainGroup,
                largeGap = largeGap,
            )
        } catch (e: RatchetStateUnavailableException) {
            // The state is absent / unreadable (retry next drain) or proven
            // corrupt (`dr-lost` latched by the RatchetManager hook). Nothing was
            // decrypted and nothing written; every wire is left NOT_PROCESSED so the
            // relay keeps it — no message is acked away on a state we could not read.
            batchReport.notProcessed.addAll(wires.indices)
            if (wires.isNotEmpty()) {
                platformLogWarn(
                    LOG_TAG,
                    "ratchet drain: state ${if (e is RatchetStateLostException) "lost" else "unavailable"} — ${wires.size} blob(s) left for the next drain",
                )
            }
            return emptyList()
        }
        // v3 key confirmation (docs/ratchet-bootstrap-plan.md §4.1): the first ratchet
        // wire that decrypts proves both sides derived the same bootstrap; until then,
        // the first one that does NOT is stamped. See [pairingKeyConfirmationFailed].
        noteKeyConfirmation(contactId, decrypted, batchReport)
        // (2026-09-11) A ratchet blob that fails to decrypt used to vanish
        // with NO log line anywhere — the only COMPLETELY silent drop left on the
        // receive path, and the reason `cross:move-i2i`'s "the relay delivered it,
        // nothing rendered" could not be root-caused from device logs. Report it.
        // What is logged is the COUNT plus each dropped blob's header indices: the
        // ratchet header (sender pubkey ‖ PN ‖ N) travels in the CLEAR on the wire,
        // so PN/N are already relay-visible and naming them here discloses nothing
        // new — while they are exactly what separates a chain DESYNC (plausible
        // PN/N that still will not open) from a MAX_SKIP refusal (PN far past our
        // receiving chain) and from a forged/replayed blob. No key material, no
        // inbox id, no plaintext. Both platforms route this into LogBuffer.
        // One AEAD-authenticated ratchet blob is proof enough — report it
        // BEFORE the envelope/routing checks below, which drop perfectly valid ratchet
        // blobs (a non-announce blob on the control inbox, an unknown control kind)
        // whose decryption is exactly the evidence we need.
        // RAT2: a KEY message (and CONTENT from a not-ready chain) authenticated with no
        // payload for the caller; [DecryptBatchReport.decrypted] has every such wire.
        if (decrypted.any { it != null } || batchReport.decrypted.isNotEmpty()) onRatchetDecrypted()
        // A DEFERRED wire is not a drop — it is kept in the vault and retried.
        val deferredIdx = batchReport.deferred.keys
        if (deferredIdx.isNotEmpty()) {
            platformLogWarn(LOG_TAG, "sealed control: ${deferredIdx.size} blob(s) deferred behind an undrained text backlog")
        }
        // Retrieve-ack: a wire the batch never looked at (cutoff tail, spent budget,
        // held behind an uncommitted screen advance) is not a drop — the relay hands
        // it back because it is not acked.
        val notProcessedIdx = batchReport.notProcessed
        val droppedWires = decrypted.indices.count {
            decrypted[it] == null && it !in deferredIdx && it !in notProcessedIdx && it !in batchReport.decrypted
        }
        if (droppedWires > 0) {
            // A duplicate shortly after an ack that was never confirmed is the relay
            // RE-DELIVERING (lease expired before the ack landed), not a replay —
            // indistinguishable cryptographically, so this is a label only.
            val why = if (likelyRedelivery(contactId, chan)) "likely re-delivery after a lost ack"
                else "tamper / replay / chain desync"
            platformLogWarn(
                LOG_TAG,
                "ratchet drop: $droppedWires of ${wires.size} blob(s) on the ${chan.logLabel} inbox " +
                    "failed to decrypt ($why)${describeRefusedRat2Wires(wires, batchReport)}",
            )
        }
        if (batchReport.rat2Refusals.values.any { it == Rat2Refusal.LARGE_GAP_BEYOND_BUDGET }) {
            // Decided from the header alone (one forged header is enough): the contact
            // shows as waiting, never "pair again" (build spec 13.11).
            platformLogWarn(LOG_TAG, "ratchet: a message beyond the large-gap budget was dropped — waiting, not lost")
        }
        // K-06: one at a time, each array zeroed as it is read, and the rest too if anything throws.
        forEachOpenedText(decrypted) { wireIndex, envelopeText ->
            if (envelopeText == null) {
                platformLogWarn(LOG_TAG, "ratchet: padding validation failed"); return@forEachOpenedText
            }
            // Same blind spot, one layer in: a decrypted-but-unparseable payload was
            // dropped silently too. It can only come from a peer on a newer envelope
            // format, so it is worth a line and never an error.
            val env = parseEnvelope(envelopeText)
            if (env == null) {
                platformLogWarn(LOG_TAG, "ratchet drop: envelope did not parse"); return@forEachOpenedText
            }
            if (env.groupId != null && !isValidGroupId(env.groupId)) {
                platformLogWarn(LOG_TAG, "ratchet drop: malformed group id"); return@forEachOpenedText
            }
            if (env.controlKind != null && env.controlKind.length > MAX_CONTROL_KIND_CHARS) {
                platformLogWarn(LOG_TAG, "ratchet drop: malformed control kind"); return@forEachOpenedText
            }
            val isAnnounce = env.controlKind == CONTROL_KIND_INBOX && env.groupId == null
            // The class is sealed inside the AEAD: an announce must come as ANNOUNCE and
            // nothing else may (an ANNOUNCE may ride a first chain; content may not).
            val cls = batchReport.rat2Class[wireIndex]
            if (isAnnounce != (cls == Rat2MessageClass.ANNOUNCE)) {
                platformLogWarn(LOG_TAG, "ratchet drop: message class does not match its content"); return@forEachOpenedText
            }
            if (isAnnounce) {
                applyRat2Announce(contactId, env.controlBody, provisional = wireIndex in batchReport.rat2NotReadyChain)
                return@forEachOpenedText
            }
            // Besides the announce, the control inbox carries the referral handshake, the
            // relay-group kinds and the status notices. Anything else (a bare text, an old
            // group kind, an unknown kind) is a relay splice and is dropped. Surfaced with
            // no UI id: control items never reach a conversation list, so they take no
            // [RatchetReceiveIds] number.
            if (chan == Chan.CTL) {
                val notice = env.groupId == null && isRat2StatusNoticeKind(env.controlKind)
                if (!isRatchetSealedControlKind(env.controlKind, groupScoped = env.groupId != null) && !notice) {
                    platformLogWarn(LOG_TAG, "ratchet drop: unsealable ratchet blob on the control inbox"); return@forEachOpenedText
                }
                if (notice) {
                    if (env.controlKind == CONTROL_KIND_SCREENSHOT) noteScreenshotNotice(contactId, env.timestamp)
                    else applyMaximumAnnouncement(contactId, env.controlBody)
                    return@forEachOpenedText
                }
                out.add(env.toReceived())
                return@forEachOpenedText
            }
            // 1:1 screenshot notice — applied, never surfaced (mirrors the announce
            // above). Replay protection here is the ratchet's own (one-shot message
            // keys), not the epoch/counter pair the legacy path uses. `env.timestamp`
            // is the sender's minute-rounded capture time, carried through for
            // display only (see noteScreenshotNotice).
            if (env.controlKind == CONTROL_KIND_SCREENSHOT && env.groupId == null) {
                noteScreenshotNotice(contactId, env.timestamp); return@forEachOpenedText
            }
            // 1:1 Maximum-shield announcement: applied to the vault, never surfaced.
            if (env.controlKind == CONTROL_KIND_PLEVEL && env.groupId == null) {
                applyMaximumAnnouncement(contactId, env.controlBody); return@forEachOpenedText
            }
            // v3 "channel lost" notice: applied (latch), never surfaced. Normally static
            // (the sender's state is gone), accepted here too for symmetry.
            if (env.controlKind == CONTROL_KIND_CHANNEL_LOST && env.groupId == null) {
                applyChannelLostNotice(contactId); return@forEachOpenedText
            }
            if (env.groupId == null && env.controlKind != null &&
                !isKnownDirectControlKind(env.controlKind)
            ) {
                platformLogWarn(LOG_TAG, "ratchet drop: unknown direct control"); return@forEachOpenedText
            }
            val rxId = RatchetReceiveIds.next()
            consumedIds = true
            out.add(env.toReceived(
                counter = rxId, dedupeId = receiveDedupeId(ratchet = true, counter = rxId),
                blobKey = ratchetBlobKey(wires[wireIndex]),
            ))
        }
        // Migrate-on-write: a vault written by an older build still holds the retired
        // per-contact count. Deleted on the first drain that surfaced a text (one read,
        // the same as the old read-modify-write; a delete only when the key is there).
        if (consumedIds) deleteMetaIfPresentBestEffort(drRxCounterKey(contactId))
        return out
    }

    /**
     * The RAT2 form of [describeUndecryptableWires]: `" [pn=..,n=..,REASON]"` per refused
     * wire. pn / n travel in the clear in the header; the reason is the core's refusal.
     * No key material, no inbox id, no plaintext.
     */
    private fun describeRefusedRat2Wires(wires: List<ByteArray>, report: RatchetManager.DecryptBatchReport): String {
        val sb = StringBuilder()
        for (i in wires.indices) {
            if (i in report.decrypted || i in report.deferred || i in report.notProcessed) continue
            val header = Rat2Message.decodeWire(wires[i])?.header
            val why = report.rat2Refusals[i]?.name ?: "MALFORMED"
            if (header == null) sb.append(" [unparseable header]")
            else sb.append(" [pn=${header.pn},n=${header.n},$why]")
        }
        return sb.toString()
    }

    /**
     * Applies an announce of a RAT2 contact (build spec 13.11). From a content-ready chain
     * it is applied and the address is recorded as confirmed. From a first chain
     * ([provisional]) it is applied only while no confirmed address exists — someone who
     * filmed both codes and has a quantum computer could forge one there — and a failed
     * read of the marker drops it (fail closed). The read is [VaultDatabase.getMetaOrThrow]:
     * on iOS a plain [VaultDatabase.getMeta] answers null for a failed read, which would
     * look like "no confirmed address". Never throws.
     */
    private fun applyRat2Announce(contactId: String, body: String?, provisional: Boolean) {
        val key = drAnnounceConfirmedKey(contactId)
        if (provisional) {
            val confirmed = try { databaseManager.getMetaOrThrow(key) == "1" } catch (_: Exception) { true }
            if (confirmed) {
                platformLogWarn(LOG_TAG, "inbox announce from a first chain dropped: the address is already confirmed")
                return
            }
            applyInboxAnnounce(contactId, body)
            return
        }
        if (applyInboxAnnounce(contactId, body)) putMetaBestEffort(key, "1")
    }

    private fun pollChannel(contactId: String, chan: Chan, acks: AckBatch? = null): List<ReceivedMessage> {
        val prepared = prepareDrain(contactId, chan) ?: return emptyList()
        return finishDrain(prepared, fetchDrain(prepared), acks)
    }

    /** [pollMessages] / [pollControlMessages] / [pollGroupInbox] with the retrieve-ack
     *  collected into [acks] instead of sent at once — a sweep or a group fan-out
     *  sends ONE `POST /ack` for every inbox it drained ([flushAcks]), after it has
     *  applied what came back. */
    internal fun pollChannelAcking(contactId: String, chan: Chan, acks: AckBatch): List<ReceivedMessage> =
        pollChannel(contactId, chan, acks)

    // -----------------------------------------------------------------------
    // Retrieve-ack (2026-11-03, docs/vault-relay-internals.md "Retrieve-ack").
    // Every drain asks the relay to
    // LEASE (`GET /inbox/{id}?lease=1`): nothing is deleted at fetch, the blobs are
    // hidden from every other retrieve and peek for the lease, and `POST /ack`
    // deletes the ones we PROCESSED and releases the rest at once. A response lost
    // over Tor, or an app torn down with a poll in flight, therefore costs a
    // re-delivery (dropped by the anti-replay) instead of a message.
    //
    // Per blob the drain decides one [BlobOutcome]; everything but NOT_PROCESSED is
    // acked. WHEN it is acked:
    //  - background drains (the control sweep, the connect-time pre-drain, the
    //    group fan-out and every plain poll*) persist ratchet / counter state exactly
    //    as before, THEN ack (fire-and-forget, batched per pass);
    //  - a conversation screen ([pollChannelPending], GroupManager.pollGroupPending /
    //    pollDirectPending) decrypts WITHOUT persisting and gets a [PendingDrain];
    //    its commit() — after the messages are on screen — persists, then acks. No
    //    commit (teardown, navigation mid-poll) ⇒ nothing persisted, nothing acked ⇒
    //    the relay re-delivers after its lease and the blobs decrypt again.
    // -----------------------------------------------------------------------

    /** What happened to ONE blob of a drain. */
    internal enum class BlobOutcome {
        /** Decrypted and taken: surfaced, or applied (announce, notice, control). */
        ACCEPTED,
        /** Looked at and refused for good: tamper, malformed, replay / duplicate /
         *  re-delivery, wrong channel or epoch, unknown kind, a routing drop. */
        REJECTED,
        /** A sealed control wire parked in the vault deferral store. */
        DEFERRED,
        /** Not looked at (cutoff tail, spent work budget, beyond the per-poll cap,
         *  held behind an uncommitted screen advance, a baseline that could not be
         *  persisted). NEVER acked — the relay hands it back. */
        NOT_PROCESSED,
    }

    /** What an acked blob's ack DEPENDS on in a pending (screen) drain. */
    private enum class AckDep { NONE, RATCHET, LEGACY }

    /** One inbox's settle request: delete [deleteIds], release every other blob of
     *  [token]. [labelKey] is RAM-only bookkeeping for the re-delivery log label. */
    internal class AckItem(
        val inboxId: String,
        val readCap: String,
        val token: String,
        val deleteIds: List<String>,
        val labelKey: String,
    )

    /** Collects the acks of several drains for ONE `POST /ack` ([flushAcks]). */
    internal class AckBatch {
        private val lock = SyncLock()
        private val items = mutableListOf<AckItem>()
        fun add(item: AckItem) = lock.withLock { items.add(item) }
        fun take(): List<AckItem> = lock.withLock { items.toList().also { items.clear() } }
    }

    /** Sends everything [batch] collected (fire-and-forget). Never throws. */
    internal fun flushAcks(batch: AckBatch) {
        try { sendAcks(batch.take()) } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "retrieve-ack: flush failed: ${e::class.simpleName}")
        }
    }

    internal class DrainOutcome(
        val messages: List<ReceivedMessage>,
        /** Persist-mode ack (already decided), or null. */
        val ack: AckItem?,
        /** Pending-mode commit unit, or null. */
        val part: PendingPart?,
    ) {
        companion object { val EMPTY = DrainOutcome(emptyList(), null, null) }
    }

    /** The leased-retrieve fields: [token] names the lease; [ids] parallels the blobs,
     *  null when the relay's ids are missing / malformed (then nothing can be acked by
     *  id and the lease simply expires). */
    private class Lease(val token: String, val ids: List<String>?)

    /**
     * The `?lease=1` answer's `token` / `ids`, validated as UNTRUSTED relay input:
     * both are 22-char base64url ([isValidBlobRef]) before they can ever reach an ack
     * body, and `ids` must be exactly as long as `blobs`. null = no lease (an
     * empty inbox's `""` token, or a relay that predates the lease and therefore
     * deleted at fetch, exactly as before).
     */
    private fun parseLease(body: String, blobCount: Int): Lease? {
        val token = try { firstStringFieldAnywhere(body, "token") } catch (_: Exception) { null }
        if (token.isNullOrEmpty()) return null
        if (!isValidBlobRef(token)) {
            platformLogWarn(LOG_TAG, "retrieve-ack: malformed lease token — nothing will be acked for this drain")
            return null
        }
        val ids = try { parseStringArrayField(body, "ids") } catch (_: Exception) { null }
        if (ids == null || ids.size != blobCount || !ids.all { isValidBlobRef(it) }) {
            platformLogWarn(LOG_TAG, "retrieve-ack: lease ids missing or malformed — the lease will expire instead")
            return Lease(token, null)
        }
        return Lease(token, ids)
    }

    /**
     * One pending (screen) drain of one inbox: what its commit must persist and
     * which blob ids each persist decides. Created by [finishDrainCore] in pending
     * mode; settled exactly once by [commitPendingPartAck] or [abandonPendingParts].
     */
    internal class PendingPart internal constructor(
        internal val contactId: String,
        internal val chan: Chan,
        /** The screen poll's drain-session token (identity only — not group messaging). */
        internal val drainGroup: Any,
        internal val inboxId: String,
        internal val readCap: String,
        /** null = the relay did not lease (it deleted at fetch): committed inline. */
        internal val token: String?,
        internal val freeIds: List<String>,
        internal val ratchetIds: List<String>,
        internal val ratchetTicket: RatchetManager.PendingTicket?,
        internal val ratchetBase: RatchetManager.PendingTicket?,
        internal val createdAtMs: Long,
    ) {
        // Guarded by MessageManager.pendingLock.
        internal var settled = false
        internal var leaseReleased = false
    }

    /** Guards every [PendingPart] flag, and is the scrub FENCE for a commit racing a
     *  lock / wipe (never held across I/O). */
    private val pendingLock: SyncLock get() = PendingPartLock.lock

    /** Set by [scrubInMemory]: no ack is launched or sent and no commit writes after it. */
    @Volatile
    private var acksClosed = false

    /** The receive session this manager belongs to ([ReceiveSession.epoch]), captured
     *  at construction: once a lock / wipe has ended that session, this manager writes
     *  nothing of a drain — also when nobody scrubbed it (Android drops it unscrubbed on
     *  Tor Failed/Idle). */
    private val receiveEpoch: Long = ReceiveSession.epoch()

    private val ackJob = SupervisorJob()
    private val ackScope = CoroutineScope(ackJob + ioDispatcher)

    /** Where a `POST /ack` runs. Test seam (production: an IO coroutine, never the
     *  caller's thread — a poll result or a commit never waits on the round trip). */
    internal var ackLauncher: (() -> Unit) -> Unit = { work -> ackScope.launch { work() } }

    /** `contactId|chanTag → when an ack for it was last sent and not yet confirmed`.
     *  Feeds the "re-delivery" log label only. RAM-only, bounded, scrubbed. */
    private val ackUnconfirmed = mutableMapOf<String, Long>()
    private val ackUnconfirmedLock = SyncLock()

    // One key per (contact, channel): the lost-ack re-delivery label ([ackUnconfirmed],
    // [AckItem.labelKey]).
    private fun drainChannelKey(contactId: String, chan: Chan) = "$contactId|${chan.tag}"

    /** Was an ack for this channel recently sent and never confirmed? Then a
     *  duplicate here is most likely the relay re-delivering after that lost ack,
     *  not a replay — the cheap, honest distinction (cryptographically they are
     *  the same blob). Log label only; the blob is dropped either way. */
    private fun likelyRedelivery(contactId: String, chan: Chan): Boolean {
        val now = currentTimeMillis()
        return ackUnconfirmedLock.withLock {
            val at = ackUnconfirmed[drainChannelKey(contactId, chan)] ?: return@withLock false
            now >= at && now - at < ACK_REDELIVERY_LABEL_WINDOW_MS
        }
    }

    /**
     * Fire-and-forget `POST /ack` for [items]: chunked to the relay's limits
     * ([ACK_BATCH_MAX_ITEMS] items, [ACK_MAX_IDS_PER_ITEM] ids per item, the
     * [ACK_BATCH_MAX_BODY_BYTES] byte budget under the proxy's 128 KiB) and LAUNCHED — never awaited. A failed ack is a
     * re-delivery, which the anti-replay drops. Never throws.
     */
    internal fun sendAcks(items: List<AckItem>) {
        if (items.isEmpty() || acksClosed) return
        // Freeze gate: a frozen phone reaches the relay zero times. The un-acked
        // blobs are released when their lease ends and the NEW phone (whose imported
        // state already consumed them) drops and acks them.
        if (moveFrozen("retrieve ack")) return
        val valid = items.mapNotNull { item ->
            if (!isValidInboxId(item.inboxId) || item.readCap.isEmpty() || !capValidForHeader(item.readCap) || !isValidBlobRef(item.token)) null
            else AckItem(item.inboxId, item.readCap, item.token, item.deleteIds.filter { isValidBlobRef(it) }.distinct(), item.labelKey)
        }
        for (chunk in chunkAcks(valid)) {
            val now = currentTimeMillis()
            ackUnconfirmedLock.withLock {
                for (item in chunk) {
                    if (ackUnconfirmed.size >= MAX_ACK_UNCONFIRMED && item.labelKey !in ackUnconfirmed) {
                        ackUnconfirmed.keys.firstOrNull()?.let { k -> ackUnconfirmed.remove(k) }
                    }
                    ackUnconfirmed[item.labelKey] = now
                }
            }
            try { ackLauncher { postAckChunk(chunk) } } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "retrieve-ack: launch failed: ${e::class.simpleName}")
            }
        }
    }

    /** Splits into relay-sized bodies; an item with more ids than one item may carry
     *  becomes several items for the same token (the relay is idempotent per id). */
    internal fun chunkAcks(items: List<AckItem>): List<List<AckItem>> {
        val split = items.flatMap { item ->
            if (item.deleteIds.size <= ACK_MAX_IDS_PER_ITEM) listOf(item)
            else item.deleteIds.chunked(ACK_MAX_IDS_PER_ITEM).map { AckItem(item.inboxId, item.readCap, item.token, it, item.labelKey) }
        }
        val out = mutableListOf<List<AckItem>>()
        var cur = mutableListOf<AckItem>()
        var bytes = ACK_BODY_OVERHEAD_BYTES
        for (item in split) {
            val size = ackItemBytes(item)
            if (cur.isNotEmpty() && (cur.size >= ACK_BATCH_MAX_ITEMS || bytes + size > ACK_BATCH_MAX_BODY_BYTES)) {
                out.add(cur); cur = mutableListOf(); bytes = ACK_BODY_OVERHEAD_BYTES
            }
            cur.add(item); bytes += size
        }
        if (cur.isNotEmpty()) out.add(cur)
        return out
    }

    private fun ackItemBytes(item: AckItem): Int =
        ACK_ITEM_JSON_OVERHEAD_BYTES + item.inboxId.length + item.readCap.length + item.token.length +
            item.deleteIds.sumOf { it.length + ACK_ID_JSON_OVERHEAD_BYTES }

    /** `{"v":1,"items":[{"id","rc","token","delete":[…]},…]}` — every value was
     *  validated to a JSON-safe alphabet before it got here; escaped anyway. */
    internal fun ackBody(items: List<AckItem>): String {
        val sb = StringBuilder("{\"v\":1,\"items\":[")
        for ((i, item) in items.withIndex()) {
            if (i > 0) sb.append(',')
            sb.append("{\"id\":").append(jsonEscapeString(item.inboxId))
            sb.append(",\"rc\":").append(jsonEscapeString(item.readCap))
            sb.append(",\"token\":").append(jsonEscapeString(item.token))
            sb.append(",\"delete\":[")
            item.deleteIds.forEachIndexed { j, id -> if (j > 0) sb.append(','); sb.append(jsonEscapeString(id)) }
            sb.append("]}")
        }
        return sb.append("]}").toString()
    }

    /** ONE `POST /ack`. Runs on [ackLauncher]'s thread. Counts only in every line. */
    private fun postAckChunk(chunk: List<AckItem>) {
        if (acksClosed) return
        val ids = chunk.sumOf { it.deleteIds.size }
        val result = try {
            httpClient.post("$relayBaseUrl/ack", ackBody(chunk).encodeToByteArray(), ACK_CONTENT_TYPE, emptyMap(), DEFAULT_RELAY_HTTP_TIMEOUT_SECONDS)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "retrieve-ack: ${chunk.size} inbox(es) not acked (${e::class.simpleName}) — the lease will expire and the blobs come back")
            return
        }
        if (result.code == 200) {
            ackUnconfirmedLock.withLock { for (item in chunk) ackUnconfirmed.remove(item.labelKey) }
            platformLog(LOG_TAG, "retrieve-ack: ${chunk.size} inbox(es), $ids blob(s) deleted")
        } else {
            platformLogWarn(LOG_TAG, "retrieve-ack: ${chunk.size} inbox(es) not acked (code=${result.code}) — the lease will expire and the blobs come back")
        }
    }

    /** Releases [part]'s lease once (ack deleting only its unconditionally-processed
     *  ids), so its other blobs are visible again at once. */
    private fun releaseLease(part: PendingPart) {
        val token = part.token ?: return
        val send = pendingLock.withLock {
            if (part.leaseReleased || acksClosed) false else { part.leaseReleased = true; true }
        }
        if (send) sendAcks(listOf(AckItem(part.inboxId, part.readCap, token, part.freeIds, drainChannelKey(part.contactId, part.chan))))
    }

    /** Returns the ack for [part] once its persists have run; null when there is
     *  nothing to send. Idempotent: a settled part returns null. */
    private fun commitPendingPartAck(part: PendingPart): AckItem? {
        if (acksClosed) return null
        val first = pendingLock.withLock { if (part.settled) false else { part.settled = true; true } }
        if (!first) return null
        val ratchetOk = part.ratchetTicket?.let { ratchetManager.commitPending(it) }
            ?: part.ratchetBase?.let { ratchetManager.isCommitted(it) }
            ?: true
        val token = part.token ?: return null
        val ids = part.freeIds + (if (ratchetOk) part.ratchetIds else emptyList())
        if (!ratchetOk) {
            platformLogWarn(LOG_TAG, "retrieve-ack: a screen drain committed partially — ${part.ratchetIds.size} blob(s) left for re-delivery")
        }
        return AckItem(part.inboxId, part.readCap, token, ids, drainChannelKey(part.contactId, part.chan))
    }

    /** [PendingDrain.commit]: persist every part, then ONE fire-and-forget ack. */
    internal fun commitPendingParts(parts: List<PendingPart>) {
        val acks = parts.mapNotNull { p ->
            try { commitPendingPartAck(p) } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "retrieve-ack: commit failed: ${e::class.simpleName}"); null
            }
        }
        sendAcks(acks)
        // RAT2: a committed screen drain may have left a key message owed.
        for (contactId in parts.filter { it.ratchetTicket != null }.map { it.contactId }.distinct()) afterRat2Drain(contactId)
    }

    /** [PendingDrain.abandon]: discard the uncommitted advances, persist nothing,
     *  release the leases (so the blobs return on the next poll, not in 60 s). */
    internal fun abandonPendingParts(parts: List<PendingPart>) {
        for (part in parts) {
            try {
                val first = pendingLock.withLock {
                    if (part.settled) false else {
                        part.settled = true
                        true
                    }
                }
                if (!first) continue
                part.ratchetTicket?.let { ratchetManager.abandonPending(it) }
                releaseLease(part)
            } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "retrieve-ack: abandon failed: ${e::class.simpleName}")
            }
        }
    }

    /**
     * Retrieve-ack: a conversation SCREEN's poll of one text-bearing inbox
     * ([Chan.MAIN]) — decrypted, NOT persisted, NOT acked. Show
     * [PendingDrain.messages], then call [PendingDrain.commit]. Blocking I/O —
     * background dispatcher only. [drainGroup] ties several inbox drains of ONE screen
     * poll together (they share one ratchet chain; a later one builds on the earlier
     * one's uncommitted advance).
     */
    internal fun pollChannelPending(contactId: String, chan: Chan, drainGroup: Any = Any()): PendingDrain<ReceivedMessage> {
        require(chan.isText) { "only text-bearing inboxes have a screen" }
        val out = pollChannelPendingOutcome(contactId, chan, drainGroup)
        return PendingDrain(out.messages, listOfNotNull(out.part), this)
    }

    /** [pollChannelPending] without the wrapper — GroupManager composes several. */
    internal fun pollChannelPendingOutcome(contactId: String, chan: Chan, drainGroup: Any): DrainOutcome {
        require(chan.isText) { "only text-bearing inboxes have a screen" }
        val prepared = prepareDrain(contactId, chan) ?: return DrainOutcome.EMPTY
        return finishDrainCore(prepared, fetchDrain(prepared), drainGroup = drainGroup)
    }

    /** Retrieve-ack: the 1:1 screen's TEXT inbox, uncommitted (see [pollChannelPending]). */
    fun pollMessagesPending(contactId: String): PendingDrain<ReceivedMessage> = pollChannelPending(contactId, Chan.MAIN)

    /**
     * GROUP-FANOUT (2026-10-06): [pollChannel] split at its single HTTP GET, so a
     * group poll can run its members' GETs CONCURRENTLY
     * ([GroupManager.pollGroupIntoBuffer]) while everything that reads or WRITES
     * state stays serial on the caller's thread: [prepareDrain] (freeze gate, ratchet
     * activation, read-cap reconcile, inbox-row validation) BEFORE the GET, and
     * [finishDrain] (404/health bookkeeping, decrypt, ratchet step, anti-replay
     * counter persist) AFTER it. [fetchDrain] touches nothing but the HTTP client.
     * `pollChannel` is exactly `prepare → fetch → finish`, so every other caller is
     * byte-for-byte unchanged.
     */
    internal class PreparedDrain internal constructor(
        internal val contactId: String,
        internal val chan: Chan,
        internal val contact: ContactRecord,
        internal val inboxRecord: InboxIdRecord,
        internal val url: String,
        internal val headers: Map<String, String>,
    ) {
    }

    /** Serial pre-GET stage of [pollChannel]; null = nothing to fetch this cycle. */
    internal fun prepareDrain(contactId: String, chan: Chan): PreparedDrain? {
        // "Move to new device" FREEZE GATE, ahead of every vault read and the drain.
        // RECEIVING advances the Double Ratchet exactly as sending does, so the old
        // phone must stop POLLING too (docs/device-move.md fact 5) — and this is the
        // single funnel behind BOTH [pollMessages] and [pollControlMessages], which
        // the conversation screens and the push-wake path call directly on this
        // object. Returning null is what both callers already treat as
        // "nothing this cycle"; the relay is never touched, so nothing is drained.
        if (moveFrozen("poll")) return null
        val contact = databaseManager.getContact(contactId)
        if (contact == null) { platformLog(LOG_TAG, "poll: no contact"); return null }
        // [contact] — a fresh decode carrying the pairing secret — is handed to the
        // [PreparedDrain], whose [finishDrainCore] wipes it; every return that does not
        // hand it off wipes it here.
        var handedOff = false
        try {
            // Self-heal: finish any INTERRUPTED read-cap rotation for THIS channel
            // before its inbox row is read below, so the poll uses the reconciled cap.
            // Gated on a cheap `_meta` lookup, so the steady state costs one vault read
            // and ZERO network calls. Runs on every channel, so both inboxes heal.
            // Never on the send path (a send must not block on a probe).
            maybeReconcileReadCap(contactId, chan.inDir)
            val inboxRecord = databaseManager.getInboxIdForContact(contactId, chan.inDir)
            if (inboxRecord == null) {
                // For control (pre-v7 pairing) and for group (legacy / not yet
                // backfilled) this is normal — stay quiet, and return BEFORE any HTTP so
                // such a contact can never record a 404 or a streak on that channel.
                if (chan == Chan.MAIN) platformLog(LOG_TAG, "poll: no inbound text inbox")
                return null
            }
            val readCap = inboxRecord.cap
            if (readCap.isNullOrEmpty()) {
                platformLogWarn(LOG_TAG, "inbound inbox has no readCap — re-pair required")
                return null
            }
            // Defense-in-depth: validate the STORED cap before it goes into the
            // X-Read-Capability header (CRLF/header injection guard, mirrors send).
            if (!capValidForHeader(readCap)) {
                platformLogWarn(LOG_TAG, "inbound readCap fails header validation — refused")
                return null
            }
            // Validate up-front so validatedInboxUrl() can't throw out of
            // pollMessages on a legacy/corrupt record.
            if (!isValidInboxId(inboxRecord.inboxId)) {
                platformLogWarn(LOG_TAG, "inbound inbox ID not valid — re-pair required")
                return null
            }

            // The legacy AES key is derived LATER, right before the
            // decrypt loop, so the 404/429/empty returns in [finishDrainCore] never leave it
            // live in RAM.
            val prepared = PreparedDrain(
                contactId, chan, contact, inboxRecord,
                // Retrieve-ack: ALWAYS the leasing drain. The bare GET (no query) still
                // deletes at fetch on the relay and must never be used from here again.
                url = validatedInboxUrl(inboxRecord.inboxId) + RETRIEVE_LEASE_QUERY,
                headers = mapOf(READ_CAP_HEADER to readCap),
            )
            handedOff = true
            return prepared
        } finally {
            if (!handedOff) contact.sharedSecret.secureWipe()
        }
    }

    /** The ONLY concurrent stage: the GET. Never throws; null = the request failed. */
    internal fun fetchDrain(p: PreparedDrain): HttpResult? {
        // A request still queued when its session ended is not made: the answer would be
        // dropped ([finishDrainCoreHoldingSecret]), while the relay would hide the blobs under a
        // lease (or, without leases, delete them) from the next session.
        if (acksClosed || !ReceiveSession.isCurrent(receiveEpoch)) return null
        return try {
            httpClient.get(p.url, headers = p.headers)
        } catch (e: Exception) {
            // Class name only — a transport exception's message can carry the relay host.
            platformLogError(LOG_TAG, "poll failed (${p.chan.logLabel}): ${e::class.simpleName}")
            null
        }
    }

    /**
     * Serial post-GET stage of [pollChannel]. [fetched] null = the GET failed.
     * Persist mode: ratchet + counter state are persisted inside, then the
     * retrieve-ack is added to [acks] (a sweep / fan-out flushes it after applying
     * what came back) or, with no batch, sent at once — fire-and-forget either way.
     */
    internal fun finishDrain(p: PreparedDrain, fetched: HttpResult?, acks: AckBatch? = null): List<ReceivedMessage> {
        val out = finishDrainCore(p, fetched, drainGroup = null)
        out.ack?.let { if (acks != null) acks.add(it) else sendAcks(listOf(it)) }
        return out.messages
    }

    /**
     * The drain proper. [drainGroup] null = PERSIST mode (every background caller):
     * state is persisted here and [DrainOutcome.ack] carries the ack. Non-null (a
     * conversation screen, text-bearing inboxes only) = PENDING mode: the ratchet
     * advance stays uncommitted in RAM, the legacy baseline is not written, and
     * [DrainOutcome.part] is what [commitPendingParts] later persists and acks. A
     * relay that did not lease (no token: it already deleted at fetch) gets the
     * pending part committed INLINE — exactly today's semantics.
     */
    private fun finishDrainCore(p: PreparedDrain, fetched: HttpResult?, drainGroup: Any?): DrainOutcome {
        val v3 = p.contact.ratchetBootstrapV3
        val out = try {
            finishDrainCoreHoldingSecret(p, fetched, drainGroup)
        } finally {
            // [PreparedDrain.contact] is a FRESH decode ([prepareDrain]) used only by this
            // drain (the derived legacy key and the ratchet calls inside); nothing keeps it
            // past here — [PendingPart] holds no contact — so its copy of the pairing
            // secret is wiped instead of waiting for GC (~1 Hz per open conversation).
            p.contact.sharedSecret.secureWipe()
        }
        // RAT2: what this drain left owed (a key message, a fresh pairing's opening key
        // message, the second announce). Only after a drain the relay answered; a screen
        // drain's own advance is seen after its commit ([commitPendingParts]).
        if (v3 && fetched != null && fetched.isSuccess && !acksClosed && ReceiveSession.isCurrent(receiveEpoch)) {
            afterRat2Drain(p.contactId)
        }
        return out
    }

    private fun finishDrainCoreHoldingSecret(p: PreparedDrain, fetched: HttpResult?, drainGroup: Any?): DrainOutcome {
        val result = fetched ?: return DrainOutcome.EMPTY
        // The session that asked has ended (lock / wipe) while the GET was out: nothing is
        // decrypted, written or acked. The relay hands the blobs back once the lease has run
        // out. Needed above all on iOS, where a closed vault answers "no rows" instead of
        // throwing and the older envelope's key is already in this drain's hands.
        if (acksClosed || !ReceiveSession.isCurrent(receiveEpoch)) return DrainOutcome.EMPTY
        val contactId = p.contactId
        val chan = p.chan
        val contact = p.contact
        val inboxRecord = p.inboxRecord
        val inboxId = inboxRecord.inboxId
        platformLog(
            LOG_TAG,
            // CODE ONLY (see the relay probe's note): on the code = -1 transport path
            // the body is the raw transport error text, which can embed the onion host.
            "poll → code=${result.code} (${chan.logLabel})",
        )

        // 404: generic rejection (gone / wrong cap / locked). 429: rate-limited.
        // The relay collapses NOT_FOUND/UNAUTHORIZED/LOCKED into 404 and gives no
        // in-band signal to distinguish — but a PERSISTENT 404 (the relay
        // answered, so it's up) means it really lost this contact's inbox. Track
        // the streak per channel: an attacker who rotates a victim's read
        // cap out from under them would otherwise silently kill text delivery
        // with NO UI signal (the message channel previously never flagged).
        if (result.code == 404) {
            noteRelay404(contactId, chan)
            return DrainOutcome.EMPTY
        }
        if (result.code == 429) return DrainOutcome.EMPTY  // transient rate-limit, not a loss
        if (!result.isSuccess || result.body == null) return DrainOutcome.EMPTY
        // Healthy response (an empty inbox is still a 200) → this channel is
        // alive: clear its 404 streak and, once every channel is healthy, the flag.
        noteRelayHealthy(contactId, chan)
        // …and the relay's inbox table is loaded: a send-404 may count as evidence
        // ([notePeerInboxAnswer]). Only an authenticated read of an EXISTING inbox of
        // ours sets this — never a mint, which succeeds on an emptied relay too.
        noteRelayProvedOurState()
        // Same evidence, second use — the relay answering 2xx for THIS inbox under
        // our read cap proves it still holds it, which is what lets us re-stamp the
        // row's informational lease (and repair a vault already past its stamp). The
        // 404/429 returns above are ahead of this line on purpose.
        noteInboxProvenLive(inboxRecord)

        val blobs = try {
            parseJsonStringArray(result.body, "blobs")
        } catch (_: Exception) {
            platformLogWarn(LOG_TAG, "poll: unparseable blobs array in a 2xx response — drain yielded no messages")
            // Nothing to ack by id: the lease (if any) expires and the relay retries.
            return DrainOutcome.EMPTY
        }
        // Retrieve-ack: the lease token + per-blob ids (untrusted, validated).
        val lease = parseLease(result.body, blobs.size)
        // PENDING mode only for the text-bearing inboxes; a CTL drain is always a
        // background drain.
        val pendingMode = drainGroup != null && chan.isText
        val pendingDrainGroup: Any? = if (pendingMode) drainGroup else null
        // Per-blob outcome (index = position in the relay's answer) and what its ack
        // waits for in pending mode. Default NOT_PROCESSED: a path that forgets to
        // decide leaves the blob for re-delivery (a duplicate the anti-replay drops),
        // never an ack for something unseen.
        val ledger = BlobLedger(blobs.size)

        // Defense-in-depth — cap how many blobs we decode/decrypt per
        // poll. The HTTP layer already bounds the response body size.
        // Retrieve-ack: the tail beyond the cap stays NOT_PROCESSED — un-acked, the
        // relay hands it back on the next drain (it used to be silently lost).
        val cappedBlobs = if (blobs.size > MAX_BLOBS_PER_POLL) {
            platformLogWarn(LOG_TAG, "poll: ${blobs.size} blobs exceeds cap $MAX_BLOBS_PER_POLL — processing first $MAX_BLOBS_PER_POLL, the rest next drain")
            blobs.take(MAX_BLOBS_PER_POLL)
        } else {
            blobs
        }

        // Split by wire format (3.0). A RAT2 blob goes to the ratchet when the contact's
        // stored state is RAT2. A RAT1 blob is acknowledged and dropped, always (also on an
        // unreadable state): nothing opens it, nothing is latched. A static blob is read
        // only on the CONTROL inbox of a v3 contact, and only a group-less channel-lost
        // notice survives that read ([legacyDropReason]); on a text inbox, or from an older
        // contact, it is acknowledged and dropped unopened.
        val v3 = contact.ratchetBootstrapV3
        // A CORRUPT state goes down the path of the blobs that came (a RAT2 blob → the RAT2
        // path), so the decrypt's load proves it corrupt and latches the contact lost.
        val ratchetKind = if (v3) ratchetManager.storedStateKind(contactId, RATCHET_TEXT_CHANNEL).let { k ->
            if (k != RatchetManager.StateKind.CORRUPT) k
            else if (cappedBlobs.any { b -> try { isRat2Wire(decodeBase64(b)) } catch (_: Exception) { false } }) RatchetManager.StateKind.RAT2
            else RatchetManager.StateKind.OTHER
        } else null
        val split = splitDrainBlobs(cappedBlobs, chan, v3, ratchetKind, ledger)
        if (v3 && cappedBlobs.isNotEmpty()) reoweChannelLostNoticeOnRat2(contactId, cappedBlobs)

        val half = drainRatchetHalf(contactId, contact, chan, split, ledger, pendingDrainGroup)
        afterRatchetHalf(contactId, chan, half)

        // Anti-replay state for the static channel-lost notice. The accepted counter is
        // scoped to the current shared-secret epoch; a different stored epoch (a new row
        // secret) resets the baseline so fresh low counters are not mistaken for replays.
        val expectedEpoch = messageEpoch(contact.sharedSecret)
        val startCounter =
            if (contact.inboundEpoch == expectedEpoch) chan.inCounterOf(contact) else 0L
        // The control-counter forward-jump cap, measured from the baseline this drain
        // STARTED at (not the running one), so neither one blob nor a stack of them in a
        // single drain can push the baseline more than [CTL_COUNTER_MAX_FORWARD_JUMP] ahead.
        val ctlCeiling = ctlCounterCeiling(startCounter)

        val firstPass = openLegacyBlobs(
            contact, split.legacyBlobs, split.legacyBlobIdx,
            LegacyDrainContext(chan, inboxRecord.inboxId, expectedEpoch),
            ledger,
        )
        // v3 key confirmation, the stripped-`ek` case (docs/ratchet-bootstrap-plan.md
        // §5.4): a static blob on the CONTROL inbox that this v3 row's keys cannot open,
        // while the pending side still waits for the announce. Records only — the blob
        // stays REJECTED. See [noteUnopenedStaticWhilePending].
        if (firstPass.seen.unopenedStatic) noteUnopenedStaticWhilePending(contactId)

        val legacy = applySortedLegacy(contactId, chan, firstPass.candidates, startCounter, ctlCeiling, ledger)
        val ratchetMessages = half.messages

        // Persist the advanced replay baseline (and the current epoch) so it survives
        // restarts and the next poll rejects re-served blobs. Only the control inbox
        // carries a static blob, and a control drain is always a background (persist-mode)
        // drain. A failed persist leaves the notices un-acked (re-delivered, applied by a
        // later drain that can protect them against replay); the ratchet messages already
        // decoded are kept: their chains have advanced.
        if (legacy.advanced && !persistLegacyBaseline(contactId, chan, expectedEpoch, legacy.lastCounter)) {
            platformLogError(LOG_TAG, "persist replay state failed — static notices left for re-delivery (keeping ${ratchetMessages.size} ratchet msg)")
            ledger.demoteLegacyToNotProcessed()
        }

        if (ratchetMessages.isNotEmpty()) {
            platformLog(LOG_TAG, "received ${ratchetMessages.size} message(s) from the ${chan.logLabel} inbox")
        }
        return buildDrainOutcome(p, ledger, blobs.size, lease, pendingMode, pendingDrainGroup, half.report, ratchetMessages)
    }

    // --- The drain's units (finishDrainCoreHoldingSecret's phases, in call order) ---

    // Per-blob outcome (index = position in the relay's answer) and what its ack
    // waits for in pending mode. Pure data, written by every phase of one drain.
    private class BlobLedger(size: Int) {
        val outcome = Array(size) { BlobOutcome.NOT_PROCESSED }
        val ackDep = Array(size) { AckDep.NONE }

        // Retrieve-ack: an envelope that survived every check of the sorted apply is
        // ACCEPTED, and in pending mode its ack waits on the legacy baseline.
        fun acceptLegacy(blobIdx: Int) { outcome[blobIdx] = BlobOutcome.ACCEPTED; ackDep[blobIdx] = AckDep.LEGACY }

        // The legacy batch could not be made replay-safe: every legacy blob goes back to
        // NOT_PROCESSED (re-delivered), the ratchet ones keep their outcome.
        fun demoteLegacyToNotProcessed() {
            for (blobIdx in outcome.indices) if (ackDep[blobIdx] == AckDep.LEGACY) {
                outcome[blobIdx] = BlobOutcome.NOT_PROCESSED
                ackDep[blobIdx] = AckDep.NONE
            }
        }
    }

    // The drain's blobs split by wire format; each list keeps its blob index.
    private class DrainSplit(
        val ratchetWires: List<ByteArray>,
        val ratchetWireBlob: List<Int>,   // ratchetWires[i] came from blob ratchetWireBlob[i]
        val legacyBlobs: List<String>,
        val legacyBlobIdx: List<Int>,     // same, for legacyBlobs
    )

    /**
     * Sorts one drain's blobs (3.0):
     *  - a RAT2 blob goes to the ratchet when [ratchetKind] is RAT2; with no readable state
     *    (UNKNOWN) it is left for the next drain (not acknowledged); for an older contact or
     *    an older-form state it is acknowledged and dropped;
     *  - a RAT1 blob is acknowledged and dropped, whatever the state (nothing opens it);
     *  - a static blob is kept for [openLegacyBlobs] only on the CONTROL inbox of a v3
     *    contact (the channel-lost notice); anywhere else it is acknowledged and dropped
     *    unopened.
     * Nothing here changes any state. Log lines carry counts only.
     */
    private fun splitDrainBlobs(
        cappedBlobs: List<String>, chan: Chan, v3: Boolean, ratchetKind: RatchetManager.StateKind?, ledger: BlobLedger,
    ): DrainSplit {
        val ratchetWires = mutableListOf<ByteArray>()
        val ratchetWireBlob = mutableListOf<Int>()
        val legacyBlobs = mutableListOf<String>()
        val legacyBlobIdx = mutableListOf<Int>()
        var oldRatchetDropped = 0
        var staticDropped = 0
        var leftUnknown = 0
        for ((blobIdx, b64) in cappedBlobs.withIndex()) {
            val raw = try { decodeBase64(b64) } catch (_: Exception) {
                // One malformed blob must not abort the whole poll.
                ledger.outcome[blobIdx] = BlobOutcome.REJECTED
                platformLogWarn(LOG_TAG, "poll: skipping malformed base64 blob"); continue
            }
            when {
                isRatchetWire(raw) -> {
                    ledger.outcome[blobIdx] = BlobOutcome.REJECTED
                    oldRatchetDropped += 1
                }
                isRat2Wire(raw) -> when (ratchetKind) {
                    RatchetManager.StateKind.RAT2 -> {
                        ratchetWires.add(raw)
                        ratchetWireBlob.add(blobIdx)
                    }
                    RatchetManager.StateKind.UNKNOWN -> leftUnknown += 1   // NOT_PROCESSED: not acked
                    else -> {
                        ledger.outcome[blobIdx] = BlobOutcome.REJECTED
                        oldRatchetDropped += 1
                    }
                }
                v3 && chan == Chan.CTL -> {
                    legacyBlobs.add(b64)
                    legacyBlobIdx.add(blobIdx)
                }
                else -> {
                    ledger.outcome[blobIdx] = BlobOutcome.REJECTED
                    staticDropped += 1
                }
            }
        }
        if (oldRatchetDropped > 0) platformLogWarn(LOG_TAG, "poll: $oldRatchetDropped ratchet blob(s) of an older form dropped")
        if (staticDropped > 0) platformLogWarn(LOG_TAG, "poll: $staticDropped static blob(s) dropped unopened (only the channel-lost notice travels static)")
        if (leftUnknown > 0) platformLogWarn(LOG_TAG, "poll: $leftUnknown ratchet blob(s) left for the next drain (ratchet state not readable)")
        return DrainSplit(ratchetWires, ratchetWireBlob, legacyBlobs, legacyBlobIdx)
    }

    // The ratchet half of one drain: what it surfaced, the guarded batch's report,
    // whether ANY wire decrypted, and whether the guarded batch had wires at all.
    private class RatchetHalf(
        val messages: List<ReceivedMessage>,
        val report: RatchetManager.DecryptBatchReport,
        val decrypted: Boolean,
        val hasGuardedWires: Boolean,
    )

    private fun drainRatchetHalf(
        contactId: String, contact: ContactRecord, chan: Chan, split: DrainSplit, ledger: BlobLedger,
        pendingDrainGroup: Any?,
    ): RatchetHalf {
        // One large-gap allowance per contact per drain, shared by every decrypt below.
        val largeGap = LargeGapAllowance()
        // Did any blob on this drain DECRYPT through the ratchet? Not
        // "was a ratchet blob present" — in the both-Alice role collision the peer's
        // blobs are ratchet wires that can never decrypt.
        var ratchetDecrypted = false
        // Sealed control drained ahead of an undrained text backlog is
        // DEFERRED (raw wire kept in the vault, bounded in count, bytes and age)
        // instead of decrypted at the cost of those texts' keys. Deferred wires from
        // earlier drains are retried here first; ones past their own force age (or
        // over the count bound) are processed unconditionally.
        // Retrieve-ack rule 3 ([RatchetManager] header): while a conversation screen
        // holds an uncommitted advance of this contact's ONE text ratchet, a control
        // drain does no ratchet work at all — the deferral store is left untouched and
        // its fresh ratchet wires come back NOT_PROCESSED (decryptBatch enforces the
        // same rule atomically; this pre-check just keeps the stored deferrals out of
        // it). The render window is sub-second; an abandoned poll ages out in 15 s.
        val ctlRatchetHeld = chan == Chan.CTL && ratchetManager.hasUncommittedAdvance(contactId, RATCHET_TEXT_CHANNEL)
        val deferredIn = if (chan == Chan.CTL && !ctlRatchetHeld) loadDeferredCtl(contactId) else emptyList()
        val nowMs = currentTimeMillis()
        val forcedCount = deferredIn.size - minOf(deferredIn.size, MAX_DEFERRED_CTL_RETRY)
        val forcedFlags = deferredIn.mapIndexed { i, d -> deferralForced(i, forcedCount, d, nowMs) }
        // This drain processes the deferrals, so any retry the text path asked for is served.
        if (!ctlRatchetHeld) sealedControlCatchUpLock.withLock { deferredRetryRequested.remove(contactId) }
        val forced = deferredIn.filterIndexed { i, _ -> forcedFlags[i] }
        val retried = deferredIn.filterIndexed { i, _ -> !forcedFlags[i] }
        // Retrieve-ack: a STORED deferral the batch did not process (cutoff tail, spent
        // budget, the rule-3 race) is kept in the store with its original stamp —
        // rewriting the store without it would lose it, and the relay no longer has it.
        val keepStored = mutableListOf<DeferredCtl>()
        val forcedReport = RatchetManager.DecryptBatchReport()
        val forcedMessages =
            if (forced.isNotEmpty()) receiveOverTextRatchet(
                contactId, contact, forced.map { it.wire }, chan,
                onRatchetDecrypted = { ratchetDecrypted = true },
                largeGap = largeGap,
                report = forcedReport,
            ) else emptyList()
        forcedReport.notProcessed.forEach { j -> forced.getOrNull(j)?.let { keepStored.add(it) } }
        if (forced.isNotEmpty()) {
            platformLogWarn(LOG_TAG, "sealed control: ${forced.size} deferred blob(s) processed past their deferral bound")
        }
        val guardedWires = retried.map { it.wire } + split.ratchetWires
        val guardedStamps = retried.map { it.stampMs } + List(split.ratchetWires.size) { nowMs }
        val report = RatchetManager.DecryptBatchReport()
        val guardedMessages =
            if (guardedWires.isNotEmpty()) receiveOverTextRatchet(
                contactId, contact, guardedWires, chan,
                onRatchetDecrypted = { ratchetDecrypted = true },
                largeGap = largeGap,
                deferDamaging = chan == Chan.CTL,
                report = report,
                drainGroup = pendingDrainGroup,
            )
            else emptyList()
        // A deferral is only worth its delay if the keys it protects
        // belong to texts still WAITING on the relay. Peek (never drain) the text
        // inbox: positively empty ⇒ the cached keys are dead (a lost
        // send, an expired text) ⇒ decrypt now. Otherwise the force age is 24 h only
        // for a BACKLOG skip with unread texts positively present; everything else —
        // an old-chain flush, or an unknown peek — is held at most
        // [CTL_DEFER_SHORT_AGE_MS].
        var lateMessages: List<ReceivedMessage> = emptyList()
        var toStore: List<DeferredCtl> = emptyList()
        // Retrieve-ack: guarded indices the LATE decrypt did not process.
        val lateNotProcessed = mutableSetOf<Int>()
        val lateDecrypted = mutableSetOf<Int>()
        if (chan == Chan.CTL && report.deferred.isNotEmpty()) {
            val pending = peekUndrainedTextCount(contactId)
            if (pending == 0) {
                val lateIdx = report.deferred.keys.toList()
                val lateReport = RatchetManager.DecryptBatchReport()
                lateMessages = receiveOverTextRatchet(
                    contactId, contact, lateIdx.map { guardedWires[it] }, chan,
                    onRatchetDecrypted = { ratchetDecrypted = true },
                    largeGap = largeGap,
                    report = lateReport,
                )
                lateReport.notProcessed.forEach { j -> lateIdx.getOrNull(j)?.let { lateNotProcessed.add(it) } }
                lateReport.decrypted.keys.forEach { j -> lateIdx.getOrNull(j)?.let { lateDecrypted.add(it) } }
            } else {
                toStore = report.deferred.map { (i, damage) ->
                    val long = damage == DoubleRatchet.SkipDamage.BACKLOG && pending != null && pending > 0
                    DeferredCtl(guardedStamps[i], if (long) CTL_DEFER_MAX_AGE_MS else CTL_DEFER_SHORT_AGE_MS, guardedWires[i])
                }
            }
        }
        val ratchetMessages = forcedMessages + guardedMessages + lateMessages
        // Retrieve-ack: per-wire outcome. A STORED (retried) wire maps to no relay
        // blob — if it was not processed it stays in the store; a FRESH wire maps to
        // its blob: not processed ⇒ NOT_PROCESSED (un-acked, re-delivered), parked in
        // the deferral store ⇒ DEFERRED, otherwise it was looked at against the
        // ratchet (decrypted or refused) ⇒ acked — in pending mode only once that
        // ratchet advance is committed.
        for (guardedIdx in guardedWires.indices) {
            val notProcessed = guardedIdx in report.notProcessed || guardedIdx in lateNotProcessed
            if (guardedIdx < retried.size) {
                if (notProcessed) keepStored.add(retried[guardedIdx])
                continue
            }
            val blobIdx = split.ratchetWireBlob[guardedIdx - retried.size]
            when {
                notProcessed -> ledger.outcome[blobIdx] = BlobOutcome.NOT_PROCESSED
                // Parked in the vault (the store path): acked — the vault copy is the
                // one that will be retried, the relay's is no longer needed.
                guardedIdx in report.deferred && toStore.isNotEmpty() -> ledger.outcome[blobIdx] = BlobOutcome.DEFERRED
                else -> {
                    // ACCEPTED = authenticated (a routing rule may still have dropped
                    // its content); REJECTED = refused by the AEAD / malformed.
                    ledger.outcome[blobIdx] = if (report.decrypted.containsKey(guardedIdx) || guardedIdx in lateDecrypted) BlobOutcome.ACCEPTED else BlobOutcome.REJECTED
                    ledger.ackDep[blobIdx] = AckDep.RATCHET
                }
            }
        }
        if (chan == Chan.CTL && (deferredIn.isNotEmpty() || toStore.isNotEmpty() || keepStored.isNotEmpty())) {
            storeDeferredCtl(contactId, toStore + keepStored)
        }
        return RatchetHalf(ratchetMessages, report, ratchetDecrypted, guardedWires.isNotEmpty())
    }

    private fun afterRatchetHalf(contactId: String, chan: Chan, half: RatchetHalf) {
        // Catch-up wake: only a TEXT drain whose decrypt left MORE skipped keys than it
        // found can have stranded a sealed control blob's key; one that emptied the cache
        // retires an earlier mark. A contact with deferred sealed control is marked after
        // any text drain that decrypted, so the deferral is retried promptly. See
        // [sealedControlCatchUp].
        if (chan.isText && half.hasGuardedWires) {
            if (half.report.skippedAfter > half.report.skippedBefore) {
                noteSealedControlCatchUp(contactId)
            } else if (half.report.skippedAfter == 0) {
                clearSealedControlCatchUp(contactId)
            }
            // A text drain changes how many texts are waiting: the cached peek is stale.
            sealedControlCatchUpLock.withLock { undrainedPeekCache.remove(contactId) }
            if (half.decrypted && hasDeferredCtl(contactId)) {
                // The texts a deferral protected may just have been read: ask the next
                // sweep to drain this contact despite an empty control inbox, once.
                sealedControlCatchUpLock.withLock { deferredRetryRequested.add(contactId) }
                noteSealedControlCatchUp(contactId)
            }
        }
    }

    // What the static first pass checks every envelope against, decided before the drain.
    private class LegacyDrainContext(val chan: Chan, val inboxId: String, val expectedEpoch: String)

    // What the first pass SAW this drain.
    private class LegacySeen {
        // A static blob of plausible size that this row's static key did not open.
        var unopenedStatic = false
    }

    private class LegacyFirstPass(val candidates: MutableList<Pair<Envelope, Int>>, val seen: LegacySeen)

    // The static-envelope key + AAD for [sharedSecret], wiped when [block] returns or
    // throws (parity with DoubleRatchet, which wipes every key). Used by the drain's
    // first pass; the channel-lost notice's send derives the same key and AAD inline in
    // [sendEnvelopeSerialized] (after its counter persist) and wipes them in its own finally.
    private inline fun <T> withStaticEnvelopeKey(sharedSecret: ByteArray, block: (key: ByteArray, aad: ByteArray) -> T): T {
        val encryptionKey = sha256(sharedSecret)
        val aeadContext = sha256WithLabel(encryptionKey, "message-aead".encodeToByteArray())
        try {
            return block(encryptionKey, aeadContext)
        } finally {
            encryptionKey.secureWipe()
            aeadContext.secureWipe()
        }
    }

    // First pass: decode/decrypt/unpad/parse every static blob of a control drain and
    // collect the channel-lost notices that pass [legacyDropReason] (see the call site).
    private fun openLegacyBlobs(
        contact: ContactRecord, legacyBlobs: List<String>, legacyBlobIdx: List<Int>,
        ctx: LegacyDrainContext, ledger: BlobLedger,
    ): LegacyFirstPass {
        val legacyCandidates = mutableListOf<Pair<Envelope, Int>>()   // (envelope, blob index)
        val seen = LegacySeen()
        if (legacyBlobs.isEmpty()) return LegacyFirstPass(legacyCandidates, seen)
        withStaticEnvelopeKey(contact.sharedSecret) { encryptionKey, aeadContext ->
            for ((legacyIdx, base64Blob) in legacyBlobs.withIndex()) {
                // Retrieve-ack: every early `continue` below is a final refusal (acked);
                // only an envelope that survives the sort loop is upgraded to ACCEPTED.
                val blobIdx = legacyBlobIdx[legacyIdx]
                ledger.outcome[blobIdx] = BlobOutcome.REJECTED
                val encryptedBytes = try {
                    decodeBase64(base64Blob)
                } catch (_: Exception) {
                    platformLogWarn(LOG_TAG, "poll: skipping malformed base64 blob")
                    continue
                }
                if (encryptedBytes.size < AES_GCM_MIN_BLOB_BYTES) {
                    platformLogWarn(LOG_TAG, "poll: skipping 1 blob shorter than 28 bytes")
                    continue
                }
                val paddedBytes = try {
                    aesGcmDecrypt(ciphertext = encryptedBytes, key = encryptionKey, associatedData = aeadContext)
                } catch (e: Exception) {
                    platformLogError(LOG_TAG, "decrypt failed: ${e::class.simpleName}")
                    seen.unopenedStatic = true
                    continue
                }
                val envelopeText = openPaddedText(paddedBytes)   // zeroes [paddedBytes], K-06
                if (envelopeText == null) {
                    platformLogWarn(LOG_TAG, "Padding validation failed for received blob")
                    continue
                }
                val env = parseEnvelope(envelopeText)
                // Hard policy (2026-05-17): a message without a valid counter+epoch — a
                // legacy/plaintext envelope or one a hostile relay stripped to the old
                // form — is dropped. No downgrade path.
                if (env == null || env.epoch == null || env.counter == null) {
                    platformLogWarn(LOG_TAG, "drop: no anti-replay counter")
                    continue
                }
                val drop = legacyDropReason(env, ctx)
                if (drop != null) {
                    platformLogWarn(LOG_TAG, drop)
                    continue
                }
                legacyCandidates.add(env to blobIdx)
            }
        }
        return LegacyFirstPass(legacyCandidates, seen)
    }

    // The per-envelope checks of the static first pass, in order: null = keep, else the
    // exact drop line. 3.0: a static envelope is accepted only as the group-less
    // channel-lost notice, sealed for THIS inbox: `ch` and `di` must both be present and
    // equal the inbox that was polled (no tag is optional any more: every 3.0 sender seals
    // both). Everything else (a text, an announce, any other control kind) is dropped and
    // acknowledged, with no state change.
    private fun legacyDropReason(env: Envelope, ctx: LegacyDrainContext): String? {
        // Wrong key-epoch: a blob from a previous row secret being replayed. (A blob from
        // a different contact already fails AEAD.)
        if (env.epoch != ctx.expectedEpoch) return "drop: stale epoch"
        if (env.controlKind != CONTROL_KIND_CHANNEL_LOST || env.groupId != null) {
            return "drop: static envelope that is not the channel-lost notice"
        }
        // Channel binding: the sender seals which inbox-channel this blob was for inside
        // the AEAD. Each of the pairing's inboxes keeps an independent counter space, so a
        // relay moving an authentic blob between them would otherwise pass the replay check.
        if (env.channel != ctx.chan.tag) return "drop: missing or wrong channel tag (cross-channel splice)"
        // Destination-inbox binding: distinguishes DIRECTION within a channel, which `ch`
        // cannot — a relay reflecting our OWN outbound blob onto our inbound inbox passes
        // the replay check because the two directions keep separate counter baselines.
        if (env.destInbox != ctx.inboxId) return "drop: missing or wrong destination inbox (reflection/splice)"
        return null
    }

    // The static envelopes the sorted, strict-monotonic apply accepted: the running
    // baseline and whether it moved.
    private class LegacyApplied(val lastCounter: Long, val advanced: Boolean)

    private fun applySortedLegacy(
        contactId: String, chan: Chan, legacyCandidates: MutableList<Pair<Envelope, Int>>,
        startCounter: Long, ctlCeiling: Long, ledger: BlobLedger,
    ): LegacyApplied {
        var lastCounter = startCounter
        var advanced = false
        // Sort by counter BEFORE the strict-monotonic check. The relay controls blob ORDER
        // within a drain, so applying the monotonic rule in arrival order would let a
        // hostile relay suppress a notice by serving a higher counter first. Sorting still
        // rejects genuine replays/duplicates and cross-poll reorder-old (counter <= the
        // persisted baseline).
        legacyCandidates.sortBy { it.first.counter ?: 0L }
        for ((env, blobIdx) in legacyCandidates) {
            val counter = env.counter ?: continue
            // Strict monotonic: replay / reordered-old / duplicate.
            if (counter <= lastCounter) {
                // Retrieve-ack: right after an ack that was never confirmed, this is the
                // relay RE-DELIVERING (lease expired before the ack landed), not a replay.
                val why = if (likelyRedelivery(contactId, chan)) "re-delivery after a lost ack" else "replay/dup"
                platformLogWarn(LOG_TAG, "drop: counter $counter <= seen $lastCounter ($why)")
                continue
            }
            // Forward-jump cap. Dropped WITHOUT advancing, so a forged far-future counter
            // costs the genuine traffic nothing. The list is sorted, so everything after this
            // one is above the ceiling too.
            if (counter > ctlCeiling) {
                platformLogWarn(LOG_TAG, "drop: control counter jumped past the forward cap")
                continue
            }
            // The channel-lost notice (the peer's state is gone — pair again): applied to the
            // vault (only for a v3 contact), never surfaced; the counter advances. An apply
            // that failed leaves this notice and every higher one un-acked with the baseline
            // where it is, so the next drain retries them in order.
            if (!applyChannelLostNotice(contactId)) {
                platformLogWarn(LOG_TAG, "channel-lost notice not applied — left for re-delivery")
                val at = legacyCandidates.indexOfFirst { it.second == blobIdx }
                for (i in at until legacyCandidates.size) ledger.outcome[legacyCandidates[i].second] = BlobOutcome.NOT_PROCESSED
                break
            }
            lastCounter = counter
            advanced = true
            ledger.acceptLegacy(blobIdx)
        }
        return LegacyApplied(lastCounter, advanced)
    }

    // Retrieve-ack: what the drain hands back — the persist-mode ack, or the
    // pending part a conversation screen commits after render. Built LAST, after
    // every persist this drain does inline, so a background drain acks only what
    // it has made durable.
    private fun buildDrainOutcome(
        p: PreparedDrain, ledger: BlobLedger, blobCount: Int, lease: Lease?, pendingMode: Boolean,
        pendingDrainGroup: Any?, report: RatchetManager.DecryptBatchReport, msgs: List<ReceivedMessage>,
    ): DrainOutcome {
        val contactId = p.contactId
        val chan = p.chan
        val inboxId = p.inboxRecord.inboxId
        val ids = lease?.ids
        val free = ArrayList<String>()
        val rIds = ArrayList<String>()
        val lIds = ArrayList<String>()
        if (ids != null) for (blobIdx in ledger.outcome.indices) {
            if (ledger.outcome[blobIdx] == BlobOutcome.NOT_PROCESSED) continue
            when (ledger.ackDep[blobIdx]) {
                AckDep.NONE -> free.add(ids[blobIdx])
                AckDep.RATCHET -> rIds.add(ids[blobIdx])
                AckDep.LEGACY -> lIds.add(ids[blobIdx])
            }
        }
        if (lease != null) {
            val held = ledger.outcome.count { it == BlobOutcome.NOT_PROCESSED }
            if (held > 0) platformLog(LOG_TAG, "retrieve-ack: $held of $blobCount blob(s) left un-acked for re-delivery")
        }
        val readCap = p.headers[READ_CAP_HEADER] ?: ""
        // No usable ids ⇒ no ack at all, not even a release: re-serving at once a
        // batch we cannot settle would only loop it; the lease expires instead.
        val ackToken = lease?.token?.takeIf { ids != null }
        if (!pendingMode) {
            val ack = ackToken?.let { AckItem(inboxId, readCap, it, free + rIds + lIds, drainChannelKey(contactId, chan)) }
            return DrainOutcome(msgs, ack, null)
        }
        val part = PendingPart(
            contactId, chan, checkNotNull(pendingDrainGroup) { "pending mode without a drain group" }, inboxId, readCap, token = ackToken,
            // A static blob is never accepted in a screen (text-inbox) drain.
            freeIds = free + lIds, ratchetIds = rIds,
            ratchetTicket = report.pendingTicket, ratchetBase = report.baseTicket,
            createdAtMs = currentTimeMillis(),
        )
        if (lease == null) {
            // The relay did not lease — it deleted at fetch, so there is nothing
            // to wait for: commit now (today's semantics, nothing to ack).
            try { commitPendingPartAck(part) } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "retrieve-ack: inline commit failed: ${e::class.simpleName}")
            }
        } else {
            // Rules 2/4/5 discarding this advance release its lease at once.
            part.ratchetTicket?.onDiscarded = { releaseLease(part) }
        }
        return DrainOutcome(msgs, null, part)
    }

    /**
     * Persists [chan]'s inbound anti-replay baseline [lastCounter] (and the shared
     * [expectedEpoch]) on a FRESH row. False only when the write failed; a contact
     * deleted meanwhile is not resurrected and counts as done (nothing to protect).
     */
    private fun persistLegacyBaseline(contactId: String, chan: Chan, expectedEpoch: String, lastCounter: Long): Boolean {
        return try {
            // Persist under the per-contact lock, re-reading the row
            // fresh INSIDE the lock. `contact` was snapshotted before the
            // (up-to-60s) Tor round-trip above; writing it back would roll the
            // OTHER channel's counter / the outbound counters backward to their
            // pre-round-trip values (a concurrent send or the other poll may
            // have advanced them meanwhile), reopening the replay window. Only
            // this channel's own counter + the shared epoch are updated on the
            // fresh row; sibling counters keep their current persisted values.
            counterLock(contactId).withLock {
                // Re-read the row fresh under the lock, and if the
                // contact was DELETED during the (up-to-60s) Tor round-trip above, do
                // NOT fall back to the pre-round-trip snapshot and re-persist it — that
                // would RESURRECT the deleted contact and re-write its sharedSecret +
                // alias (notable for a forensic-seizure threat model). Skip the write.
                val fresh = databaseManager.getContact(contactId)
                if (fresh == null) {
                    platformLogWarn(LOG_TAG, "contact gone during poll — skipping replay-baseline persist (not resurrecting)")
                } else {
                    // Monotonic WITHIN an epoch: a concurrent poll of this same
                    // channel may have already advanced the baseline past our
                    // lastCounter, so clamp to the max — never write a lower value
                    // (that would reopen the replay window). An epoch flip (re-pair)
                    // resets the baseline, matching the implicit-reset semantics
                    // documented above.
                    try {
                        val sameEpoch = fresh.inboundEpoch == expectedEpoch
                        val cur = if (sameEpoch) maxOf(lastCounter, chan.inCounterOf(fresh)) else lastCounter
                        databaseManager.insertContact(
                            chan.withInCounter(fresh.copy(inboundEpoch = expectedEpoch), cur)
                        )
                    } finally {
                        // The insert has bound the bytes; this decoded copy is dead.
                        fresh.sharedSecret.secureWipe()
                    }
                }
            }
            true
        } catch (e: Exception) {
            platformLogError(LOG_TAG, "persist replay state failed: ${e::class.simpleName}")
            false
        }
    }

    /**
     * Applies a received in-band inbox announce: upserts the OUTBOUND record for
     * [contactId] (where we send to this peer). Reached only for blobs that passed
     * AEAD under the pairwise secret AND the anti-replay check, so the SENDER is
     * provably this contact. That is NOT the same as "the announced inbox is theirs"
     * — see [firstUnavailableInboxClaim]: an authenticated contact can name a
     * THIRD party's inbox id, so ownership is checked separately. Shape-checks mirror
     * the QR-parse rules — a malformed announce is dropped whole.
     */
    private fun applyInboxAnnounce(contactId: String, body: String?): Boolean {
        // If the contact was DELETED (e.g. during a long poll
        // round-trip), do NOT re-create its capability-bearing inbox_ids rows — that
        // resurrects relay-routing metadata (inboxId + WRITE-capability) for a contact
        // deleteContact just purged (sibling of the contact-row guard, which covers
        // the contact row; this guards its satellite inbox rows).
        if (!contactExists(contactId)) {
            platformLogWarn(LOG_TAG, "inbox announce for gone contact — skipping (not resurrecting)")
            return false
        }
        val raw = body ?: run {
            platformLogWarn(LOG_TAG, "inbox announce without body dropped")
            return false
        }
        fun field(key: String) = firstStringFieldAnywhere(raw, key)
        // Every pair is OPTIONAL, both-or-neither and shape-checked; at least ONE
        // complete pair is required. A malformed pair drops the WHOLE announce.
        // `gib`/`gwc` (the 2.0 group inbox, also sent by earlier 3.0 development
        // builds) are NOT read at all: present, absent or malformed, they are ignored
        // and nothing is stored from them. An announce carrying only them has no
        // complete pair and is dropped.
        var malformedPair = false
        fun pair(idKey: String, capKey: String, what: String): Pair<String, String>? {
            val id = field(idKey)
            val cap = field(capKey)
            if (id == null && cap == null) return null                      // absent
            if (id == null || cap == null || !isValidInboxId(id) || !isValidCapability(cap)) {
                platformLogWarn(LOG_TAG, "malformed $what pair in inbox announce dropped")
                malformedPair = true
                return null
            }
            return id to cap
        }
        val textPair = pair("ib", "wc", "text")
        val ctlPair = pair("cib", "cwc", "ctl")
        if (malformedPair) return false
        if (textPair == null && ctlPair == null) {
            platformLogWarn(LOG_TAG, "inbox announce with no complete pair dropped")
            return false
        }
        // An announce declares the PEER's inbox ids, which become
        // OUR outbound (send-to) targets — but `inbox_ids` is keyed by inboxId, so accepting
        // a claim on an id we already hold REASSIGNS that row. The claims are checked as ONE
        // batch (see [firstUnavailableInboxClaim]) so `ib == cib` — which the old per-id
        // check waved through, letting the two inserts below collide on one primary key and
        // destroy the outbound row — is rejected along with our own inbound inboxes (relay
        // reflected our own announce back at us → a self-echo DoS) and any row belonging to
        // ANOTHER contact (an authenticated peer eclipsing a third party's route). An unknown
        // id, and a re-announce by its rightful owner, both stay accepted.
        val claims = buildList {
            textPair?.let { (ib, _) -> add(InboxClaim(ib, contactId, "outbound")) }
            ctlPair?.let { (cib, _) -> add(InboxClaim(cib, contactId, DIR_OUTBOUND_CTL)) }
        }
        try {
            val now = currentTimeMillis()
            // CORRECTION 1: the inserts are ONE batch — an `ib` that lands followed by a
            // `cib` that throws used to leave the announce half-applied. withTransaction also
            // makes the ownership gate below atomic with the writes it guards: the control
            // and message channels poll on different coroutines, so a check made OUTSIDE the
            // transaction could be raced by a concurrent announce claiming the same id.
            databaseManager.withTransaction {
                firstUnavailableInboxClaim(databaseManager, claims)?.let { throw InboxInUseException() }
                fun upsert(direction: String, id: String, cap: String) {
                    val existing = databaseManager.getInboxIdForContact(contactId, direction)
                    if (existing == null || existing.inboxId != id || existing.cap != cap) {
                        databaseManager.insertInboxId(
                            InboxIdRecord(
                                inboxId = id, contactId = contactId,
                                createdAt = now, expiresAt = now + VaultSeedDefaults.INBOX_LIFETIME_MS,
                                direction = direction, cap = cap,
                            )
                        )
                    }
                }
                textPair?.let { (ib, wc) -> upsert("outbound", ib, wc) }
                ctlPair?.let { (cib, cwc) -> upsert(DIR_OUTBOUND_CTL, cib, cwc) }
            }
            platformLog(LOG_TAG, "in-band announce applied")
            return true
        } catch (_: InboxInUseException) {
            // Silent drop, no UI: the announce is authenticated but names an id we
            // cannot give it. Nothing was written (the throw is the first statement
            // in the transaction, and it rolls back regardless).
            platformLogWarn(LOG_TAG, "inbox announce names an inbox already owned elsewhere — dropped")
            return false
        } catch (e: Exception) {
            // Fail open-ish: the peer re-announces on no channel… it cannot.
            // A lost announce persist means the contact stays pending; the
            // user-visible state is honest ("waiting for their inbox").
            platformLogError(LOG_TAG, "inbox announce persist failed: ${e::class.simpleName}")
            return false
        }
    }

    // -----------------------------------------------------------------------
    // Rotation — owner-only (authenticated with the current READ cap). The READ
    // cap is rotated crash-safely by [rotateReadCap] / [resetRelayAccess] below;
    // the old non-durable `rotateReadCapability` (no pending marker, no production
    // caller) was removed.
    // -----------------------------------------------------------------------

    // Reject a capability with control chars (CRLF / header injection) or an
    // implausible length before it is placed into an HTTP header.
    private fun capValidForHeader(cap: String): Boolean =
        cap.isNotEmpty() && cap.length <= 256 &&
            cap.none { it.code < 0x20 || it.code == 0x7F }

    /**
     * Rotates the write capability on our inbound inbox. Authenticates with
     * our current READ cap (writers cannot rotate). After success, the new
     * writeCap must be delivered to the peer out-of-band — over Tor there's
     * no in-protocol channel for this, so a leaked writeCap recovery is
     * effectively another IRL meeting. The local persistence reflects what
     * the peer SHOULD now have, not necessarily what they do have.
     *
     * NO production caller, and non-durable (nothing is persisted, nothing is
     * delivered to the peer): write-cap rotation is deliberately not wired
     * (docs/vault-relay-internals.md, read-capability section). Kept only for the
     * header-injection and freeze-gate tests that cover it.
     */
    @Deprecated("No production caller; write-cap rotation is deliberately not wired. See rotateReadCap / resetRelayAccess.")
    fun rotateWriteCapabilityNonDurable(contactId: String, newWriteCap: String): Boolean {
        // Freeze gate, same reason as [resetRelayAccess] — and worse here, since
        // the peer holds the write cap this would invalidate out from under them.
        if (moveFrozen("write-cap rotate")) return false
        if (!capValidForHeader(newWriteCap)) {
            platformLogWarn(LOG_TAG, "rotateWriteCap: invalid new cap — refused")
            return false
        }
        val inboxRecord = databaseManager.getInboxIdForContact(contactId, "inbound") ?: return false
        val currentReadCap = inboxRecord.cap ?: return false
        // Mirror send/poll: validate the STORED cap + inbox ID before the header /
        // validatedInboxUrl() (CRLF-injection + uncaught-throw guard, as above).
        if (!capValidForHeader(currentReadCap) || !isValidInboxId(inboxRecord.inboxId)) {
            platformLogWarn(LOG_TAG, "rotateWriteCap: stored cap/inbox invalid — refused")
            return false
        }
        val url = validatedInboxUrl(inboxRecord.inboxId, "/write-capability")
        val result = try {
            httpClient.put(
                url = url, body = ByteArray(0), contentType = CONTENT_TYPE,
                headers = mapOf(READ_CAP_HEADER to currentReadCap, NEW_WRITE_CAP_HEADER to newWriteCap),
            )
        } catch (e: Exception) {
            platformLogError(LOG_TAG, "rotateWriteCap HTTP failed: ${e::class.simpleName}")
            return false
        }
        if (!result.isSuccess) {
            platformLogWarn(LOG_TAG, "rotateWriteCap → code=${result.code}")
            return false
        }
        platformLog(LOG_TAG, "rotated write cap")
        return true
    }

    // -----------------------------------------------------------------------
    // Crash-safe READ-capability rotation + explicit inbox delete.
    //
    // The read cap is the inbox OWNER capability, so a single compelled unlock (or
    // an imaged vault returned to the user) hands an operator INDEFINITE remote
    // ability to drain the inbound inboxes before the app polls, mint themselves a
    // write cap, rotate the user's own cap away, or register their own push token.
    // Rotating it is the only thing that closes all four. Only the READ cap is
    // rotated here: our own inbound WRITE cap is never persisted (PairingVault
    // stores read caps only), so an imaged vault yields the read cap alone.
    // -----------------------------------------------------------------------

    /**
     * Destroys an inbox on the relay (`DELETE /inbox/{id}`, authenticated with its
     * READ capability). Best-effort and NON-THROWING:
     *
     *  - a malformed id/cap is refused BEFORE any network call (the same CRLF /
     *    header-injection guard every other relay call site applies);
     *  - `404` — already gone, or the cap no longer authenticates — returns false;
     *  - any transport failure returns false.
     *
     * Deliberately NO retry loop: a lost DELETE costs only the orphan inbox we
     * already had (it expires under the relay's idle TTL), whereas retrying would
     * hold a user-visible delete on a wedged Tor circuit for minutes.
     *
     * Only call it where destroying the inbox is UNAMBIGUOUS — the contact was just
     * deleted locally, or the inbox was never persisted/shared. Never from a BLOCK
     * path (reversible UI must not fire an irreversible action) and never from a
     * WIPE path (crypto-erase-first forbids network I/O there, and a mass-DELETE
     * burst would broadcast a deniable wipe to the relay).
     *
     * NOT subject to the "move to new device" freeze gate: this is the primitive
     * [RelayMoveTransport] destroys the TRANSFER inbox with (and the export's own
     * failure paths depend on it landing while the vault is frozen). Its
     * contact-facing caller — [deleteContactAndPurgeRelay] — is a deliberate user
     * action off a screen a frozen phone never shows, and the local delete that
     * gates it is a vault write, not a relay one.
     */
    /**
     * Runs the relay deletes [deleteContactAndPurgeRelay] queued while no transport was up
     * ([RelayPurgeQueue], build spec 11.3): at most [RelayPurgeQueue.PER_SWEEP] per call, an
     * entry leaves the list once the relay answered (deleted, or already gone) or its lifetime
     * ended. Rides the control sweep. Never throws; returns how many inboxes were settled.
     */
    fun runQueuedRelayPurges(nowMs: Long = currentTimeMillis()): Int {
        if (acksClosed || moveFrozen("relay purge")) return 0
        var settled = 0
        try {
            val keys = databaseManager.metaKeysOrNull()?.filter { it.startsWith(RelayPurgeQueue.PREFIX) } ?: return 0
            var tried = 0
            for (k in keys.secureShuffled()) {
                if (tried >= RelayPurgeQueue.PER_SWEEP) break
                val v = try { databaseManager.getMeta(k) } catch (_: Exception) { null } ?: continue
                val inboxId = k.removePrefix(RelayPurgeQueue.PREFIX)
                val expiresAt = v.substringBefore('|').toLongOrNull()
                // One capability, or up to three when the relay may hold any of them (a rotation left pending).
                val caps = v.substringAfter('|', "").split('|')
                if (expiresAt == null || nowMs >= expiresAt || !isValidInboxId(inboxId) || caps.size > 3 || caps.any { !capValidForHeader(it) }) {
                    deleteMetaBestEffort(k)
                    continue
                }
                if (tried > 0) sleepMillis(jitterMs(RELAY_REQUEST_JITTER_BASE_MS, RELAY_REQUEST_JITTER_SPREAD_MS))
                tried++
                // A 404 may be a wrong capability: the next one is tried. No answer stops (kept for the next sweep).
                var code: Int? = null
                for (cap in caps) { code = deleteInboxCode(inboxId, cap); if (code != 404) break }
                if (code != null && (code in 200..299 || code == 404)) {
                    deleteMetaBestEffort(k)
                    settled++
                }
            }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "queued relay purge failed: ${e::class.simpleName}")
        }
        if (settled > 0) platformLog(LOG_TAG, "queued relay purge: $settled inbox(es) settled")
        return settled
    }

    /** The relay's answer code to a DELETE of [inboxId], or null when there was none (or the input was malformed). */
    private fun deleteInboxCode(inboxId: String, readCap: String): Int? {
        if (!isValidInboxId(inboxId) || !capValidForHeader(readCap)) return null
        return try {
            httpClient.delete(validatedInboxUrl(inboxId), mapOf(READ_CAP_HEADER to readCap)).code
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "deleteInbox threw: ${e::class.simpleName}")
            null
        }
    }

    fun deleteInbox(inboxId: String, readCap: String): Boolean {
        if (!isValidInboxId(inboxId) || !capValidForHeader(readCap)) {
            platformLogWarn(LOG_TAG, "deleteInbox: malformed inbox/cap — refused")
            return false
        }
        val result = try {
            httpClient.delete(validatedInboxUrl(inboxId), mapOf(READ_CAP_HEADER to readCap))
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "deleteInbox threw: ${e::class.simpleName}")
            return false
        }
        if (result.code == 404) {
            platformLog(LOG_TAG, "deleteInbox: already gone")
            return false
        }
        if (!result.isSuccess) {
            platformLogWarn(LOG_TAG, "deleteInbox → code=${result.code}")
            return false
        }
        platformLog(LOG_TAG, "deleted an inbox on the relay")
        return true
    }

    // Per-(contact, direction) rotation lock, mirroring [sendOrderLock] /
    // [counterLock]. It wraps the WHOLE rotate+reconcile sequence, which is
    // load-bearing rather than tidy: without it an ordinary un-debounced double-tap
    // lets two rotations both pass the "is a marker pending?" check, and the loser
    // then resolves NEITHER cap — landing permanently on UNKNOWN ("keep both") with
    // a marker that blocks every future rotation, i.e. the contact is wedged into
    // the relay-lost/re-pair path. That is worse than the race this closes.
    // Non-reentrant (iOS NSLock): the public entry points take it once and the
    // *Locked helpers below assume it is already held.
    //
    // Like [counterLock], the registry lives in [ContactRowLocks] rather than
    // in a private map here: both platforms recreate MessageManager on a Tor
    // reconnect via a bare unawaited cancel of the old poll job, so an
    // instance-scoped registry let a dying instance mid-rotation race the NEW
    // instance's poll-loop reconcile for the same (contact, direction) on two
    // disjoint locks — the two-unserialised-rotations wedge described above, minus
    // the double-tap.
    private fun rotationLock(contactId: String, direction: String): SyncLock =
        ContactRowLocks.forRotation(contactId, direction)

    /**
     * Control-flow sentinel thrown from INSIDE a rotation check-then-write
     * transaction when the inbox row vanished (contact deleted mid-flight) —
     * rolls the transaction back without writing, mirroring the announce path's
     * [InboxInUseException] pattern.
     */
    private class InboxRowGoneException : RuntimeException()

    // The rotation's check-then-write unit: ONE vault transaction that re-reads the
    // (contact, direction) inbox row LIVE and runs [block] only if it still is
    // [expectedInboxId]; otherwise it throws [InboxRowGoneException], which rolls the
    // transaction back with nothing written. deleteContact runs inside its own
    // transaction on both platforms, so a bare re-read followed by a write could land
    // AFTER that purge and re-create capability-bearing state (the non-resurrection
    // rule). A throwing re-read counts as "gone". The callers keep their own catch
    // ladders and phrases.
    private inline fun inTxWithLiveInboxRow(
        contactId: String,
        direction: String,
        expectedInboxId: String,
        crossinline block: (InboxIdRecord) -> Unit,
    ) {
        databaseManager.withTransaction {
            val live = try {
                databaseManager.getInboxIdForContact(contactId, direction)
            } catch (_: Exception) { null }
            if (live == null || live.inboxId != expectedInboxId) throw InboxRowGoneException()
            block(live)
        }
    }

    // Inbox ids whose read cap was just rotated — the relay's push registration for
    // them was evicted (see [onRotationCommitted]), so the platform must drop them
    // from its SESSION-scoped "already registered" set and let its existing re-sync
    // re-register OUR token under the new cap. Pull-based (drained on the platform's
    // control-poll cycle) rather than a callback, so it stays testable in commonTest
    // and adds no new registration call site. Bounded: a Set of at most this
    // device's own inbound inbox ids.
    private val rotatedPushLock = SyncLock()
    private val rotatedPushInboxIds = mutableSetOf<String>()

    /** Takes and clears the pending push-eviction set — see [rotatedPushInboxIds]. */
    fun drainRotatedPushInboxIds(): Set<String> = rotatedPushLock.withLock {
        val out = rotatedPushInboxIds.toSet()
        rotatedPushInboxIds.clear()
        out
    }

    /**
     * User-facing "Reset relay access": rotates the read capability on BOTH of this
     * contact's inbound inboxes (text + control — see [OWNED_READ_DIRECTIONS]).
     * Non-destructive: messages, history and the contact itself are untouched, and
     * the peer needs to do nothing (their WRITE caps are unaffected).
     *
     * Returns true only when every inbox that EXISTS rotated successfully. A pre-v7
     * pairing with no control inbox simply has nothing to rotate there and is not
     * counted as a failure. False means "not proven done" — never data loss: the
     * durable marker survives and the poll loop reconciles it (see
     * [reconcileReadCapRotation]).
     */
    fun resetRelayAccess(contactId: String): Boolean {
        // Freeze gate. Rotating a CONTACT inbox's read cap after the export snapshot
        // was taken would leave the new phone importing a cap the relay no longer
        // accepts — an inbox its owner can never drain again. Not reachable from the
        // frozen UI, but both platforms call it straight off this object
        // (RunViewModel.resetRelayAccessInBackground / AppState.resetRelayAccess).
        // `false` = "not proven done", which both call sites already surface.
        // The move's OWN rotation entry point ([rotateOwnedInboxReadCap], used by the
        // NEW phone's Securing step) is deliberately not gated.
        if (moveFrozen("reset relay access")) return false
        var rotated = 0
        var failed = 0
        for (direction in OWNED_READ_DIRECTIONS) {
            val present = try {
                databaseManager.getInboxIdForContact(contactId, direction) != null
            } catch (e: Exception) {
                platformLogWarn(LOG_TAG, "resetRelayAccess: inbox read failed: ${e::class.simpleName}")
                failed++
                continue
            }
            if (!present) continue   // pre-v7 pairing: no control inbox to rotate
            if (rotateReadCap(contactId, direction) == CapRotationOutcome.ROTATED) rotated++ else failed++
        }
        platformLog(LOG_TAG, "resetRelayAccess: rotated=$rotated failed=$failed")
        return rotated > 0 && failed == 0
    }

    /**
     * Rotates the READ capability on ONE inbound inbox, crash-safely. Ordering (the
     * crux — see [CapRotationOutcome]):
     *
     *  0. resolve any pending rotation FIRST (never chain onto an unresolved one);
     *  1. mint a fresh 32-byte cap;
     *  2. persist it as the DURABLE pending marker, before ANY network I/O;
     *  3. `PUT /inbox/{id}/read-capability` — whose response is ignored for the
     *     decision, it is only a hint;
     *  4. decide by probing, i.e. [reconcileReadCapRotation].
     */
    fun rotateReadCap(contactId: String, direction: String): CapRotationOutcome =
        rotationLock(contactId, direction).withLock {
            // Step 0. An unresolvable pending marker means we cannot tell which cap the
            // relay holds; starting a SECOND rotation on top would break the union
            // invariant. Report BUSY and let the poll-loop reconcile settle it.
            if (reconcileLocked(contactId, direction) == CapRotationOutcome.UNKNOWN) {
                CapRotationOutcome.BUSY
            } else {
                rotateLocked(contactId, direction)
            }
        }

    /**
     * Idempotent resolver for a pending rotation on one inbound inbox. Safe to call
     * at any time and from any thread; a no-op ([CapRotationOutcome.NOTHING_TO_DO])
     * when no marker exists.
     */
    fun reconcileReadCapRotation(contactId: String, direction: String): CapRotationOutcome =
        rotationLock(contactId, direction).withLock { reconcileLocked(contactId, direction) }

    /** Cheap gate + reconcile for the poll path — one `_meta` read in the steady state. */
    private fun maybeReconcileReadCap(contactId: String, direction: String) {
        val pending = try {
            databaseManager.getMeta(capPendingKey(contactId, direction))
        } catch (_: Exception) { null }
        if (pending.isNullOrEmpty()) return
        try {
            reconcileReadCapRotation(contactId, direction)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "read-cap reconcile failed: ${e::class.simpleName}")
        }
    }

    /** [rotateReadCap]'s body; the rotation lock is already held. */
    private fun rotateLocked(contactId: String, direction: String): CapRotationOutcome {
        val pendKey = capPendingKey(contactId, direction)
        val rec = try {
            databaseManager.getInboxIdForContact(contactId, direction)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "rotateReadCap: inbox read failed: ${e::class.simpleName}")
            null
        } ?: return CapRotationOutcome.FAILED
        val currentCap = rec.cap
        // Mirror send/poll: validate the STORED cap + inbox id before they reach the
        // X-Read-Capability header / validatedInboxUrl(), so a corrupt/legacy row can
        // neither inject a header (CRLF) nor make validatedInboxUrl() throw uncaught.
        if (currentCap.isNullOrEmpty() || !capValidForHeader(currentCap) || !isValidInboxId(rec.inboxId)) {
            platformLogWarn(LOG_TAG, "rotateReadCap: stored cap/inbox invalid — refused")
            return CapRotationOutcome.FAILED
        }
        val existingPending = try {
            databaseManager.getMeta(pendKey)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "rotateReadCap: marker read failed: ${e::class.simpleName}")
            return CapRotationOutcome.FAILED
        }
        if (existingPending != null) return CapRotationOutcome.BUSY
        val newCap = encodeBase64Url(generateSecureRandom(32))
        if (!isValidCapability(newCap) || !capValidForHeader(newCap)) {
            platformLogError(LOG_TAG, "rotateReadCap: generated cap failed validation — refused")
            return CapRotationOutcome.FAILED
        }
        // DURABLE FIRST. If this write fails, nothing has been sent and nothing has
        // changed — the caller simply retries later. The row re-check and the marker
        // write are ONE vault transaction (the same shape as [reconcileLocked]'s
        // commit branch): deleteContact purges this marker with the contact inside
        // its own transaction on both platforms, so a marker written after a bare
        // check could land AFTER that purge and re-create capability-bearing `_meta`
        // state for a just-deleted contact (the non-resurrection rule).
        try {
            inTxWithLiveInboxRow(contactId, direction, rec.inboxId) { databaseManager.putMeta(pendKey, newCap) }
        } catch (_: InboxRowGoneException) {
            platformLogWarn(LOG_TAG, "rotateReadCap: inbox row gone/replaced before the marker write — not rotating")
            return CapRotationOutcome.FAILED
        } catch (e: Exception) {
            platformLogError(LOG_TAG, "rotateReadCap: pending marker persist failed: ${e::class.simpleName}")
            return CapRotationOutcome.FAILED
        }
        try {
            val result = httpClient.put(
                url = validatedInboxUrl(rec.inboxId, "/read-capability"),
                body = ByteArray(0),
                contentType = CONTENT_TYPE,
                headers = mapOf(READ_CAP_HEADER to currentCap, NEW_READ_CAP_HEADER to newCap),
            )
            platformLog(LOG_TAG, "rotateReadCap → code=${result.code}")
        } catch (e: Exception) {
            // The PUT's outcome is only a hint; the probe below is the decision. A
            // dropped response is exactly the case the durable marker exists for.
            platformLogWarn(LOG_TAG, "rotateReadCap PUT threw: ${e::class.simpleName}")
        }
        return reconcileLocked(contactId, direction)
    }

    /** [reconcileReadCapRotation]'s body; the rotation lock is already held. */
    private fun reconcileLocked(contactId: String, direction: String): CapRotationOutcome {
        val pendKey = capPendingKey(contactId, direction)
        val pending = try { databaseManager.getMeta(pendKey) } catch (_: Exception) { null }
        if (pending.isNullOrEmpty()) return CapRotationOutcome.NOTHING_TO_DO
        val rec = try {
            databaseManager.getInboxIdForContact(contactId, direction)
        } catch (_: Exception) { null }
        if (rec == null || !isValidInboxId(rec.inboxId)) {
            // No usable row to attach a cap to (the contact was deleted mid-rotation —
            // deleteContact purges the marker with it). Change NOTHING; never recreate
            // a capability-bearing row here.
            return CapRotationOutcome.UNKNOWN
        }
        // Probe with the CANDIDATE. `/peek` and never a bare GET: `GET /inbox/{id}`
        // DRAINS the inbox, so probing with it would silently destroy every queued
        // message. A pending that fails header validation can NEVER be probed or used
        // (it can only come from at-rest corruption of a value validated before it was
        // written) — treat it exactly like a 404 below, so it can still be retired
        // against a proven-alive current cap instead of wedging every future rotation.
        val candidateUsable = capValidForHeader(pending)
        val newProbe = if (candidateUsable) peekProbeCode(rec.inboxId, pending) else null
        if (newProbe != null && newProbe in 200..299) {
            // Live under the candidate → the relay DID rotate. Commit it, but re-read
            // the row LIVE first: a delete during the probe round-trip must not be
            // resurrected by this write (the non-resurrection rule). The re-read
            // and the write are ONE vault transaction (the same shape as the announce
            // path): deleteContact runs inside its own transaction on both
            // platforms, so a delete landing BETWEEN a bare re-read and the insert
            // would otherwise still re-create an inbox row bearing a live owner
            // capability for the just-deleted contact.
            try {
                inTxWithLiveInboxRow(contactId, direction, rec.inboxId) { live ->
                    databaseManager.insertInboxId(live.copy(cap = pending))
                }
            } catch (_: InboxRowGoneException) {
                platformLogWarn(LOG_TAG, "rotateReadCap: inbox row gone/replaced mid-reconcile — not resurrecting")
                return CapRotationOutcome.UNKNOWN
            } catch (e: Exception) {
                // Keep BOTH: the relay holds `pending`, the record still holds the old
                // cap, and the marker survives — the next reconcile commits it.
                platformLogError(LOG_TAG, "rotateReadCap: cap persist failed — keeping pending: ${e::class.simpleName}")
                return CapRotationOutcome.UNKNOWN
            }
            try {
                databaseManager.deleteMeta(pendKey)
            } catch (e: Exception) {
                // Harmless: the marker now EQUALS the record's cap, so the next
                // reconcile probes it, gets 200, re-commits the same value and retries
                // this delete. Idempotent by construction.
                platformLogWarn(LOG_TAG, "rotateReadCap: pending marker delete failed: ${e::class.simpleName}")
            }
            onRotationCommitted(rec.inboxId, pending)
            platformLog(LOG_TAG, "rotated read cap ($direction)")
            return CapRotationOutcome.ROTATED
        }
        if (newProbe == 404 || !candidateUsable) {
            // The candidate does not authenticate. Dropping the marker is only safe if
            // the cap we STILL hold is proven alive — and that cap must be re-read LIVE
            // at this moment, never a value captured by an earlier rotate call.
            val live = try {
                databaseManager.getInboxIdForContact(contactId, direction)
            } catch (_: Exception) { null }
            val liveCap = live?.cap
            if (live != null && !liveCap.isNullOrEmpty() &&
                capValidForHeader(liveCap) && isValidInboxId(live.inboxId)
            ) {
                val oldProbe = peekProbeCode(live.inboxId, liveCap)
                if (oldProbe != null && oldProbe in 200..299) {
                    try {
                        databaseManager.deleteMeta(pendKey)
                    } catch (e: Exception) {
                        platformLogWarn(LOG_TAG, "rotateReadCap: stale marker delete failed: ${e::class.simpleName}")
                        return CapRotationOutcome.UNKNOWN
                    }
                    platformLog(LOG_TAG, "rotateReadCap: rotation never landed — kept the current cap")
                    return CapRotationOutcome.NOT_APPLIED
                }
            }
        }
        // 429 / transport failure / both 404 → we cannot tell. Keep BOTH caps and
        // change nothing; the next poll cycle reconciles again.
        return CapRotationOutcome.UNKNOWN
    }

    /** HTTP code from a NON-DESTRUCTIVE `/peek` with [cap], or null if it threw. */
    private fun peekProbeCode(inboxId: String, cap: String): Int? = try {
        httpClient.get(validatedInboxUrl(inboxId, "/peek"), headers = mapOf(READ_CAP_HEADER to cap)).code
    } catch (e: Exception) {
        platformLogWarn(LOG_TAG, "cap probe threw: ${e::class.simpleName}")
        null
    }

    /**
     * Push eviction. Rotating the read cap does NOT invalidate a push token already
     * registered on that inbox, so an attacker's token would keep receiving wake
     * pushes (a live metadata channel) after the rotation. DELETE the registration
     * with the cap that JUST answered 200 — proven current at this moment, never a
     * pre-rotation snapshot — and record the inbox so the platform's existing
     * re-sync re-registers OUR token on its next cycle.
     */
    private fun onRotationCommitted(inboxId: String, committedCap: String) {
        try {
            PushRegistration.unregister(httpClient, relayBaseUrl, inboxId, committedCap)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "push eviction after rotation failed: ${e::class.simpleName}")
        }
        rotatedPushLock.withLock { rotatedPushInboxIds.add(inboxId) }
    }

    // -----------------------------------------------------------------------
    // "Move to new device" transport primitives (docs/device-move.md, D5).
    //
    // A move uploads a sealed, chunked snapshot of the vault to ONE dedicated
    // relay inbox that belongs to NO CONTACT, and the new phone drains it once.
    // Everything below is a THIN wrapper over relay verbs this class already
    // speaks — same [validatedInboxUrl], same [capValidForHeader] / [isValidInboxId]
    // CRLF guard, same [sendHeaders], same [postWithTransientRetry] discipline —
    // with the per-contact bookkeeping deliberately ABSENT: no counter bump, no
    // 404-streak / re-pair flagging ([noteRelay404]), no inbox lease re-stamp
    // ([noteInboxProvenLive]), no ratchet routing and no envelope parsing. There
    // is no contact to book any of it against, and a transfer inbox has no vault
    // row for those side effects to touch.
    //
    // NO PROTOCOL CHANGE: no new endpoint, no new header, no new wire field. The
    // chunk BODY is opaque here — [MigrationSeal] emits fixed-size sealed chunks
    // ([MoveConstants.CHUNK_PLAINTEXT_BYTES]) that already carry their own
    // padding, so this layer must NOT pad a second time (a second pass would push
    // the blob into the 128 KiB bucket and past the relay's 64 KiB ceiling).
    //
    // The RESULT CARRIES THE HTTP CODE, unlike [peekOnce] / [pollChannel] which
    // collapse every failure into "empty". That distinction is the whole reason
    // these exist: the move state machine must tell a genuine 404 (the transfer
    // inbox is gone — drained by the new phone, or TTL-expired) from "we could
    // not reach the relay", because the first is evidence and the second is not.
    //
    // NONE of them is subject to the freeze gate above, and that is the point:
    // `mig_frozen` is written BEFORE the mint + upload, so gating these would make
    // the export impossible. They are safe to leave open because a transfer inbox
    // belongs to no contact — no counter, no epoch, no ratchet chain, nothing the
    // new phone inherits. The same exemption covers the two EXISTING primitives the
    // transport reuses ([mintInbox] for the transfer inbox — note the PAIRING mint
    // [mintInboxPair] IS gated — and [deleteInbox] for destroying it) and
    // [rotateOwnedInboxReadCap], which is the NEW phone's post-import Securing step
    // and never runs on a frozen vault (the control sweep reaches it only through
    // the session layer's already-frozen-gated provider).
    //
    // All of them are `internal`; the [MoveTransport] implementation on top is
    // [RelayMoveTransport] (RelayMoveTransport.kt).
    // -----------------------------------------------------------------------

    /**
     * One relay answer for a move-transport call. [code] is the HTTP status, or
     * `-1` when the request threw / never got a response / was refused locally
     * before any I/O. [pending] is the `/peek` count when readable; [blobs] the
     * decoded bodies of a drain.
     */
    internal class MoveRelayResult(
        val code: Int,
        val pending: Int? = null,
        val blobs: List<ByteArray> = emptyList(),
    )

    /**
     * `POST /inbox/{id}?ttl=…` with `X-No-Push: 1` — one sealed migration chunk
     * into the transfer inbox, under the write cap the mint returned.
     *
     * Push is suppressed unconditionally: a transfer inbox has no registered
     * token (it was minted seconds ago and never handed to [PushRegistration]),
     * and the header keeps it that way even if a future relay changes defaults.
     *
     * Returns the HTTP code, or -1 when the POST never got a response. Uses
     * [postWithTransientRetry] like every other send, so a dropped Tor
     * round-trip retries the SAME bytes rather than failing the whole export.
     * That can leave a BYTE-IDENTICAL duplicate blob in the inbox when the relay
     * stored a copy whose response was lost — harmless by construction: the
     * importer de-duplicates identical blobs before unsealing (two distinct
     * chunks can never be byte-identical; each carries its own index in the AAD
     * and its own random nonce).
     */
    internal fun postMoveChunk(
        inboxId: String,
        writeCap: String,
        chunk: ByteArray,
        ttlSeconds: Long,
    ): Int {
        if (!isValidInboxId(inboxId) || !capValidForHeader(writeCap)) {
            platformLogWarn(LOG_TAG, "move upload: malformed inbox/cap — refused")
            return -1
        }
        // Refuse locally what the relay would refuse anyway (`blob.size >
        // maxBlobBytes` ⇒ 413), so an oversize chunk fails BEFORE half an export
        // is on the wire. Note the relay's comparison is strictly greater-than,
        // so a chunk of exactly [MOVE_MAX_BLOB_BYTES] is accepted.
        if (chunk.isEmpty() || chunk.size > MOVE_MAX_BLOB_BYTES) {
            platformLogWarn(LOG_TAG, "move upload: chunk size ${chunk.size} out of range — refused")
            return -1
        }
        val url = validatedInboxUrl(inboxId, ttlSeconds = ttlSeconds)
        val result = postWithTransientRetry(
            url, chunk, sendHeaders(writeCap, noPush = true), "move",
        )
        return result?.code ?: -1
    }

    /**
     * `GET /inbox/{id}/peek` on the transfer inbox — NON-destructive, so the old
     * phone can ask "has the new phone drained it yet?" without destroying the
     * bundle it is asking about. Same request [peekOnce] makes; the difference is
     * that the code comes back (see the section header).
     */
    internal fun peekMoveInbox(inboxId: String, readCap: String): MoveRelayResult {
        if (!isValidInboxId(inboxId) || !capValidForHeader(readCap)) {
            platformLogWarn(LOG_TAG, "move peek: malformed inbox/cap — refused")
            return MoveRelayResult(-1)
        }
        val result = try {
            httpClient.get(validatedInboxUrl(inboxId, "/peek"), headers = mapOf(READ_CAP_HEADER to readCap))
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "move peek threw: ${e::class.simpleName}")
            return MoveRelayResult(-1)
        }
        if (!result.isSuccess || result.body == null) return MoveRelayResult(result.code)
        // Depth-1, stack-safe parse of a raw relay response — never a regex (the
        // Kotlin/Native rule every other relay-response parse in this file follows).
        // Guarded like the other relay-body parses; a refusal reads as "the
        // relay answered, depth unknown", which is what a missing field already meant.
        return MoveRelayResult(result.code, parseRelayJsonOrNull(result.body)?.get("pending")?.text?.toIntOrNull())
    }

    /**
     * `GET /inbox/{id}` on the transfer inbox — the DESTRUCTIVE drain, returning
     * the raw blobs with NO envelope parsing, NO decryption and NO counter/epoch
     * checks: a migration chunk is not a message envelope, it is sealed by
     * [MigrationSeal] and is opened one layer up.
     *
     * Bounded like every other relay array parse: at most [MoveConstants.MAX_CHUNKS]
     * blobs are decoded (the relay itself caps an inbox at 200), and a single
     * undecodable base64 entry is skipped rather than aborting the drain — a
     * missing chunk surfaces as an unseal failure, which is the honest outcome.
     */
    internal fun drainMoveInbox(inboxId: String, readCap: String): MoveRelayResult {
        if (!isValidInboxId(inboxId) || !capValidForHeader(readCap)) {
            platformLogWarn(LOG_TAG, "move drain: malformed inbox/cap — refused")
            return MoveRelayResult(-1)
        }
        val result = try {
            httpClient.get(validatedInboxUrl(inboxId), headers = mapOf(READ_CAP_HEADER to readCap))
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "move drain threw: ${e::class.simpleName}")
            return MoveRelayResult(-1)
        }
        if (!result.isSuccess || result.body == null) return MoveRelayResult(result.code)
        val encoded = try {
            parseJsonStringArray(result.body, "blobs")
        } catch (_: Exception) {
            platformLogWarn(LOG_TAG, "move drain: malformed body")
            return MoveRelayResult(result.code)
        }
        if (encoded.size > MoveConstants.MAX_CHUNKS) {
            platformLogWarn(
                LOG_TAG,
                "move drain: ${encoded.size} blobs exceeds cap ${MoveConstants.MAX_CHUNKS} — processing the first ${MoveConstants.MAX_CHUNKS}",
            )
        }
        val blobs = encoded.take(MoveConstants.MAX_CHUNKS).mapNotNull {
            try {
                decodeBase64(it)
            } catch (_: Exception) {
                platformLogWarn(LOG_TAG, "move drain: skipping malformed base64 blob")
                null
            }
        }
        return MoveRelayResult(result.code, blobs = blobs)
    }

    /**
     * Rotates the READ (owner) capability of an inbox THIS device owns, addressed
     * by inbox id rather than by (contact, direction) — what the new phone's
     * post-import "Securing" step needs (docs/device-move.md D4), where the caller
     * holds imported inbox ROWS and not a contact walk.
     *
     * It deliberately delegates to the crash-safe [rotateReadCap] path rather
     * than issuing a bare `PUT /inbox/{id}/read-capability`: the durable
     * `cap-pend/…` marker + `/peek` reconcile is what guarantees the union
     * {record cap, pending marker} always contains whatever cap the relay holds.
     * A raw PUT whose response is lost would leave the relay holding a cap this
     * device never stored — the inbox unreachable, that contact needing a re-pair.
     * Rotating during a move must never be able to do that.
     *
     * Refuses (returns null, changes nothing) unless ALL of:
     *  - the id names a row in this vault whose direction is an OWNED read
     *    direction ([OWNED_READ_DIRECTIONS]) — never an outbound row, whose `cap`
     *    is the PEER's write cap;
     *  - [expectedReadCap] equals that row's stored cap, so a caller working from
     *    a stale snapshot cannot rotate with a cap the vault has since replaced;
     *  - the row is the OPERATIONAL one for its (contact, direction)
     *    ([selectOperationalInbox]); a superseded row (an older inbox the peer
     *    announced away from) is skipped, because the rotation commit only ever writes
     *    onto the operational row and would refuse the write anyway.
     *
     * Returns the newly committed read cap on a proven rotation, else null. Null
     * is never fatal to the caller: the pending-rotation retry re-tries it later.
     */
    internal fun rotateOwnedInboxReadCap(inboxId: String, expectedReadCap: String): String? {
        val rec = try {
            databaseManager.getInboxId(inboxId)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "move rotate: inbox read failed: ${e::class.simpleName}")
            null
        } ?: return null
        if (rec.direction !in OWNED_READ_DIRECTIONS) {
            platformLogWarn(LOG_TAG, "move rotate: ${rec.direction} is not an owned read direction — refused")
            return null
        }
        if (rec.cap.isNullOrEmpty() || rec.cap != expectedReadCap) {
            platformLogWarn(LOG_TAG, "move rotate: stored cap does not match the caller's — refused")
            return null
        }
        val operational = try {
            databaseManager.getInboxIdForContact(rec.contactId, rec.direction)
        } catch (_: Exception) { null }
        if (operational == null || operational.inboxId != rec.inboxId) {
            platformLogWarn(LOG_TAG, "move rotate: superseded inbox row — skipped")
            return null
        }
        val outcome = rotateReadCap(rec.contactId, rec.direction)
        if (outcome != CapRotationOutcome.ROTATED) {
            platformLogWarn(LOG_TAG, "move rotate: outcome=$outcome")
            return null
        }
        return try {
            databaseManager.getInboxId(inboxId)?.cap
        } catch (_: Exception) { null }
    }

    // -----------------------------------------------------------------------
    // Envelope helpers — the static envelope's app-layer anti-replay (counter +
    // epoch) riding on top of the capability transport
    // -----------------------------------------------------------------------

    // Thin wrappers kept for existing call sites/tests; the implementations
    // are top-level so GroupManager can build control bodies with the exact
    // same escaping rules.
    internal fun jsonEscape(s: String): String = jsonEscapeString(s)

    /** What a receive path surfaces for an envelope that passed all its checks. The
     *  defaults are [ReceivedMessage]'s own (control items carry no counter, no gap
     *  and no UI id). The text is display-capped here, once, for every path. */
    private fun Envelope.toReceived(
        counter: Long = 0, sequenceGap: Boolean = false, dedupeId: String = "", blobKey: String = "",
    ): ReceivedMessage =
        ReceivedMessage(
            text = capMessageForDisplay(text), timestamp = timestamp, counter = counter,
            sequenceGap = sequenceGap, groupId = groupId, membershipHash = membershipHash,
            controlKind = controlKind, controlBody = controlBody, dedupeId = dedupeId,
            blobKey = blobKey,
        )

    internal class Envelope(
        val epoch: String?,
        val counter: Long?,
        val timestamp: Long,
        val text: String,
        val groupId: String? = null,
        val membershipHash: String? = null,
        val controlKind: String? = null,
        val controlBody: String? = null,
        /** Channel-binding tag ("m"/"c"/"g"), null on legacy senders. */
        val channel: String? = null,
        /** The destination inbox id the sender POSTed to, sealed INSIDE
         *  the AEAD. On receive it must equal the inbox we polled, else the relay
         *  cross-spliced the blob between this pairing's inboxes (e.g. reflected our
         *  own outbound blob onto our inbound inbox). Null on legacy/pre-binding
         *  senders — enforcement is gated on [inboxBoundSeenKey], mirroring "ch". */
        val destInbox: String? = null,
    )

    /**
     * Parses the JSON envelope `{"e":"<epoch>","c":<n>,"t":<ms>,"m":"<text>"}`
     * plus the optional group fields `"g"` (groupId), `"h"` (membership hash),
     * `"k"`/`"b"` (control kind + escaped-JSON-string body), and the bindings /
     * `"ch"` (channel tag) and `"di"` (destination inbox). The `"cr"`/`"crw"` adverts a
     * sender still writes are not read.
     * Returns null for anything that is not a brace-delimited envelope (a
     * legacy plaintext message) — the caller drops those (hard
     * policy). [Envelope.epoch]/[Envelope.counter] are null if the field is
     * absent (an old timestamp-only envelope), which the caller also drops.
     */
    internal fun parseEnvelope(raw: String): Envelope? {
        if (!raw.startsWith("{")) return null
        // Refuse an over-long body outright. This is BELT — the scanner
        // enforces the identical bound as its own first statement (and returns the
        // same empty map), and the `obj.isEmpty()` hard-drop below already turns
        // that into a null. It is kept explicit anyway so this hard-drop does not
        // depend on either of those two staying as they are: the empty-map branch
        // is exactly the one that used to mean "legacy plaintext blob, surface the
        // raw JSON as the bubble text". No legitimate envelope is affected —
        // padMessage refuses anything over MAX_PADDED_PAYLOAD_BYTES (131 068 B),
        // and a String's char count never exceeds its UTF-8 byte count, so the real
        // ceiling is 8x below this bound.
        if (raw.length > MAX_PARSE_OBJECT_CHARS) return null
        return try {
            // Depth-1 parse: only TOP-LEVEL keys are read. A sender (a malicious
            // paired peer crafts its own plaintext) therefore cannot smuggle a
            // "c"/"t"/"e" token inside a string value or nested object to be
            // mistaken for the real field — closes the positional-first
            // poisoning of the counter/timestamp.
            val obj = parseTopLevelJson(raw)
            // Second gate: raw starts with "{" (checked above) yet yielded
            // no keys — either malformed JSON or a body the scanner refused for
            // exceeding MAX_PARSE_OBJECT_KEYS. Neither is a message; falling
            // through would echo the raw JSON as the bubble text. Hard-drop.
            if (obj.isEmpty()) return null
            fun str(key: String) = obj[key]?.takeIf { it.isString }?.text
            fun long(key: String) = obj[key]?.takeIf { !it.isString }?.text?.toLongOrNull()
            val e = str("e")
            val c = long("c")
            val t = long("t") ?: 0L
            // A blob that parsed as a JSON envelope yet carries no "m" must NOT
            // have its whole JSON (inbox ids/caps, control/routing fields)
            // surfaced as a chat bubble — default to empty instead of echoing
            // raw. (The empty-map case is hard-dropped above.)
            val m = str("m") ?: ""
            Envelope(
                epoch = e, counter = c, timestamp = t, text = m,
                groupId = str("g"), membershipHash = str("h"),
                controlKind = str("k"), controlBody = str("b"),
                channel = str("ch"),
                destInbox = str("di"),
            )
        } catch (_: Exception) {
            null
        }
    }

    internal fun jsonUnescape(s: String): String = jsonUnescapeString(s)

    /**
     * Short, deterministic tag identifying the current shared-secret epoch.
     * Both peers derive it from the same secret, so a re-pair (new secret)
     * yields a new epoch on both sides and the counter space resets cleanly
     * without the receiver false-rejecting fresh low counters. It lives
     * inside the GCM ciphertext, so it leaks nothing to the relay.
     */
    private fun messageEpoch(sharedSecret: ByteArray): String =
        bytesToHex(sha256(sharedSecret + "msg-epoch".encodeToByteArray()).copyOfRange(0, 6))

    companion object {
        /**
         * Session end for the PROCESS-wide receive state no single instance owns:
         * the [ReceiveSession] epoch and the uncommitted-legacy
         * registry (each part: contact id, inbox id, read capability, lease token).
         * [scrubInMemory] clears both too, but only for a manager that still exists —
         * Android drops it WITHOUT a scrub when Tor goes Failed/Idle, and the lock / wipe that follows then has no
         * manager to scrub. Both platforms call this UNCONDITIONALLY at lock and at
         * wipe (Android `RunViewModel.lockSession` / `performEmergencyWipe`, iOS
         * `IosAppController.endSessionRam`), the way they end the send session.
         * Same effect on the registry as [scrubInMemory]: every part is marked settled
         * and discarded, so a late commit from a stale screen writes nothing. RAM
         * only, no I/O, never throws.
         */
        fun endProcessReceiveSession() {
            try { ReceiveSession.end() } catch (_: Exception) {}
            // The unread-dot read stamps and the back-to-list wake die with the session too.
            try { ReadStamps.clear() } catch (_: Exception) {}
            try { UnreadSweepWake.clear() } catch (_: Exception) {}
        }

        // Relay reachability probe: fresh onion streams can miss rendezvous under
        // concurrent load, so try twice before reporting the relay unreachable.
        internal const val RELAY_HEALTH_ATTEMPTS    = 2

        /**
         * STEADY-STATE per-attempt transport budget for the health probe —
         * deliberately NOT the [DEFAULT_RELAY_HTTP_TIMEOUT_SECONDS] (60 s) that
         * message traffic uses.
         *
         * The probe is a cheap GET whose only job is "did a round-trip to the onion
         * complete?". Inheriting the 60 s message budget made a COLD Tor session
         * spend 2 × 60 s per cycle: Tor logs `Bootstrapped 100%` and publishes a
         * SOCKS port after building *a* circuit, but the hidden-service descriptor
         * fetch + rendezvous with the relay's onion has not happened yet, so the
         * first probes legitimately fail — and each one blocked the full minute.
         * The jittered 8–12 s cadence collapsed to one probe PAIR per ~2 minutes,
         * the 3-miss hysteresis could never clear, and the user sat on "Connecting
         * to the relay…" for many minutes while the app made almost no attempts.
         *
         * Each attempt opens a FRESH stream that Tor may attach to a different
         * circuit, so failing fast and re-probing is exactly how this recovers —
         * a short budget makes the loop rotate streams instead of blocking.
         *
         * Sibling of [WARM_PROBE_TIMEOUT_SECONDS] (12 s, the mint warm-gate's GET
         * against this same endpoint): same request, same
         * rationale. A touch shorter here because this probe REPEATS on an 8–12 s
         * loop, so one false miss costs a single hysteresis tick and self-corrects,
         * whereas the mint gate is a one-shot decision in front of a PoW grind.
         *
         * STEADY STATE ONLY — see [relayProbeTimeoutSeconds]. Applying this budget
         * from the very first probe overshot: a COLD Tor's first descriptor fetch +
         * rendezvous routinely needs longer than 10 s, and every attempt opens a
         * FRESH stream with no carry-over, so NO attempt could ever accumulate
         * enough time to finish the first rendezvous and the app could sit
         * unreachable indefinitely after a cold start. The cold budget is
         * [HEALTH_HTTP_TIMEOUT_SECONDS].
         */
        internal const val RELAY_HEALTH_TIMEOUT_SECONDS = 10

        /**
         * Transport budget for EVERY reachability GET issued while this transport
         * has never completed an onion round-trip ([hasCompletedRelayRoundTrip] ==
         * false) — a cold start, or a freshly (re)wired transport after a Tor
         * restart. THE REACHABILITY GET AND NOTHING ELSE: sends, polls, peeks and
         * cap rotations keep [DEFAULT_RELAY_HTTP_TIMEOUT_SECONDS] (60 s), the mint
         * handshake keeps [MINT_HTTP_TIMEOUT_SECONDS] (25 s), a cold send keeps
         * [SEND_COLD_TIMEOUT_SECONDS] (30 s).
         *
         * Tor reaches `Bootstrapped 100%` in ~7 s; the FIRST GET to the .onion then
         * still has to do the whole rendezvous (descriptor fetch, intro circuit,
         * rendezvous circuit). When one introduction point is dead that attempt
         * simply hangs, and the budget it was given IS the cost of discovering it:
         * at the inherited 60 s an App Store reviewer sat on "Connecting to
         * Relay… 95%" past the minute mark and rejected the build.
         *
         * Two opposing failure directions bracket this number:
         *  - too LONG and one dead introduction point owns the screen for its whole
         *    budget before anything rotates onto a fresh stream;
         *  - too SHORT and NO attempt can ever complete — each attempt opens a
         *    FRESH stream and carries no progress over, so a budget under the real
         *    cold-rendezvous cost (empirically > 10 s, commit b309a44) means a cold
         *    start never finishes at all.
         *
         * 20 s clears that floor with headroom, and is paired with the IMMEDIATE
         * retry ([relayHealthDelayMs]): a failed cold cycle no longer falls into the
         * 8–12 s steady-state sleep, so the cold schedule is attempt → attempt →
         * ~1–2 s → … i.e. ~3 fresh streams per minute instead of 2 per ~52 s.
         * Tor keeps whatever descriptor work an abandoned attempt completed, so the
         * attempts after the first usually resolve far inside the budget.
         *
         * Deliberately NO LONGER pinned to [SEND_COLD_TIMEOUT_SECONDS] (30 s) even
         * though both cover the same rendezvous: a cold SEND is a one-shot the user
         * is waiting on, bounded by [SEND_TRANSIENT_BUDGET_MS] (90 s) and worth only
         * three rotations, so it cannot afford to spend one on a budget that is too
         * tight. The probe is a LOOP that re-fires ~every 2 s until it succeeds, so
         * a single missed attempt costs it almost nothing. Never lower this below
         * [WARM_PROBE_TIMEOUT_SECONDS] — that is the floor below which a GET against
         * this endpoint is not worth making.
         */
        internal const val HEALTH_HTTP_TIMEOUT_SECONDS = 20

        /**
         * Per-attempt transport budget for [isRelayReachable]. Pure so it can be
         * unit-tested without a transport.
         *
         * @param roundTripCompleted [hasCompletedRelayRoundTrip] — has ANY relay
         *   request on this transport ever gotten a real HTTP response?
         */
        internal fun relayProbeTimeoutSeconds(roundTripCompleted: Boolean): Int =
            if (roundTripCompleted) RELAY_HEALTH_TIMEOUT_SECONDS else HEALTH_HTTP_TIMEOUT_SECONDS

        /**
         * Health-loop cadence, decided in commonMain by [relayHealthDelayMs] so both
         * platform loops (Android `RunViewModel.startRelayCheck`, iOS
         * `AppState.startRelayCheck`) schedule identically.
         *
         * STEADY STATE = the long-standing jittered 8–12 s heartbeat (a fixed
         * period would be a traffic-analysis beacon for the relay / guard node).
         *
         * COLD = until the FIRST completed round-trip on this transport, a failed
         * probe cycle is retried after only [RELAY_HEALTH_FAST_RETRY_BASE_MS] +
         * jitter (1–2 s) instead of sleeping the full heartbeat. The whole cold-start
         * cost is "how many fresh streams can we try", and an 8–12 s sleep between
         * cycles bought nothing: the probe already failed, Tor is not going to fix a
         * dead introduction point while we idle.
         *
         * [RELAY_HEALTH_FAST_RETRY_MAX] bounds the burst. A transport that fails
         * INSTANTLY (SOCKS refused, mock relay down in an emulator build) would
         * otherwise spin this loop at ~1 request/s forever, flooding the 2000-entry
         * LogBuffer that the diagnostics live in and burning battery for nothing. 12
         * cycles is ≥ 4 minutes of fast retrying when the attempts actually cost
         * their budget (the real cold-start case, which succeeds in the first few),
         * and ~18 s of burst in the instant-failure case before falling back to the
         * 8–12 s heartbeat — which still recovers, just at the old pace. A genuine
         * (re)connect mints a NEW MessageManager on both platforms, so the window
         * re-arms exactly when "after a (re)connect" says it should.
         */
        internal const val RELAY_HEALTH_BASE_MS = 8_000L
        internal const val RELAY_HEALTH_JITTER_MS = 4_000
        internal const val RELAY_HEALTH_FAST_RETRY_BASE_MS = 1_000L
        internal const val RELAY_HEALTH_FAST_RETRY_JITTER_MS = 1_000
        internal const val RELAY_HEALTH_FAST_RETRY_MAX = 12

        /** @see RELAY_HEALTH_FAST_RETRY_MAX. Pure: unit-tested without a transport. */
        internal fun useFastRelayHealthRetry(roundTripCompleted: Boolean, fastRetriesUsed: Int): Boolean =
            !roundTripCompleted && fastRetriesUsed < RELAY_HEALTH_FAST_RETRY_MAX

        /** Pure half of [relayHealthDelayMs]; [jitterRoll] is the drawn jitter (ms). */
        internal fun relayHealthDelayMsFor(fast: Boolean, jitterRoll: Int): Long =
            if (fast) RELAY_HEALTH_FAST_RETRY_BASE_MS + jitterRoll
            else RELAY_HEALTH_BASE_MS + jitterRoll

        // -------------------------------------------------------------------
        // COLD-TRANSPORT NEWNYM RUNG. Decided HERE so both platform ladders decide identically:
        // Android RunViewModel.maybeFireEarlyNewnym, iOS AppState.maybeFireEarlyNewnym
        // (through IosAppController.earlyNewnymDue).
        //
        // THE PHASE THIS TARGETS — INTRODUCTION, not bootstrap and not circuit
        // build. The measured signature of the remaining tail is: HS descriptor
        // received in ~5 s, intro (or rendezvous) circuit built in 5–15 s, then
        // an introduction point that never completes. Recovery came either when
        // Tor abandoned that intro point ITSELF, 60–75 s later, or from a
        // `SIGNAL NEWNYM` — which purges the client's HS state (descriptor,
        // intro/rendezvous circuits) and completed in < 5 s where it was
        // observed. Everything in between is 20 s probes burning fresh STREAMS
        // against the same wedged circuit: rotating a stream rotates neither the
        // circuit nor the descriptor, which is why the probe loop alone cannot
        // recover this class.
        //
        // NEWNYM leaves the entry guards alone (never touch guards) and is
        // stock Tor "New Identity" — no new vocabulary, no new wire text; the
        // existing ConnectionLog.Code.NEWNYM covers it.
        // -------------------------------------------------------------------

        /**
         * Consecutive FULL-BUDGET probe timeouts required before the cold rung
         * may fire. Two, because a cold cycle is [RELAY_HEALTH_ATTEMPTS] = 2
         * attempts, and one lone timeout is also what a slow-but-alive
         * rendezvous looks like — the second one is the evidence that the
         * attempts are not making progress on a FRESH stream each time.
         *
         * Only a timeout that consumed (almost) its whole budget counts (see
         * [isFullBudgetProbeTimeout]). A probe that fails FAST is a broken
         * transport (SOCKS refused, no route), which NEWNYM cannot fix, so it
         * breaks the run instead of advancing it.
         */
        internal const val EARLY_NEWNYM_MIN_TIMEOUTS = 2

        /**
         * Earliest the cold rung may fire, in ms from the CONNECT ANCHOR (the
         * post-unlock anchor `secs` is measured from — Android
         * `RunViewModel.connectStartElapsedMs`, iOS `AppState.connectStartUptime`).
         *
         * Why 35 s and not sooner: the descriptor lands in ~5 s and a healthy
         * intro+rendezvous completes within ~30 s of it, so before ~35 s a
         * NEWNYM would throw away work that was about to succeed and would
         * re-pay the descriptor fetch for nothing. Why not later: past ~45 s the
         * intro point is wedged and the only two outcomes left are Tor's own
         * 60–75 s abandon or this rung — waiting longer just hands the user the
         * expensive path. Paired with [EARLY_NEWNYM_MIN_TIMEOUTS], the first
         * fire lands at ~40 s (two 20 s cold attempts).
         */
        internal const val EARLY_NEWNYM_FIRST_MS = 35_000L

        /**
         * Earliest the SECOND (and last) cold-rung fire may happen, same anchor.
         * ~80 s leaves the first NEWNYM a full cold cycle plus change (2 × 20 s
         * attempts + the 1–2 s fast retry) to prove itself before another one is
         * spent, and still lands well before the heavy rungs — Android's
         * `RELAY_SELF_HEAL_RESTART_MS` (100 s) Tor restart, iOS's stalled UI.
         */
        internal const val EARLY_NEWNYM_SECOND_MS = 80_000L

        /**
         * Hard cap of NEWNYMs per SESSION (not per transport), counted across the
         * cold rung and the warm-up rotation together: two.
         * More would be introduction-point hammering — each NEWNYM makes the
         * client re-fetch the descriptor and re-introduce, and a service that is
         * genuinely unreachable does not become reachable by being asked faster.
         * Two fires cover "this intro point is dead" and "so was the next one";
         * after that the existing heavier rungs own the problem.
         *
         * PUBLIC (unlike its siblings) because both platform ladders render it
         * in the shared connection-log phrase `(NEWNYM n/max)`, and androidApp is
         * a different Gradle module that cannot see `internal`.
         */
        const val EARLY_NEWNYM_MAX_FIRES = 2

        /**
         * Slack allowed when classifying a failed probe as a FULL-BUDGET
         * timeout: the transport returns a few ms before the deadline it was
         * given. Same 250 ms the PROBE_TIMEOUT connection-log line has always
         * used — this only names it.
         */
        internal const val PROBE_TIMEOUT_SLACK_MS = 250L

        /**
         * Did a failed probe consume (almost) its whole budget? Pure so the
         * PROBE_TIMEOUT classification — which is what feeds the cold rung's
         * counter — is unit-testable without a clock.
         */
        internal fun isFullBudgetProbeTimeout(elapsedMs: Long, timeoutSeconds: Int): Boolean =
            elapsedMs >= timeoutSeconds * 1_000L - PROBE_TIMEOUT_SLACK_MS

        /**
         * THE cold-transport NEWNYM decision, shared by both platforms.
         *
         * @param coldTransport `!hasCompletedRelayRoundTrip()` — true only while
         *   NO relay round trip has completed this session. Once the relay has
         *   answered once, this rung is done forever: a later stall belongs to
         *   the budgeted WARM rung ([shouldFireWarmNewnym], its exact complement)
         *   and the heavier ladders behind it.
         * @param consecutiveFullBudgetTimeouts see [EARLY_NEWNYM_MIN_TIMEOUTS].
         * @param msSinceConnectAnchor ms since the connect anchor. The rung NEVER
         *   moves that anchor: `secs` must keep measuring launch → first answer,
         *   so a self-heal inside the wait stays inside the number it improves.
         * @param newnymsFiredThisSession the SHARED per-session NEWNYM count
         *   (this rung + the warm-up rotation) — what the CAP
         *   [EARLY_NEWNYM_MAX_FIRES] is checked against.
         * @param coldRungFiresThisSession how many times THIS (cold) rung itself
         *   has fired this session — what picks the FLOOR (35 s for its first
         *   fire, 80 s for its second). Separate from the cap since 2026-10-09:
         *   a warm-up rotation used to count as "the first fire", so the cold
         *   rung's only remaining fire waited for the 80 s floor and the session
         *   had no NEWNYM rung between the warm-up's ~25 s and 80 s (device
         *   runs on 2026-10-08: Android cycle 5, A20e cycle 4). The warm-up NEWNYM
         *   still resets the evidence run ([noteEarlyNewnymFired]), so the cold
         *   fire after it still needs two FRESH full-budget timeouts. Defaults to
         *   [newnymsFiredThisSession] (the old single-counter behaviour).
         */
        internal fun shouldFireEarlyNewnym(
            coldTransport: Boolean,
            consecutiveFullBudgetTimeouts: Int,
            msSinceConnectAnchor: Long,
            newnymsFiredThisSession: Int,
            coldRungFiresThisSession: Int = newnymsFiredThisSession,
        ): Boolean {
            if (!coldTransport) return false
            if (newnymsFiredThisSession < 0 || newnymsFiredThisSession >= EARLY_NEWNYM_MAX_FIRES) return false
            // A corrupt cold-rung counter fails CLOSED like the shared one.
            if (coldRungFiresThisSession < 0 || coldRungFiresThisSession > newnymsFiredThisSession) return false
            if (consecutiveFullBudgetTimeouts < EARLY_NEWNYM_MIN_TIMEOUTS) return false
            // A negative elapsed cannot happen on either platform's monotonic
            // clock; fail CLOSED if one ever appears.
            val floorMs = if (coldRungFiresThisSession == 0) EARLY_NEWNYM_FIRST_MS else EARLY_NEWNYM_SECOND_MS
            return msSinceConnectAnchor >= floorMs
        }

        /**
         * THE WARM-UP ROTATION GATE, shared by both platforms (Android
         * `RunViewModel.fireWarmupNewnym`, iOS `AppState.rotateAndRetryWarmup`
         * via `IosAppController.warmupNewnymAllowed`). Asked only AFTER
         * [RelayWarmup.shouldRotateAndRetry] said the warm-up burned its whole
         * budget; this decides whether the session may still spend a NEWNYM on it.
         *
         * LOCK STATE IS DELIBERATELY NOT AN INPUT (2026-10-06). The gate used to be
         * "still locked", which on iOS (unlock at ~t5) meant the rotation almost
         * never ran: the stuck warm-up and the session's stuck first probe sit on
         * the SAME wedged HS circuits, so refusing at unlock only handed the rescue
         * to [shouldFireEarlyNewnym] at ~t45–50 (2 × 20 s probe timeouts + the
         * 35 s floor). Prod iOS: in 20 of 27 rescues the relay answered ≤ 5 s
         * after the NEWNYM. What actually makes a rotation churn is a session that
         * has ALREADY reached the relay — so that is the gate:
         *
         * @param transportRoundTripCompleted the current transport's
         *   [hasCompletedRelayRoundTrip] (probe, mint warm-gate, peek / batch-peek
         *   prime all latch it); false when no transport exists yet (pre-unlock).
         * @param relayAnsweredThisSession the platform's set-once session latch:
         *   the relay has answered at least once this session (reachable state or
         *   handshake ever seen), surviving a transport re-wire that would reset
         *   the per-transport latch above.
         * @param newnymsFiredThisSession the SAME per-session counter
         *   [shouldFireEarlyNewnym] reads (`earlyNewnymsFired` on both platforms),
         *   so the warm-up rotation and the cold rung together never exceed
         *   [EARLY_NEWNYM_MAX_FIRES].
         *
         * Pure; unit-tested in WarmupNewnymGateTest.
         */
        fun shouldFireWarmupNewnym(
            transportRoundTripCompleted: Boolean,
            relayAnsweredThisSession: Boolean,
            newnymsFiredThisSession: Int,
        ): Boolean {
            if (transportRoundTripCompleted || relayAnsweredThisSession) return false
            return newnymsFiredThisSession in 0 until EARLY_NEWNYM_MAX_FIRES
        }

        // -------------------------------------------------------------------
        // WARM-TRANSPORT NEWNYM RUNG (2026-10-07). Decided HERE so both platform
        // ladders decide identically: Android RunViewModel.maybeFireWarmNewnym,
        // iOS AppState.maybeFireWarmNewnym (through IosAppController.warmNewnymDue).
        //
        // THE GAP IT CLOSES. The cold rung above retires for good at the first
        // relay answer, so a session that HAD answered and then went dark (the
        // onion half wedged mid-session: the probes time out at their full
        // budget, Tor itself stays at 100 %) had only the heavy ladders left,
        // and both are slow by construction on a WARM transport:
        //  - Android: 3 counted misses flip `isRelayReachable` (one per warm
        //    cycle = 2 × 10 s attempts + the 8–12 s heartbeat ≈ 30 s, so the
        //    flip lands ~60–90 s into the outage), and only THEN does
        //    startRelayStallWatch wait RELAY_SELF_HEAL_RESTART_MS (100 s) before
        //    its first NEWNYM — measured 2026-10-07 on an A13: first probe
        //    timeout 14:38:5x, first NEWNYM 14:41:16 (~140 s);
        //  - iOS: the sustained rung needs 64 s of COUNTED misses measured from
        //    the first counted miss (the end of the first failed cycle), so it
        //    fires at a counted miss ~90 s after it on the 30 s warm cadence —
        //    ~110 s into the outage.
        // Real users sit on a dark contact list / disabled relay rows for that
        // whole span. The phase is the same one the cold rung targets: the HS
        // client state (descriptor / introduction / rendezvous circuits) is
        // wedged and rotating STREAMS rotates none of it; `SIGNAL NEWNYM` purges
        // it. The evidence is the same too — consecutive FULL-BUDGET probe
        // timeouts ([isFullBudgetProbeTimeout]); a fast failure is a broken
        // transport NEWNYM cannot fix and breaks the run.
        //
        // ANONYMITY COST (why it is budgeted at all). NEWNYM never touches the
        // entry guards — the guard set, and so the first hop every
        // circuit uses, is unchanged. What each fire DOES cost: the client
        // re-fetches the relay's descriptor (one more HSDir sees a fetch for the
        // service's blinded key in that time period), builds fresh introduction
        // and rendezvous circuits (more middle relays and one more introduction
        // point see a client of this service), and its guard sees a burst of
        // circuit builds. Each is a small, ordinary Tor client behaviour; the
        // risk is in REPETITION — a client that rotates every 40 s for hours is
        // a distinctive, linkable pattern and hammers introduction points. Hence
        // two caps: per dark run (a stall), and per rolling hour (so a long
        // session with repeated outages stays at a handful). Past them the
        // heavier ladders — Android's NEWNYM-then-restart stall watch, iOS's
        // sustained rung / `.stalled` + manual Reconnect — remain the backstop,
        // unchanged.
        //
        // Same wire vocabulary: ConnectionLog.Code.NEWNYM, phrase
        // `(NEWNYM n/max, warm)` (identical on both platforms).
        // -------------------------------------------------------------------

        /**
         * Consecutive full-budget probe timeouts before the FIRST warm fire of a
         * dark run. Three, because a warm cycle is [RELAY_HEALTH_ATTEMPTS] = 2
         * attempts: two timeouts are one failed cycle — which is also what a
         * single slow rendezvous re-establishment looks like — the third is a
         * fresh stream in a NEW cycle still timing out.
         */
        internal const val WARM_NEWNYM_MIN_TIMEOUTS = 3

        /**
         * And the dark run must span at least this long, measured from the START
         * of its first timed-out attempt. On the background heartbeat three
         * timeouts already span ≥ 38 s (2 × 10 s + 8 s sleep + 10 s); the floor
         * matters for iOS's conversation loops, which re-probe back to back —
         * three 10 s timeouts then span ~30 s, minus the transport's own return
         * slack ([PROBE_TIMEOUT_SLACK_MS] per attempt), hence 28 s and not 30.
         */
        internal const val WARM_NEWNYM_MIN_DARK_MS = 28_000L

        /** FRESH full-budget timeouts (the run is cleared at every fire) needed
         *  before a REPEAT fire: one whole cycle after the NEWNYM that failed on
         *  both attempts. */
        internal const val WARM_NEWNYM_REPEAT_MIN_TIMEOUTS = 2

        /** Earliest repeat fire, ms after the previous warm fire of the same
         *  dark run. A NEWNYM that helps recovers in < 5 s where it was observed;
         *  40 s is a full warm cycle plus change for it to prove itself. */
        const val WARM_NEWNYM_REPEAT_MS = 40_000L

        /** Warm fires per dark run (a run ends at the next probe that answers).
         *  Two cover "this introduction point is wedged" and "so was the next";
         *  public because both platforms render it in `(NEWNYM n/max, warm)`. */
        const val WARM_NEWNYM_MAX_PER_RUN = 2

        /** The first warm fire while a pairing is under way: two timeouts spanning 18 s (a user
         *  is watching the handshake; the caps are unchanged). */
        internal const val WARM_NEWNYM_PAIRING_MIN_TIMEOUTS = 2
        internal const val WARM_NEWNYM_PAIRING_MIN_DARK_MS = 18_000L

        /** Warm fires per rolling [WARM_NEWNYM_WINDOW_MS] across ALL dark runs —
         *  the long-session budget (see ANONYMITY COST above): three full dark
         *  runs an hour, then only the heavy ladders until the window slides. */
        const val WARM_NEWNYM_MAX_PER_WINDOW = 6
        const val WARM_NEWNYM_WINDOW_MS = 3_600_000L

        /**
         * THE warm-transport NEWNYM decision, shared by both platforms.
         *
         * @param warmTransport [hasCompletedRelayRoundTrip] — the exact
         *   complement of [shouldFireEarlyNewnym]'s `coldTransport`, so the two
         *   rungs partition every transport and never both apply. A transport
         *   re-wired by a Tor restart starts cold again and belongs to the cold
         *   rung (and the heavy ladders).
         * @param consecutiveFullBudgetTimeouts the current run (cleared by a fire).
         * @param darkForMs ms since the start of the dark run's first timed-out
         *   attempt (monotonic). Negative fails closed.
         * @param msSinceLastFireThisRun ms since this run's previous warm fire;
         *   ignored for the first fire. Negative fails closed.
         * @param firesThisRun / [firesInWindow] the two budgets; a negative
         *   (corrupt) counter fails closed, like the other NEWNYM gates.
         *
         * @param pairingUnderWay a contact is setting up (a RAT2 handshake this session sent a
         *   key message or announce for, not ready yet) or the Add-contact screen is waiting on
         *   the peer: the FIRST fire of a run then needs only [WARM_NEWNYM_PAIRING_MIN_TIMEOUTS]
         *   timeouts spanning [WARM_NEWNYM_PAIRING_MIN_DARK_MS]. The per-run and per-window caps
         *   and the repeat rule are the same.
         *
         * Pure; unit-tested in WarmNewnymRungTest.
         */
        internal fun shouldFireWarmNewnym(
            warmTransport: Boolean,
            consecutiveFullBudgetTimeouts: Int,
            darkForMs: Long,
            msSinceLastFireThisRun: Long,
            firesThisRun: Int,
            firesInWindow: Int,
            pairingUnderWay: Boolean = false,
        ): Boolean {
            if (!warmTransport) return false
            if (firesThisRun !in 0 until WARM_NEWNYM_MAX_PER_RUN) return false
            if (firesInWindow !in 0 until WARM_NEWNYM_MAX_PER_WINDOW) return false
            return if (firesThisRun == 0) {
                if (pairingUnderWay) {
                    consecutiveFullBudgetTimeouts >= WARM_NEWNYM_PAIRING_MIN_TIMEOUTS &&
                        darkForMs >= WARM_NEWNYM_PAIRING_MIN_DARK_MS
                } else consecutiveFullBudgetTimeouts >= WARM_NEWNYM_MIN_TIMEOUTS &&
                    darkForMs >= WARM_NEWNYM_MIN_DARK_MS
            } else {
                consecutiveFullBudgetTimeouts >= WARM_NEWNYM_REPEAT_MIN_TIMEOUTS &&
                    msSinceLastFireThisRun >= WARM_NEWNYM_REPEAT_MS
            }
        }

        /** Process-wide monotonic origin for the warm rung's clock — one origin
         *  for every transport, so a [WarmNewnymLedger] that outlives a
         *  MessageManager keeps comparable timestamps. */
        private val WARM_RUNG_CLOCK_ORIGIN = TimeSource.Monotonic.markNow()

        internal fun warmRungNowMs(): Long = WARM_RUNG_CLOCK_ORIGIN.elapsedNow().inWholeMilliseconds

        // DESCRIPTOR-FETCH re-requests: since 2026-10-12 the earlier bounded
        // HSDir hedge in DescriptorHedge.kt (1 s bare HSFETCH, ≤ 2 in flight,
        // one never-replenished budget per session) replaces the 4 s watchdog
        // and its per-NEWNYM DescriptorRefetchLedger that lived here.

        // -------------------------------------------------------------------
        // NEWNYM ABORTS THE IN-FLIGHT PROBE (2026-10-08). After an app-fired
        // `SIGNAL NEWNYM`, a request already in flight rides a circuit Tor just
        // retired: field connect 1 (prod 2026-10-08) lost 17 s with the health
        // probe sitting out its 20 s budget while the warm-up's GET on the fresh
        // circuits answered 2.5 s after the NEWNYM. [noteNewCircuitRequested]
        // aborts the opted-in requests (probe `GET /`, batch `POST /peek`) and the
        // probe re-runs the attempt AT ONCE; the aborted attempt is booked as
        // neither a timeout nor a success, so it moves no NEWNYM rung.
        // -------------------------------------------------------------------

        /**
         * Immediate re-probes one [isRelayReachable] call may spend on attempts a
         * NEWNYM abandoned, on top of the [RELAY_HEALTH_ATTEMPTS] it normally
         * makes. Two: NEWNYMs are spaced by tens of seconds on every rung, so a
         * third abandon inside one call means something other than a NEWNYM is
         * bumping the epoch — the attempt is then consumed (still unbooked).
         */
        internal const val PROBE_NEWNYM_REPROBE_MAX = 2

        /** The panel line of a probe attempt abandoned by a NEWNYM or by a relay
         *  address switch ([noteRelayAddressSwitched]) — fixed text + numbers,
         *  uncoded (never part of the connect telemetry). */
        internal fun abandonedProbePhrase(probeNo: Int, elapsedMs: Long, addressSwitched: Boolean): String =
            if (addressSwitched) "probe #$probeNo: abandoned for a faster relay address in ${formatSeconds(elapsedMs)} s - re-probing"
            else "probe #$probeNo: abandoned after NEWNYM in ${formatSeconds(elapsedMs)} s - re-probing"

        /**
         * Pure classification of one probe attempt — the seam that keeps an
         * abandoned attempt out of the NEWNYM rungs' evidence.
         *
         * @param answered the relay produced an HTTP status (`code > 0`). An answer
         *   wins even across a NEWNYM: the relay was reached.
         * @param newnymDuringAttempt an app-fired NEWNYM was accepted after this
         *   attempt started ([noteNewCircuitRequested] bumped the epoch). Then the
         *   failure — fast (the transport aborted the stream) or full-budget (it
         *   could not, and the stale result arrived late) — is the NEWNYM's doing,
         *   not evidence about the circuits the next attempt will use.
         */
        internal fun classifyProbeAttempt(
            answered: Boolean,
            newnymDuringAttempt: Boolean,
            elapsedMs: Long,
            timeoutSeconds: Int,
            firstByteTimedOut: Boolean = false,
        ): ProbeAttemptOutcome = when {
            answered -> ProbeAttemptOutcome.ANSWERED
            newnymDuringAttempt -> ProbeAttemptOutcome.ABANDONED_BY_NEWNYM
            isFullBudgetProbeTimeout(elapsedMs, timeoutSeconds) -> ProbeAttemptOutcome.TIMEOUT
            // A connected stream that never produced a byte is the SAME wedge
            // a full-budget timeout proves — it just stopped waiting earlier.
            firstByteTimedOut -> ProbeAttemptOutcome.TIMEOUT
            else -> ProbeAttemptOutcome.FAILED_FAST
        }

        /**
         * FIRST-BYTE BUDGET (2026-10-09) for the COLD health probe only: once its
         * stream has connected through Tor, the relay's answer starts within ~1 s on
         * a healthy circuit (0.7–1.3 s measured on prod). Device-run iOS cycle 8: probe
         * #1's stream connected in 0.35 s and then sat out the whole 20 s budget.
         * Abandoning it at 8 s and booking it as a full-budget timeout (it is the
         * same evidence) feeds the cold NEWNYM rung 12 s sooner per attempt. The
         * overall [HEALTH_HTTP_TIMEOUT_SECONDS] budget is unchanged — it still
         * bounds the descriptor/intro/rendezvous phases BEFORE the stream connects.
         * Never applied once the transport has answered (the warm budget is 10 s).
         */
        internal const val PROBE_FIRST_BYTE_TIMEOUT_SECONDS = 8

        /** The first-byte budget the probe passes: [PROBE_FIRST_BYTE_TIMEOUT_SECONDS]
         *  while cold, none once the transport has answered. */
        internal fun probeFirstByteTimeoutSeconds(roundTripCompleted: Boolean): Int =
            if (roundTripCompleted) 0 else PROBE_FIRST_BYTE_TIMEOUT_SECONDS

        /**
         * Per-ATTEMPT transport budget for a message-send POST while this transport
         * has never completed an onion round-trip ([hasCompletedRelayRoundTrip] ==
         * false) — a cold start, or a freshly (re)wired transport after a Tor
         * restart. Once the latch flips, sends go back to the full
         * [DEFAULT_RELAY_HTTP_TIMEOUT_SECONDS] (60 s).
         *
         * Why shorter helps rather than hurts: every attempt opens a FRESH Tor
         * stream that may be attached to a DIFFERENT circuit, and the whole retry
         * loop is bounded by [SEND_TRANSIENT_BUDGET_MS] (90 s) checked BETWEEN
         * attempts. At 60 s a cold send got two attempts inside that budget and
         * spent ~120 s doing it; at 30 s it gets three, inside 90 s — the loop
         * ROTATES streams instead of blocking on one dead circuit, which is exactly
         * how a cold send recovers. Retries are replay-safe (the same counter bytes
         * are re-POSTed and the receiver's strict-monotonic check drops the
         * duplicate), so more attempts cost nothing but time.
         *
         * 30 s, NEVER LOWER: commit b309a44 is the empirical floor — a COLD Tor's
         * first hidden-service descriptor fetch + rendezvous routinely needs longer
         * than 10 s, and since no attempt carries progress over to the next, a
         * budget under that ceiling means NO attempt can ever finish the first
         * rendezvous and the operation fails indefinitely. Same two-regime shape
         * as the health probe's [HEALTH_HTTP_TIMEOUT_SECONDS], but deliberately a
         * LARGER number: this send is a ONE-SHOT the user is waiting on and gets
         * exactly three rotations inside [SEND_TRANSIENT_BUDGET_MS], whereas the
         * probe is a loop that re-fires every ~2 s and can spend a miss cheaply.
         */
        internal const val SEND_COLD_TIMEOUT_SECONDS = 30

        /**
         * Granularity of the mint's abort-aware backoff ([sleepAbortable]): the
         * longest a signalled abort can go unnoticed inside a blocking sleep.
         */
        internal const val ABORT_SLEEP_CHUNK_MS = 1000L
        private const val CONTENT_TYPE             = "application/octet-stream"
        /** The BATCH `/peek` route is the one relay call whose body is JSON, not a blob. */
        private const val BATCH_PEEK_CONTENT_TYPE  = "application/json"
        private const val READ_CAP_HEADER          = "X-Read-Capability"
        private const val WRITE_CAP_HEADER         = "X-Write-Capability"
        private const val NEW_READ_CAP_HEADER      = "X-New-Read-Capability"
        private const val NEW_WRITE_CAP_HEADER     = "X-New-Write-Capability"
        private const val POW_TOKEN_HEADER         = "X-PoW-Token"
        private const val POW_COUNTER_HEADER       = "X-PoW-Counter"
        // Opt-in push suppression (docs/RELAY_SPEC.md, `X-No-Push`): sender's choice
        // to suppress the relay's contentless wake-push for this one append. Absent =
        // the relay pushes iff the destination inbox has a registered token. Never
        // carries content — only ever "1" or omitted.
        private const val NO_PUSH_HEADER           = "X-No-Push"

        /**
         * Bounded solve→submit cycles per mint. The relay can reject a freshly
         * solved counter (challenge expired / spent / clock skew) with another
         * 400-challenge; we re-solve the fresh challenge a few times, then give
         * up rather than loop forever (a hostile relay could otherwise spin us
         * indefinitely). The initial challenge fetch is not counted here.
         */
        private const val MAX_MINT_SOLVE_ATTEMPTS  = 3

        /**
         * Items the relay accepts in ONE `POST /peek` body. The relay refuses a
         * longer list outright, so [peekInboxesBatch] CHUNKS at this number rather
         * than truncating — a device with more than 64 peekable inboxes still gets
         * an answer for every one of them, in ⌈N/64⌉ round trips instead of N.
         */
        internal const val BATCH_PEEK_MAX_ITEMS = 64

        /**
         * The statuses that mean "stop asking this relay for the batch route", as
         * opposed to "the batch failed". An OLD relay has no `/peek` route at all
         * and answers its default 404 (or 405 for a POST to a GET-only path) —
         * that is the fallback signal. 400 is what a CURRENT relay answers to a
         * body it refuses (malformed JSON, `v` not the number 1, empty/non-array
         * items, a wrong `Content-Type`), i.e. a client-side defect: latching is
         * the fail-safe direction there too, because re-sending a body this relay
         * has already refused cannot start working. 415/501 are the same class of
         * answer from an intermediary. All of them latch [batchPeekUnsupported]
         * and send the caller back to the per-inbox peeks — so an old relay costs
         * exactly ONE wasted round trip per transport, never one per prime.
         *
         * Deliberately NOT here: **429** (rate-limited — "not now", not "no such
         * route") and **413** (over 64 items or over the relay's 16 KiB body
         * ceiling — a chunking bug on our side, and the very next pass may have
         * fewer inboxes). Both are plain failures that fall back for this pass
         * only.
         */
        private val BATCH_PEEK_UNSUPPORTED_CODES = setOf(400, 404, 405, 415, 501)

        /** Double Ratchet text-channel name (per-contact ratchet state is keyed by it). */
        internal const val RATCHET_TEXT_CHANNEL = "text"
        /** Self-describing wire tag: ratchet blobs begin with these 4 bytes so the
         *  receiver routes each blob to the ratchet or the legacy decoder by its
         *  CONTENT, never by its own (possibly out-of-sync) enablement flag. A
         *  legacy blob starts with a random 12-byte IV, so a false match is 2^-32. */
        internal val RATCHET_WIRE_MAGIC = byteArrayOf('R'.code.toByte(), 'A'.code.toByte(), 'T'.code.toByte(), '1'.code.toByte())

        /** True iff [blob] starts with the RAT2 magic (build spec 3.1). The magic is part of
         *  the RAT2 header and of its AAD, so a RAT2 wire is posted and opened WHOLE. */
        internal fun isRat2Wire(blob: ByteArray): Boolean =
            blob.size >= Rat2Header.MAGIC.size && Rat2Header.MAGIC.indices.all { blob[it] == Rat2Header.MAGIC[it] }

        /**
         * A RAT2 contact's inbox address is CONFIRMED: it came from the peer's code shown
         * in person (written at the pairing), or from an announce that opened on a
         * content-ready chain. Absent: the address (if any) came from an announce on a
         * first chain, which someone who filmed both codes and has a quantum computer
         * could forge (build spec 13.11), so it is provisional and a later first-chain
         * announce may still replace it; a confirmed one it may not. "1" or absent. In
         * [ratchetMetaKeysForContact] and `MoveMetaPolicy`.
         */
        internal fun drAnnounceConfirmedKey(contactId: String) = "dr-annc/$contactId"

        /** At most one key message per contact in this window for a content send refused for
         *  readiness (the send loop retries three times within seconds). RAM only. */
        internal const val RAT2_READINESS_KEY_MIN_INTERVAL_MS = 20_000L

        /** How many drains may try the second announce (on a content-ready chain) before it is given up. */
        internal const val RAT2_ANNOUNCE_CONFIRM_TRIES = 5


        // `_meta` markers of 2.0. None of them is written or read by 3.0 (dr-intent and
        // dr-on were written at every birth until slice 4, with no reader). They stay in
        // [ratchetMetaKeysForContact] and [retiredRatchetMetaKeysForContact] so leftovers
        // go. The same holds for drRecvLockKey, drCtlCapKey, drRoleOrderKey and
        // drPeerRoleRuleV2Key below: their KDoc describes 2.0.
        internal fun drOnKey(contactId: String) = "dr-on/$contactId"
        internal fun drIntentKey(contactId: String) = "dr-intent/$contactId"
        internal fun drRxSeenKey(contactId: String) = "dr-rxseen/$contactId"
        // RETIRED (2026-11-06): a persisted lifetime count of ratchet messages received
        // from this contact, used only to mint UI dedupe ids. An opened vault image read
        // it as exact per-contact message volume since pairing. Ids now come from the
        // process-wide RAM [RatchetReceiveIds]; nothing writes this key, a legacy value
        // is deleted on the contact's next ratchet text drain, and it stays in
        // [ratchetMetaKeysForContact] so a delete still purges a never-drained one.
        internal fun drRxCounterKey(contactId: String) = "dr-rxc/$contactId"
        // Set once we've seen a channel-tagged ("ch") blob from a peer. From
        // then on we REQUIRE the tag (a null-channel blob is a relay downgrade /
        // cross-splice / pre-tag replay), closing the residual splice window for
        // tag-capable peers while staying lenient toward genuinely-legacy peers.
        internal fun channelTagSeenKey(contactId: String) = "m2-chseen/$contactId"
        // Set once we've seen a destination-inbox-bound ("di") blob from a
        // peer that MATCHED the inbox we polled. From then on we REQUIRE the binding — a
        // di-less blob (or one bearing a di for a DIFFERENT inbox) is a relay cross-inbox
        // reflection/splice (the victim's own outbound blob served back on its inbound
        // inbox), which the separate inbound/outbound counter baselines would otherwise
        // let pass. Distinguishes DIRECTION within a channel, which "ch" cannot. Mirrors
        // m2ChSeen: a genuinely legacy peer never binds, so it never sets the marker and
        // stays accepted.
        internal fun inboxBoundSeenKey(contactId: String) = "ib-bound-seen/$contactId"
        // Set once the peer's ratchet is proven past
        // the BOOTSTRAP window (>= 2 receiving DH steps). From then on we DROP
        // non-magic (legacy static-key) text blobs, restoring downgrade-injection
        // resistance on receive against a sharedSecret thief who lacks the ability
        // to produce genuine ratchet traffic.
        //
        // HONEST SCOPE of this gate: the `>= 2` gate only RAISES THE COST of arming
        // it — it does NOT make arming unforgeable. There is no passive receive-side
        // gate that can, because every receiving DH is computable from observed
        // public keys + sharedSecret. Sticky, mirroring m2-chseen. Do NOT re-describe
        // this as "unforgeable" — it is best-effort downgrade protection.
        internal fun drRecvLockKey(contactId: String) = "dr-rxlock/$contactId"

        /** A 2.0 per-contact marker, no longer written (3.0). Kept in [ratchetMetaKeysForContact] so a delete removes a leftover. */
        internal fun drLegacyFallbackKey(contactId: String) = "dr-legacyfb/$contactId"

        /** A 2.0 per-contact marker, no longer written (3.0). Kept in [ratchetMetaKeysForContact] so a delete removes a leftover. */
        internal fun drRatUnackedKey(contactId: String) = "dr-rat-unacked/$contactId"

        /** A 2.0 per-contact marker, no longer written (3.0). Kept in [ratchetMetaKeysForContact] so a delete removes a leftover. */
        internal fun drRefusedKey(contactId: String) = "dr-refused/$contactId"

        /**
         * The v3 "secure channel lost — pair again" latch (docs/ratchet-bootstrap-plan.md
         * §3.5). Present ⇒ lost; the value says why and whether the peer was told:
         * [DR_LOST_NOTICE_OWED] / [DR_LOST_NOTICE_SENT] (OUR state proven corrupt) or
         * [DR_LOST_BY_PEER] (the peer's notice). Never written for a legacy pairing,
         * never cleared except by deleting the contact; in [ratchetMetaKeysForContact]
         * and `MoveMetaPolicy`. NOT [drRefusedKey]: that one is text-only, clears on a
         * decrypting blob and means "role collision".
         */
        internal fun drLostKey(contactId: String) = "$DR_LOST_PREFIX$contactId"

        /**
         * v3 key confirmation (docs/ratchet-bootstrap-plan.md §4.1): [KEY_CONFIRMED] once
         * any ratchet wire from the peer has decrypted (sticky), else the decimal ms of
         * the first wire that did not, else absent (nothing seen yet). Never written for a
         * legacy pairing. In [ratchetMetaKeysForContact] and `MoveMetaPolicy`.
         */
        internal fun drKeyConfirmKey(contactId: String) = "dr-kc/$contactId"
        internal const val KEY_CONFIRMED = "ok"

        /**
         * How long refused ratchet traffic must have been arriving, with nothing ever
         * decrypting, before a v3 pairing is declared failed. Not zero on purpose: a
         * relay can put junk in front of the genuine announce, and the genuine one,
         * arriving within this window, confirms the pairing and cancels the verdict.
         */
        const val KEY_CONFIRM_GRACE_MS = 2L * 60L * 1000L

        /**
         * The key-confirmation verdict from the vault alone (the add-contact screen's
         * "waiting for the peer" loop has a vault but may have no MessageManager). True
         * only for a v3 contact whose marker is a failure stamp at least
         * [KEY_CONFIRM_GRACE_MS] old (a stamp in the future also counts once the clock
         * passes it — never earlier). Absent, confirmed, unreadable or a legacy contact
         * ⇒ false: this verdict sends the user back to the start, so it needs positive
         * evidence. Never throws.
         */
        fun pairingKeyConfirmationFailed(vault: VaultDatabase, contactId: String, nowMs: Long = currentTimeMillis()): Boolean = try {
            val c = vault.getContact(contactId)
            val v3 = c?.ratchetBootstrapV3 == true
            c?.sharedSecret?.secureWipe()
            if (!v3) false
            else {
                val stamp = vault.getMeta(drKeyConfirmKey(contactId))?.let { if (it == KEY_CONFIRMED) null else it.toLongOrNull() }
                stamp != null && nowMs - stamp >= KEY_CONFIRM_GRACE_MS
            }
        } catch (_: Exception) { false }
        internal const val DR_LOST_PREFIX = "dr-lost/"
        internal const val DR_LOST_NOTICE_OWED = "1"
        internal const val DR_LOST_NOTICE_SENT = "2"
        internal const val DR_LOST_BY_PEER = "p"

        // --- (2026-10-21) integrity-critical CONTROL kinds ride the ratchet ---
        //
        // The ratchet-sealed announce rule, extended to every control kind that changes WHO we
        // talk to: the referral handshake (offer, accept, the introducer-relayed
        // accept — all [CONTROL_KIND_REFERRAL_ACCEPT]/[CONTROL_KIND_REFERRAL_OFFER])
        // and group MEMBERSHIP control (invite / join / roster — which also carries
        // admin transfer — / leave). With one vault image (sharedSecret, inbox rows,
        // counters) a static-envelope forger could otherwise commit an attacker key as
        // a TRUST_REFERRED_CONFIRMED contact and bind it into a group slot.
        //
        // Unlike the announce, these kinds must interoperate with peers that predate
        // the rule (an old receiver drops any non-announce ratchet blob on its control
        // inbox), so BOTH directions are gated on positive evidence:
        //   SEND   — sealed on the ratchet only once the peer ADVERTISED it accepts
        //            that ([drCtlCapKey], learnt from [CTL_RATCHET_CAP_FIELD]).
        //   RECEIVE— a legacy copy is dropped only once the peer PROVED, inside a
        //            ratchet blob decrypted past the bootstrap window, that it seals
        //            them ([drCtlWatermarkKey], from [CTL_RATCHET_WATERMARK_FIELD]) —
        //            and only above the counter it was at when it committed, so a
        //            genuine pre-commit legacy copy still queued on the relay lands.
        // Chatty control kinds (`act`, screenshot notices) deliberately stay on the
        // static envelope: see `docs/vault-relay-internals.md` (integrity-critical
        // control kinds) for the
        // MAX_SKIP / skipped-key analysis.

        /**
         * Envelope field (both wire formats, every envelope this build sends):
         * `"cr":"1"` = "I accept integrity control kinds sealed by the text ratchet on
         * my control inbox, and I seal mine once you say the same". A JSON STRING,
         * optional, unknown to older parsers (which read fields by name and ignore it).
         */
        internal const val CTL_RATCHET_CAP_FIELD = "cr"

        /**
         * Envelope field, RATCHET envelopes only, and only once we hold the peer's
         * [CTL_RATCHET_CAP_FIELD]: `"crw":"<n>"`, where n is OUR outbound control
         * counter at the moment of this send. It is a COMMITMENT: every integrity
         * control kind we send from here on rides the ratchet (we hold `dr-on` and a
         * sending chain — that is what produced this blob), so no legacy copy of one
         * of those kinds with a control counter above n can come from us.
         */
        internal const val CTL_RATCHET_WATERMARK_FIELD = "crw"

        /**
         * "The peer advertised [CTL_RATCHET_CAP_FIELD]" (`"1"`). SEND-side gate. Sticky
         * until a mature ratchet envelope WITHOUT it withdraws it (a vault
         * moved onto an older install). Learnt from ANY authenticated envelope: a
         * static-key forger who plants it for a peer that has NOT upgraded makes us
         * seal integrity control that peer then drops — a LOSS/DoS (the roster and
         * referral redrives keep failing until the peer upgrades), never an exposure,
         * since everything we send that way is sealed by the ratchet. Named under
         * the `dr-rxseen` prefix on purpose — it travels with a device move through the
         * existing `MoveMetaPolicy` entry, and it MUST: a new phone that lost it would
         * send integrity kinds on the static envelope above a watermark the peer holds,
         * and the peer would (correctly) drop them. In [ratchetMetaKeysForContact].
         */
        internal fun drCtlCapKey(contactId: String) = "dr-rxseen-ctlcap/$contactId"

        /** A 2.0 per-contact marker, no longer written (3.0). Kept in [ratchetMetaKeysForContact] so a delete removes a leftover. */
        internal fun drCtlWatermarkKey(contactId: String) = "dr-rxlock-ctlwm/$contactId"

        /** A 2.0 per-contact marker, no longer written (3.0). Kept in [ratchetMetaKeysForContact] so a delete removes a leftover. */
        internal fun drRecvLockGraceKey(contactId: String) = "dr-rxlock-grace/$contactId"

        /**
         * Sealed control wires DEFERRED because decrypting them would have
         * destroyed undrained text keys (`<stampMs>:<maxAgeMs>:<base64 wire>` entries). Under the `dr/`
         * prefix (ratchet data — travels with a move alongside the state that opens
         * them); in [ratchetMetaKeysForContact]. Never parsed as a ratchet state: the
         * `RatchetManager` store key is `dr/<id>/<channel>` and no channel is named this.
         */
        internal fun drCtlDeferredKey(contactId: String) = "dr/$contactId/ctl-deferred"

        /** How long a sealed control blob may stay deferred before it is processed
         *  regardless, when unread texts are POSITIVELY waiting behind a backlog skip:
         *  the skipped-key / relay text retention (24 h). */
        internal const val CTL_DEFER_MAX_AGE_MS = DoubleRatchet.SKIPPED_KEY_TTL_MS

        /** The force age for every other deferral (an old-chain flush, or
         *  a peek that could not tell): long enough to cover an open conversation's
         *  next drain, short enough that a dead skipped key never parks a passive
         *  member's invite/roster/referral for a day. */
        internal const val CTL_DEFER_SHORT_AGE_MS = 10L * 60L * 1000L

        /** Only wires up to this size are ever deferred — the 32 KiB
         *  padding bucket plus the ratchet header/AEAD overhead, which covers every
         *  referral leg, invite, leave, the roster of a fully paired 64-member group
         *  ([GroupManager.MAX_GROUP_MEMBERS]) and the join of a user with several
         *  hundred contacts. A larger wire goes through the ordinary decrypt-or-reject.
         *  The store stays bounded by [MAX_DEFERRED_CTL_BYTES] / [MAX_DEFERRED_CTL_STORED]
         *  per contact — that total is what protects the move bundle. */
        internal const val MAX_DEFERRABLE_CTL_WIRE_BYTES = 32 * 1024 + 256

        /** How long a "how many texts are waiting" peek answer is reused while a
         *  deferral is held, so a held deferral does not re-peek every sweep. */
        internal const val UNDRAINED_PEEK_CACHE_MS = 3L * 60L * 1000L

        /** Total deferred wire bytes stored per contact: room for all
         *  [MAX_DEFERRED_CTL_STORED] entries at the smallest RAT2 wire (4096 bytes; every RAT2
         *  control is at least that). The 2.0 value (64 KiB) held only 16 of them, so the
         *  oldest deferred invite / roster / referral was dropped early. A KEY message is
         *  deferred like any other control: its class is inside the AEAD and every class
         *  has the same wire length, so the deferral (decided BEFORE the open) cannot tell
         *  it apart, and opening a KEY can damage the skipped keys of waiting texts just as
         *  any other step does. Against the move bundle (~12 MB of plaintext): a full store
         *  is ~175 KB of base64 per contact; stores fill only while texts wait and age out
         *  within 24 h (mostly 10 min). */
        internal const val MAX_DEFERRED_CTL_BYTES = 32 * 4096

        /** The NEWEST of [entries] within [MAX_DEFERRED_CTL_STORED] entries and
         *  [MAX_DEFERRED_CTL_BYTES] wire bytes, oldest first. */
        internal fun deferralsToKeep(entries: List<DeferredCtl>): List<DeferredCtl> {
            val kept = ArrayList<DeferredCtl>()
            var bytes = 0
            for (e in entries.sortedByDescending { it.stampMs }) {
                if (kept.size >= MAX_DEFERRED_CTL_STORED || bytes + e.wire.size > MAX_DEFERRED_CTL_BYTES) break
                kept.add(e); bytes += e.wire.size
            }
            kept.reverse()
            return kept
        }

        /** A 2.0 per-contact marker, no longer written (3.0). Kept in [ratchetMetaKeysForContact] so a delete removes a leftover. */
        internal fun drCtlCapStepKey(contactId: String) = "dr-rxseen-ctlstep/$contactId"

        /** Deferred blobs retried under the guard per drain (newest kept); older ones
         *  are force-processed. */
        internal const val MAX_DEFERRED_CTL_RETRY = 16

        /** Hard bound on stored deferred blobs per contact. */
        internal const val MAX_DEFERRED_CTL_STORED = 32

        /**
         * The relay-group control kinds (`g2inv` / `g2join` / `g2dec`, the key-renewal pair
         * `g2rk` / `g2key`, and the 3.0 hand-off pair), sealed on the ratchet like every
         * contact-facing send but the channel-lost notice. The only group-scoped kinds a
         * receiver takes from a contact; any other group-scoped control is dropped.
         */
        internal val GROUP_V2_CONTROL_KINDS: Set<String> = setOf(
            GroupV2Manager.KIND_INVITE, GroupV2Manager.KIND_JOIN, GroupV2Manager.KIND_DECLINE,
            GroupV2Manager.KIND_RENEW_KEY, GroupV2Manager.KIND_NEW_KEY,
            // 3.0 group handoff (the values and their acknowledgement).
            GroupV2Manager.KIND_HANDOFF_VALUES, GroupV2Manager.KIND_HANDOFF_ACK,
        )

        /**
         * The status notices (spec 3.5 / 14.5): the 1:1 screenshot and protection-level
         * notices. They ride the ratchet as CONTENT and are skipped quietly before
         * readiness ([sendOverRat2]). Not the channel-lost notice, which stays static.
         */
        internal fun isRat2StatusNoticeKind(kind: String?): Boolean =
            kind == CONTROL_KIND_SCREENSHOT || kind == CONTROL_KIND_PLEVEL

        /**
         * The control kinds the receiver takes off the CONTROL inbox besides the announce
         * and the status notices: the referral handshake (direct) and the relay-group kinds
         * (group-scoped). [groupScoped] is whether the envelope carries a `"g"`.
         */
        internal fun isRatchetSealedControlKind(kind: String?, groupScoped: Boolean): Boolean = when {
            kind == null -> false
            groupScoped -> kind in GROUP_V2_CONTROL_KINDS
            else -> kind in DIRECT_REFERRAL_KINDS
        }

        /**
         * The most a LEGACY control-inbox counter may jump past the replay baseline
         * this drain started from. Anything above is dropped WITHOUT advancing the
         * baseline, so one forged blob (counter = Long.MAX_VALUE) can no longer
         * suppress every genuine control message from this peer forever.
         *
         * Sized from how far an honest peer's counter can legitimately run ahead of
         * us: [MoveConstants.COUNTER_JUMP] (10 000) per device move, plus one counter
         * per control append (activity notices are the chatty part — one per group
         * text the peer sends) for as long as we do not drain. Our inbound control
         * inbox is reaped by the relay after 365 idle days, so at 1 000 000 an honest
         * peer would need ~2 700 control appends to us PER DAY for a whole year, or a
         * hundred back-to-back moves, to reach it. Deliberately generous: a cap an
         * honest peer can hit is a permanent channel brick, while a forged jump below
         * it is a bounded known limitation.
         */
        internal const val CTL_COUNTER_MAX_FORWARD_JUMP = 100L * MoveConstants.COUNTER_JUMP

        /** Saturating `base + CTL_COUNTER_MAX_FORWARD_JUMP` (a baseline already pinned
         *  near Long.MAX_VALUE by a pre-fix forgery must not overflow negative). */
        internal fun ctlCounterCeiling(base: Long): Long =
            if (base > Long.MAX_VALUE - CTL_COUNTER_MAX_FORWARD_JUMP) Long.MAX_VALUE
            else base + CTL_COUNTER_MAX_FORWARD_JUMP

        /** Bound on the RAM set of contacts owed a sealed-control catch-up drain. */
        private const val MAX_SEALED_CONTROL_CATCH_UPS = 256

        /**
         * The IMMUTABLE order half of the v2 ratchet-role rule for one contact —
         * `"1"` iff OUR pairing contribution sorts before the peer's
         * ([ratchetRoleOrderBit]). Written ONCE, inside the same transaction that
         * commits the contact (`PairingVault.savePairedContactV3` for the QR/paste
         * flow, `ReferralManager.finalizeFromPeerAccept` for the X25519 flow), from
         * values that are fixed at pairing and can never change afterwards.
         *
         * It holds NO key material: the two secret halves themselves are
         * deliberately NOT persisted (the vault already holds the derived
         * `sharedSecret`, which is the thing an attacker needs, and the ONLY fact
         * the role rule consumes from the halves is one bit of ordering). Storing
         * the bit rather than the halves is therefore strictly less material at
         * rest, travels in a move bundle without carrying pairing secrets off the
         * device, and is exactly as immutable.
         *
         * Absent ⇒ the legacy id-order rule ([ratchetSelfIsBob]), unchanged. Every
         * pairing made before this shipped, and every pairing with an old peer, is
         * in that state, so nothing is re-derived and nothing can break.
         * Per-contact, so it is in [ratchetMetaKeysForContact] and in
         * `MoveMetaPolicy`.
         */
        internal fun drRoleOrderKey(contactId: String) = "dr-roleord/$contactId"

        /**
         * What this peer's build was observed to be AT PAIRING —
         * `"1"` = it advertised role rule v2 ([ROLE_RULE_FIELD] = [ROLE_RULE_V2] in its
         * QR payload / referral accept), `"0"` = it did not, absent = never observed.
         *
         * WHY BOTH KEYS ARE REQUIRED. A role rule needs AGREEMENT, not strength: two
         * builds applying different rules to the same pairing land in exactly the
         * both-Bob / both-Alice collision the role binding exists to remove. So the
         * v2 rule is applied only when this reads `"1"` AND [drRoleOrderKey] is
         * present at the moment the role is first computed; anything else — `"0"`,
         * absent, unreadable, malformed — falls back to the id-order rule, which is
         * what the peer will be using. Absence is never an error and never a refusal.
         *
         * **`"0"` is a LATCH, and it is load-bearing.** The order bit is written only
         * by a build that has this change, and that build always learns the peer's
         * version in the SAME step (it must scan the peer's code to get the peer's
         * pairing contribution at all). So "order bit present, peer was v1" is a
         * complete, final observation — and if a later `inbox` announce were allowed
         * to upgrade it, this pairing would move to v2 while the PEER, whose own vault
         * has no order bit (its pairing predates the change), stays on the id rule
         * forever. That is a MIXED-VERSION PAIRING WHOSE OLD SIDE LATER UPGRADES, i.e.
         * an ordinary honest sequence, and it would manufacture the collision. So
         * [notePeerRoleRuleV2] only ever fills an ABSENT value; it never overwrites
         * `"0"`, and nothing downgrades a `"1"`.
         */
        internal fun drPeerRoleRuleV2Key(contactId: String) = "dr-rolerv2/$contactId"

        /**
         * The DURABLE pending-rotation marker for one (contact, direction)
         * INBOUND inbox — `cap-pend/{contactId}/{direction}` holding the CANDIDATE
         * new read capability. It is written BEFORE the rotation PUT leaves the
         * device, so a crash / killed process / lost response can never leave the
         * relay holding a capability this device has no copy of: the union
         * {record.cap, pending} always contains whatever the relay holds. Cleared
         * only when the candidate is proven live (committed onto the record) or
         * proven dead. It holds a LIVE capability, so it is purged with the contact
         * — see [ratchetMetaKeysForContact].
         */
        internal fun capPendingKey(contactId: String, direction: String) =
            "cap-pend/$contactId/$direction"

        /**
         * The inbound directions whose READ capability THIS device owns. The read
         * cap is the inbox OWNER capability (drain / `DELETE /inbox/{id}` / rotate
         * BOTH caps / push register), and the CONTROL inbox's is exactly as powerful
         * as the text inbox's — so anything that rotates or destroys one must cover
         * both. Single-sourced here for [MessageManager.resetRelayAccess] and
         * [deleteContactAndPurgeRelay].
         *
         * Adding a direction here does FOUR things at once, and every one of them is
         * mandatory: the `cap-pend/{id}/{direction}` marker joins
         * [ratchetMetaKeysForContact] (its trailing `map`), the relay
         * `DELETE /inbox/{id}` on a contact delete covers it
         * ([deleteContactAndPurgeRelay]), "Reset relay access" rotates its read cap
         * ([MessageManager.resetRelayAccess]) and the device move's post-import D4
         * rotation covers it (`MoveManager`).
         *
         * The 2.0 group inbox ([DIR_INBOUND_GRP]) is NOT here any more: 3.0 never
         * rotates, peeks, registers or drains it. A row an upgraded vault still holds
         * is removed (with a queued relay delete) by [V3FirstUnlock], and until then
         * the contact delete still covers it ([CONTACT_DELETE_READ_DIRECTIONS]).
         */
        internal val OWNED_READ_DIRECTIONS = listOf("inbound", DIR_INBOUND_CTL)

        /**
         * The inbound directions a CONTACT DELETE relay-deletes and whose
         * `cap-pend/` marker it purges: [OWNED_READ_DIRECTIONS] plus the 2.0 group inbox,
         * so a contact deleted before the first unlock removed its group inbox (or on a
         * vault where that clean-up could not run) still takes that relay inbox and
         * marker with it.
         */
        internal val CONTACT_DELETE_READ_DIRECTIONS = OWNED_READ_DIRECTIONS + DIR_INBOUND_GRP

        /** True iff [blob] is a ratchet wire blob (carries [RATCHET_WIRE_MAGIC]). */
        internal fun isRatchetWire(blob: ByteArray): Boolean =
            blob.size >= RATCHET_WIRE_MAGIC.size &&
                RATCHET_WIRE_MAGIC.indices.all { blob[it] == RATCHET_WIRE_MAGIC[it] }

        /**
         * How many total ATTEMPTS [mintInbox] makes at the whole handshake in the
         * face of TRANSIENT failures — a Tor transport hiccup (POST threw / code
         * <= 0) OR a relay 429 rate-limit. Tor round-trips drop often enough that a single
         * lost one shouldn't fail pairing, and a 429 means "slow down", not "give
         * up": 12 attempts ride out a bad-circuit window or a rate-limit burst,
         * with the backoff scaled per cause (6-12s for a 429 so its short window
         * clears; 1.5-5s for a Tor-drop). Re-grinding PoW across these retries
         * stays bounded by [MINT_TOTAL_POW_BUDGET_MS] (<=20s aggregate), so a
         * hostile relay can't 429-loop us into unbounded PoW — the budget, NOT a
         * terminal 429, is the anti-DoS guarantee. Genuinely terminal (not
         * retried): PoW timeout, hostile difficulty, caller abort, 507 inbox-limit.
         */
        private const val MAX_MINT_TRANSIENT_ATTEMPTS = 12

        /**
         * Aggregate PoW-grind budget for ONE [mintInbox] call, summed across
         * EVERY solvePow it runs (re-solves on a 400 + the solves wasted by
         * transient retries). Without it a hostile relay that 400s and/or drops
         * to force repeated grinds could cost MAX_MINT_TRANSIENT_ATTEMPTS ×
         * MAX_MINT_SOLVE_ATTEMPTS × POW_MAX_SOLVE_MILLIS ≈ 540s of CPU per mint;
         * this caps the SUM (each solve gets min(remaining, per-solve cap), and
         * once exhausted further solves time out immediately → terminal). Only
         * grind time counts — network round-trips and backoff sleeps don't — so
         * an honest mint that re-solves after several dropped round-trips
         * (a few seconds each on a multi-core grind) stays well under it.
         */
        private const val MINT_TOTAL_POW_BUDGET_MS = 20_000L

        /**
         * Per-POST transport budget for the inbox-mint handshake (seconds),
         * shorter than [DEFAULT_RELAY_HTTP_TIMEOUT_SECONDS] (60). A mint round-
         * trip is tiny (empty POST → 400 challenge; local PoW; tiny POST → 201)
         * and finishes in a few seconds over a healthy Tor circuit. On a cold/
         * half-open circuit the POST otherwise blocks the full 60s before the
         * transient-retry loop ([MAX_MINT_TRANSIENT_ATTEMPTS]) can re-fire — and
         * the iOS UI mints the set sequentially ([mintInboxPair]), so two inboxes
         * × 5 retries × 60s dominated the "Setting up inbox…" wait and blew the
         * e2e budget (the cold-Tor mint hang). Cancelling at 25s frees Tor to
         * attach the next attempt's fresh stream to a different circuit far
         * sooner, so an honest mint recovers on an early retry instead of
         * grinding dead 60s circuits; 25s still gives a healthy mint ~5×
         * headroom. Only the mint POSTs use this; send/poll/rotate keep 60s.
         */
        internal const val MINT_HTTP_TIMEOUT_SECONDS = 25

        /**
         * Warm-circuit gate before minting (Tor-resilience hardening). The mint
         * is the most expensive thing we do over Tor — a PoW grind plus two 25s
         * POSTs per inbox, retried up to [MAX_MINT_TRANSIENT_ATTEMPTS] — so firing
         * it BLINDLY into a cold/half-open circuit is what makes a referral accept
         * (which mints a PAIR) spin for many minutes: every POST blocks to its 25s
         * cap, the retry loop re-grinds, and 2 inboxes × 12 retries ≈ the whole
         * [ReferralManager] mint deadline before anything succeeds. A real user on
         * flaky Tor sees the same multi-minute "Connecting…" hang, so this is an
         * app problem, not a test one. [waitForRelayWarm] first proves the relay
         * is reachable with a CHEAP GET (no PoW, no rate-limit cost) on a SHORT
         * budget, and only then spends PoW + fires the mint POSTs — which then
         * reuse the just-warmed circuit (Tor keeps it usable for MaxCircuitDirti-
         * ness, far longer than the two back-to-back mints take). A probe gets
         * [WARM_PROBE_TIMEOUT_SECONDS] (shorter than a mint POST, so a dead circuit
         * is detected and re-probed faster than a wasted mint attempt); the gate
         * probes for at most [WARM_PROBE_MAX_WAIT_MS] then falls through to mint
         * regardless, so it can NEVER be slower than today's blind mint — it only
         * skips ahead when a good circuit appears, and gives up cheaply otherwise.
         */
        internal const val WARM_PROBE_TIMEOUT_SECONDS = 12
        internal const val WARM_PROBE_MAX_WAIT_MS = 90_000L

        /**
         * Control-channel poll cadence. IDLE is the privacy default — a jittered
         * 60–90 s loop with no fixed beacon for a traffic observer. FAST is used
         * ONLY while a group-membership convergence round-trip is in flight (this
         * device sent OR received control traffic within
         * [CONTROL_CONVERGENCE_WINDOW_MS]): a join→roster→resolve chain then
         * settles in seconds instead of paying a full idle interval PER HOP, so
         * member↔member resolution completes even over slow Tor (the cross:multi3
         * "group not fully resolved" hang). The burst tracks real activity that
         * already emits traffic, so it adds no distinguishable idle beacon; when
         * the exchange goes quiet the loop reverts to IDLE. Both platforms decide
         * via [controlPollDelayMs], so the cadence is identical.
         *
         * **FIX 3b (2026-09-16): IDLE was 25–45 s and is now 60–90 s.** On a
         * phone with ~16 contacts a steady-state sweep measured 13.9–15.6 s
         * (16 serial control peeks over one Tor circuit) on a ~34 s cadence —
         * ≈45 % of the whole foreground session spent inside a sweep. The
         * control channel's common case is an EMPTY inbox, and its payloads
         * (invites, rosters, announces, referral handshakes) tolerate far more
         * latency than text: they are durable on the relay for
         * [CONTROL_APPEND_TTL_SECONDS] and are redriven on this very sweep. Only
         * the IDLE half moves; the FAST window a convergence round-trip opens is
         * untouched, so a join→roster→resolve chain still settles in seconds.
         * A slower idle loop is also strictly BETTER for traffic analysis — the
         * same jitter spread over a longer period.
         */
        internal const val CONTROL_POLL_IDLE_BASE_MS = 60_000L
        internal const val CONTROL_POLL_IDLE_JITTER_MS = 30_000
        internal const val CONTROL_POLL_FAST_BASE_MS = 2_500L
        internal const val CONTROL_POLL_FAST_JITTER_MS = 2_500
        internal const val CONTROL_CONVERGENCE_WINDOW_MS = 60_000L

        /**
         * The ABSOLUTE ceiling on one fast EPISODE,
         * re-armable or not — the sibling of `GroupManager.UNRESOLVED_MEMBER_FAST_
         * WINDOW_MS`, same value and the same reasoning: a permanently
         * re-armed 2.5–5 s poll is a fixed Tor beacon (plus battery/data drain),
         * exactly the traffic signature the idle jitter exists to hide, and it
         * simultaneously disables the peek-before-drain for every contact.
         *
         * 10 minutes generously covers a real multi-hop join→roster→resolve
         * round-trip even over slow Tor. A genuine exchange never hits the ceiling
         * anyway, because every hop of it is PROGRESS (this device sends, or the
         * arrival moves group state) and progress re-anchors the episode — only
         * traffic that converges NOTHING can run the clock out. See
         * [isControlConverging].
         */
        internal const val CONTROL_FAST_EPISODE_MAX_MS = 10L * 60 * 1000

        /**
         * How many times a message POST ([sendEnvelope]) re-tries a TRANSPORT
         * drop (the POST threw or returned code <= 0 — a Tor circuit hiccup). A
         * dropped copy would otherwise vanish silently: GroupManager's fan-out
         * treats each member copy as independent and does NOT re-send a failed
         * one, so one bad circuit meant a member never got the message (the
         * cross:multi3 "0/1 received group bubbles" — only the iOS member, whose
         * copy dropped). Re-POSTing is idempotent: the monotonic counter is sealed
         * into the blob and persisted BEFORE the first attempt, so a duplicate
         * that both arrivals produce is rejected by the receiver's strict-
         * monotonic replay check. Only transport drops retry; any real HTTP
         * response (2xx/4xx/5xx) is terminal.
         */
        internal const val SEND_TRANSIENT_ATTEMPTS = 4

        /**
         * Wall-clock budget for the whole transient-retry loop. The loop runs
         * under the per-contact send lock, so its duration is also how long every
         * OTHER send to that contact waits. Checked BETWEEN attempts (an in-flight
         * request is never cut short — its bytes may already be at the relay), so
         * the real bound is this plus one HTTP timeout. Sized to let a slow-but-
         * alive circuit finish a couple of attempts while stopping a wedged one
         * from monopolising the lock for minutes.
         */
        internal const val SEND_TRANSIENT_BUDGET_MS = 90_000L

        /**
         * How close to its stamped `expiresAt` an inbox row must be before a
         * PROVEN-live relay response re-stamps it (see
         * [VaultDatabase.touchInboxExpiry]). Nothing gates on the column any more
         * ([selectOperationalInbox]), so this is data hygiene and is priced
         * accordingly: with a 365-day lifetime and a 30-day renewal window it costs
         * roughly ONE tiny single-column UPDATE per inbox per year — and zero vault
         * writes the rest of the time, because the check is a comparison on a row the
         * caller has already read. A vault that is already past its original stamp
         * repairs itself on the first successful operation after this ships.
         */
        internal const val INBOX_LEASE_RENEW_BEFORE_MS = 30L * 24 * 60 * 60 * 1000

        /**
         * Defense-in-depth cap on blobs processed per poll. The HTTP
         * layer bounds the response body size; this additionally bounds how
         * many blobs we base64-decode + AES-GCM-decrypt per drain so a hostile
         * relay stuffing the (size-capped) body with minimal blobs can't pin
         * the CPU. Legitimate drains are far smaller.
         */
        // Retrieve-ack: blobs past this cap are NOT_PROCESSED (never acked), so the
        // relay hands them back on the next drain instead of the tail being lost.
        internal const val MAX_BLOBS_PER_POLL      = 2048

        /** `GET /inbox/{id}` + this = lease, don't delete (docs/RELAY_SPEC.md). */
        internal const val RETRIEVE_LEASE_QUERY    = "?lease=1"

        // Retrieve-ack wire limits (relay `POST /ack`, docs/RELAY_SPEC.md): ≤ 64
        // items, ≤ 256 ids per item. The relay endpoint itself accepts a 256 KiB
        // body, but the reverse proxy in front of it caps EVERY request body at
        // 128 KiB (413 above that), and that is the limit that applies. The client
        // byte budget is 100 000 bytes — under the proxy's ceiling with margin (an id
        // is 22 chars + quotes + comma); a bigger ack would be refused by the proxy
        // and the blobs would come back as repeats.
        internal const val ACK_BATCH_MAX_ITEMS     = 64
        internal const val ACK_MAX_IDS_PER_ITEM    = 256
        internal const val ACK_BATCH_MAX_BODY_BYTES = 100_000
        private const val ACK_BODY_OVERHEAD_BYTES  = 32
        // Over-estimate of one item's fixed JSON in [ackBody]
        // (`{"id":…,"rc":…,"token":…,"delete":[]}`, quotes and the separating comma
        // = 41 bytes). The values are validated base64url / inbox ids, so
        // `jsonEscapeString` never lengthens them.
        internal const val ACK_ITEM_JSON_OVERHEAD_BYTES = 64
        // Two quotes and a comma per delete id.
        internal const val ACK_ID_JSON_OVERHEAD_BYTES = 3
        private const val ACK_CONTENT_TYPE         = "application/json"
        /** How long after an unconfirmed ack a duplicate is labelled "re-delivery". */
        private const val ACK_REDELIVERY_LABEL_WINDOW_MS = 10 * 60_000L
        private const val MAX_ACK_UNCONFIRMED      = 256

        /** Direct (non-group) control kind: in-band inbox announcement. */
        const val CONTROL_KIND_INBOX = "inbox"

        /** A received control kind longer than this is malformed and dropped (both
         *  receive paths); every real kind is a short fixed word. */
        internal const val MAX_CONTROL_KIND_CHARS = 16

        /** The shortest blob that can be valid AES-GCM: 12-byte IV + 16-byte tag. */
        private const val AES_GCM_MIN_BLOB_BYTES = 12 + 16

        // Randomised waits, as `base + secureRandomInt(spread)` ms (one CSPRNG draw).
        // Mint retry after a 429 / after a transport drop:
        private const val MINT_BACKOFF_RATE_LIMITED_BASE_MS = 6000L
        private const val MINT_BACKOFF_RATE_LIMITED_SPREAD_MS = 6000
        private const val MINT_BACKOFF_TRANSIENT_BASE_MS = 1500L
        private const val MINT_BACKOFF_TRANSIENT_SPREAD_MS = 3500
        // The warm-circuit gate's re-probe interval before a mint:
        private const val WARM_GATE_POLL_BASE_MS = 2000L
        private const val WARM_GATE_POLL_SPREAD_MS = 2000
        // Between transient re-POSTs of the same send bytes:
        private const val SEND_RETRY_BACKOFF_BASE_MS = 1000L
        private const val SEND_RETRY_BACKOFF_SPREAD_MS = 2000
        // Between consecutive relay requests of one sweep / relay purge (100–400 ms),
        // so a burst has no fixed-interval fingerprint:
        internal const val RELAY_REQUEST_JITTER_BASE_MS = 100L
        internal const val RELAY_REQUEST_JITTER_SPREAD_MS = 300

        /**
         * The pause before the next transient re-POST of a send. An attempt that failed FAST
         * (dead SOCKS port, refused connection) gets the jittered [backoffMs], so four attempts
         * do not burn in a few milliseconds. An attempt that failed only after at least the
         * longest backoff (a circuit that went silent until Tor closed it, a timeout) gets NONE:
         * the wait has already happened and the next attempt's connect is what makes Tor build
         * the replacement circuit. Measured 2026-12-05 on production: 9.0 s on a dead rendezvous
         * circuit, then 2.8 s of backoff with the new circuit ready after 0.9 s.
         */
        internal fun sendRetryPauseMs(failedAttemptMs: Long, backoffMs: Long): Long =
            if (failedAttemptMs >= SEND_RETRY_BACKOFF_BASE_MS + SEND_RETRY_BACKOFF_SPREAD_MS) 0L else backoffMs

        /** `base + secureRandomInt(spread)` — the one shape every wait above uses. */
        internal fun jitterMs(baseMs: Long, spreadMs: Int): Long = baseMs + secureRandomInt(spreadMs).toLong()

        // Channel-binding tag. Sealed INSIDE the AEAD envelope, it
        // records which of a pairing's inboxes a static-envelope blob was sent
        // for: "m" (main/text) or "c" (control). The receiver
        // drops a blob whose tag doesn't match the inbox it actually polled, so a
        // malicious relay cannot move an authentic blob from one inbox to another
        // (the channels keep INDEPENDENT counter spaces, so a cross-inbox splice
        // would otherwise pass the per-channel replay check → duplicate delivery
        // / misrouting). Tag is bound to the inbox ACTUALLY used (the RESOLVED
        // channel, not the requested one), since a pre-v7 peer with no control
        // inbox legitimately carries control on the main inbox.
        // Legacy senders omit it → the check is skipped (graceful).
        const val CHANNEL_TAG_MAIN = "m"
        const val CHANNEL_TAG_CTL = "c"

        // Direct (non-group) referral control kinds (referral.md). Relayed
        // through the introducer; carry only public keys + inbox offers, so the
        // introducer can't derive the introducees' shared key. Routed to
        // ReferralManager by the platform poller.
        const val CONTROL_KIND_REFERRAL_OFFER  = "ref-offer"
        const val CONTROL_KIND_REFERRAL_ACCEPT = "ref-accept"
        val DIRECT_REFERRAL_KINDS = setOf(CONTROL_KIND_REFERRAL_OFFER, CONTROL_KIND_REFERRAL_ACCEPT)

        /**
         * Direct (non-group) EPHEMERAL notice: "I just took a screenshot of this
         * conversation". Body-less — the pairwise channel it decrypted on IS the
         * attribution. Rides the CONTROL channel (so it never lands in the text
         * inbox the background peek sweep counts) and is applied receive-side into
         * an in-RAM pending list; it is NEVER surfaced as a [ReceivedMessage], so a
         * UI that renders nothing for it cannot show an empty bubble.
         *
         * Wire value is <= 16 chars — the control-kind length cap enforced on
         * receive below.
         */
        const val CONTROL_KIND_SCREENSHOT = "screenshot"

        /**
         * Direct (non-group) "I use Maximum" / "I no longer do" announcement (the Maximum
         * shield, [MaximumShield]). Body exactly `{"max":"1"}` / `{"max":"0"}`. Wire
         * value is <= 16 chars. An older build does not know it and drops it silently
         * (see [isKnownDirectControlKind]).
         */
        const val CONTROL_KIND_PLEVEL = "plvl"

        /**
         * Direct (non-group) "my secure channel with you is lost — pair again" notice
         * for a v3 pairing (docs/ratchet-bootstrap-plan.md §3.5). Body `{}`, ignored.
         * A CHATTY kind on the static envelope by necessity — the state that would seal
         * it is exactly what is gone — so a holder of an opened vault image can forge it;
         * the worst it buys is a "pair again" on this contact (a denial of service the
         * same image already allows by other means). Applied only to a v3 contact.
         * An older build does not know it and drops it (see [isKnownDirectControlKind]).
         */
        const val CONTROL_KIND_CHANNEL_LOST = "chlost"

        /**
         * The DIRECT (group-less) control kinds a receiver SURFACES or applies past
         * the "unknown direct control" guard. Single allowlist for BOTH receive
         * paths (the legacy static envelope and the ratchet), so the two can never
         * drift. [CONTROL_KIND_INBOX] is deliberately not here: it is handled ahead
         * of this check at both sites because it mutates vault state.
         *
         * FORWARD COMPAT: anything not in here is DROPPED SILENTLY (a warn log, no
         * bubble, no error, no throw). That is what makes adding a kind safe — a
         * build older than the kind classes it as unknown and drops it, which is
         * exactly what an old build does with [CONTROL_KIND_SCREENSHOT].
         */
        internal fun isKnownDirectControlKind(kind: String): Boolean =
            kind in DIRECT_REFERRAL_KINDS || kind == CONTROL_KIND_SCREENSHOT || kind == CONTROL_KIND_PLEVEL ||
                kind == CONTROL_KIND_CHANNEL_LOST

        /**
         * Ceiling on UNDRAINED direct screenshot notices held in RAM. A paired peer
         * is authenticated but not trusted: without a bound it could park unbounded
         * notices between two drains. Far above any honest use (a notice is a rare,
         * deliberate user action); the excess is dropped, never queued.
         */
        internal const val MAX_PENDING_SCREENSHOT_NOTICES = 32

        /**
         * CONTROL-channel inbox directions (v7). Each pairing now mints a
         * second inbox pair dedicated to control traffic (group invites/
         * rosters/joins/leaves + inbox announces). Unlike text inboxes —
         * drained only while their conversation is open, because unread
         * texts must stay on the relay — control inboxes are safe to drain
         * ANY time, which is what lets the background poller deliver group
         * invites to every member without anyone opening a conversation.
         * Counter spaces are separate per channel (the two are drained on
         * independent schedules; a shared space would false-reject
         * cross-channel reordering as replays).
         */
        const val DIR_OUTBOUND_CTL = "outbound-ctl"
        const val DIR_INBOUND_CTL  = "inbound-ctl"

        /**
         * The 2.0 GROUP-text inbox directions — the third pairwise pair, which 3.0 no
         * longer mints, announces, stores, drains, peeks, rotates or registers.
         * Kept ONLY so the clean-up can name old rows: the first unlock removes them
         * ([V3FirstUnlock]), a move import drops them, and a contact delete relay-deletes
         * our own one ([CONTACT_DELETE_READ_DIRECTIONS]). Never a send or drain target.
         */
        const val DIR_OUTBOUND_GRP = "outbound-grp"
        const val DIR_INBOUND_GRP  = "inbound-grp"

        /**
         * The relay's own `maxTtlSeconds` (7 days). Only used to CLAMP an
         * outbound `?ttl` so a caller can never widen retention past what the
         * relay would accept anyway (it coerces server-side) and can never put
         * anything but digits in the URL. Not a policy knob — the per-send
         * choice lives at the call site (see [REFERRAL_CONTROL_TTL_SECONDS]).
         */
        internal const val RELAY_MAX_TTL_SECONDS = 604_800L

        /**
         * The ONE retention value every CONTROL append
         * carries — group control (`GroupManager.membershipControlTtl`), the
         * referral handshake ([REFERRAL_CONTROL_TTL_SECONDS]), the inbox announce
         * and the 1:1 screenshot notice alike.
         *
         * It used to be per-KIND, and the `?ttl` is on the request line in the
         * CLEAR: `?ttl=604800` together with `X-No-Push: 1` was unique to a group
         * ROSTER or LEAVE, so a relay could point at one append and say "this is a
         * membership change to this recipient" without decrypting anything — and
         * then swallow exactly those. A single constant applied to every
         * control append removes the ttl from the classifier; the `X-No-Push` bit
         * that remains is inherent (the relay must be told not to wake the device)
         * and its semantics are deliberately UNCHANGED by this.
         *
         * Do not reintroduce a per-kind ttl. The cost of the uniform value is
         * retention, not confidentiality (the body is AEAD-sealed and padded), and
         * the staleness consequence is handled where it lands:
         * a screenshot notice expires on the RECEIVER's clock ([ScreenshotNoticeStore]).
         */
        internal const val CONTROL_APPEND_TTL_SECONDS = RELAY_MAX_TTL_SECONDS

        /**
         * The relay's own `maxBlobBytes` (64 KiB, `Config.maxBlobBytes`). Only used
         * to refuse an oversize "move to new device" chunk LOCALLY, before half an
         * export is on the wire — the relay refuses it too (413), on both a
         * `Content-Length` pre-check and the buffered body, with a strictly
         * greater-than comparison: a blob of EXACTLY this many bytes is accepted.
         * That is what makes [MoveConstants.CHUNK_PLAINTEXT_BYTES] (60 000) safe —
         * its sealed, padded chunk lands in the 64 KiB bucket, at or under this
         * ceiling. Not a policy knob: message traffic is bounded independently by
         * [MAX_PADDED_PAYLOAD_BYTES] and its padding buckets.
         */
        internal const val MOVE_MAX_BLOB_BYTES = 65_536

        /**
         * Rate limit on the "move freeze: refused …" log line (see [moveFrozen]).
         * A frozen phone whose poll loop outlived the platform teardown would
         * otherwise emit one line per contact per cycle into the in-app log
         * buffer; one line a minute is enough to see the gate is holding.
         */
        internal const val FROZEN_GATE_LOG_INTERVAL_MS = 60_000L

        // Cap the rendered length of a received message. The plaintext is already
        // bounded by the padding bucket (~128 KB), but a pathological single huge
        // line is still costly to lay out — truncate for display so an
        // authenticated peer can't lag/OOM the conversation UI on either platform.
        // Applied at the source so both UIs are covered.
        internal const val MAX_DISPLAY_MESSAGE_CHARS = 16_384
        internal fun capMessageForDisplay(text: String): String =
            if (text.length > MAX_DISPLAY_MESSAGE_CHARS)
                text.take(MAX_DISPLAY_MESSAGE_CHARS) + "…" else text
    }
}

/**
 * Rounds a millisecond timestamp down to the nearest minute boundary.
 * Defeats per-device clock-skew fingerprinting: a series of full-resolution
 * timestamps from the same sender forms a stable hardware fingerprint
 * (PETS 2018 / Murdoch 2005) that uniquely identifies the device. The bubble
 * UI only needs minute-level precision.
 */
internal fun roundTimestampToMinute(ms: Long): Long = (ms / 60_000L) * 60_000L

/**
 * True iff [contactId]'s vault state is from before the capability-protocol
 * migration, or is otherwise unusable. The contact is considered stale if
 * the INBOUND row is missing/invalid, or an OUTBOUND row exists but is
 * legacy/cap-less. A contact with a valid inbound and NO outbound row is NOT
 * stale — that is the instant-QR pairing's pending state (we showed our
 * secret-only code; the peer's inbox arrives via the in-band announce); see
 * [contactAwaitingPeerInbox]. Both [MessageManager.sendMessage] and
 * [MessageManager.pollMessages] refuse to act on stale rows; the UI badges
 * them with "tap to re-pair".
 */
fun contactNeedsRepair(vault: VaultDatabase, contactId: String): Boolean {
    val inbound  = vault.getInboxIdForContact(contactId, "inbound")
    val outbound = vault.getInboxIdForContact(contactId, "outbound")
    if (inbound == null) return true
    if (inbound.cap.isNullOrEmpty() || !isValidInboxId(inbound.inboxId)) return true
    if (outbound != null && (outbound.cap.isNullOrEmpty() || !isValidInboxId(outbound.inboxId))) return true
    return false
}

/**
 * True iff [contactId] is healthy but the peer's inbox has not arrived yet
 * (instant-QR pairing, waiting for the in-band announce). We can RECEIVE
 * from them; sending unlocks the moment the announce lands on a poll.
 */
fun contactAwaitingPeerInbox(vault: VaultDatabase, contactId: String): Boolean =
    !contactNeedsRepair(vault, contactId) &&
        vault.getInboxIdForContact(contactId, "outbound") == null

/**
 * True iff [contactId] is fully paired: healthy AND sendable. Group
 * membership requires this — invites/rosters/texts all need the outbound
 * channel.
 */
fun contactFullyPaired(vault: VaultDatabase, contactId: String): Boolean =
    !contactNeedsRepair(vault, contactId) &&
        vault.getInboxIdForContact(contactId, "outbound") != null

/**
 * True iff the one-time-bootstrap pairing with [contactId] has provably FAILED
 * (the two phones derived different keys — key confirmation, see
 * [MessageManager.pairingKeyConfirmationFailed]). The add-contact "waiting for the
 * peer" loops check it beside [contactFullyPaired] and show "pairing failed — start
 * again" instead of waiting forever. Never throws; false for a legacy contact.
 */
fun contactPairingFailed(vault: VaultDatabase, contactId: String): Boolean =
    MessageManager.pairingKeyConfirmationFailed(vault, contactId)

/**
 * Delete [contactId] locally AND destroy its two inbound inboxes on the
 * relay, so a user who deletes a contact does not leave live, drainable inboxes
 * (and a live push-registration target) parked on the relay for the inbox TTL.
 *
 * Ordering is the safety property:
 *
 *  1. SNAPSHOT the (inboxId, readCap) pairs first — the caps live in the rows the
 *     delete is about to erase.
 *  2. `vault.deleteContact` — the LOCAL delete is the gate. It is atomic on both
 *     platforms, so a throw means the contact and its inboxes are still fully
 *     intact and must NOT be relay-deleted (that would destroy a live channel the
 *     user still has). Deliberately not a `finally`.
 *  3. Only then, best-effort relay DELETEs, in CSPRNG-shuffled order with 100–400 ms
 *     jitter — the same traffic discipline [MessageManager.peekUnreadCounts] uses,
 *     so the burst isn't a recognisable "contact deleted" fingerprint.
 *
 * Returns whether the LOCAL delete succeeded; the relay cleanup is best-effort and
 * never gates it (the user's delete is never held hostage to Tor). Never throws —
 * it crosses the Swift bridge.
 *
 * [onLocalDeleted] fires the moment step 2 succeeds, BEFORE the relay round-trips,
 * so the UI can drop the row instantly instead of sitting on a wedged circuit.
 * (iOS drops the row optimistically at the tap and passes nothing.)
 */
/**
 * The write-ahead list of relay deletes owed for contacts deleted while no transport was up
 * (build spec 11.3). One vault key per inbox: `relay-purge/<inbox id>` = `<expiry ms>|<read
 * capability>`, or up to three `|`-separated read capabilities when the relay may hold any of
 * them (a relay-group read-capability rotation left pending: tried in order, the next one only
 * after a 404). Vault-wide (it outlives the contact
 * by design, so it is on no per-contact purge list), never moved, gone with the vault on a wipe, and each entry deleted once the
 * relay answered or after [LIFETIME_MS].
 */
internal object RelayPurgeQueue {
    const val PREFIX = "relay-purge/"
    const val LIFETIME_MS = 7L * 24 * 60 * 60 * 1000
    const val PER_SWEEP = 4
    fun key(inboxId: String) = PREFIX + inboxId
}

fun deleteContactAndPurgeRelay(
    vault: VaultDatabase,
    messageManager: MessageManager?,
    contactId: String,
    onLocalDeleted: (() -> Unit)? = null,
): Boolean {
    val targets = mutableListOf<Pair<String, String>>()
    for (direction in MessageManager.CONTACT_DELETE_READ_DIRECTIONS) {
        val rec = try {
            vault.getInboxIdForContact(contactId, direction)
        } catch (_: Exception) { null } ?: continue
        val cap = rec.cap
        if (!cap.isNullOrEmpty() && isValidInboxId(rec.inboxId) && isValidCapability(cap)) {
            targets.add(rec.inboxId to cap)
        }
    }
    // 3.0 (build spec 11.3): with no transport (the older-pairing sweep at session start),
    // the relay deletes are written ahead, BEFORE the local delete, and run by the control
    // sweep once the transport is up ([MessageManager.runQueuedRelayPurges]). A failed write
    // keeps the contact (the caller tries again later), so nothing is left unowed.
    if (messageManager == null && targets.isNotEmpty() && V3FirstUnlock.hasStarted(vault)) {
        try {
            val expiresAt = currentTimeMillis() + RelayPurgeQueue.LIFETIME_MS
            vault.withTransaction {
                for ((inboxId, cap) in targets) vault.putMeta(RelayPurgeQueue.key(inboxId), "$expiresAt|$cap")
            }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "relay purge not queued — contact kept: ${e::class.simpleName}")
            return false
        }
    }
    try {
        vault.deleteContact(contactId)
    } catch (e: Exception) {
        platformLogWarn(LOG_TAG, "deleteContact failed — skipping relay cleanup: ${e::class.simpleName}")
        return false
    }
    try { onLocalDeleted?.invoke() } catch (_: Exception) { /* UI hook, never fatal */ }
    if (messageManager == null || targets.isEmpty()) return true
    targets.secureShuffle()
    for ((index, target) in targets.withIndex()) {
        if (index > 0) sleepMillis(MessageManager.jitterMs(MessageManager.RELAY_REQUEST_JITTER_BASE_MS, MessageManager.RELAY_REQUEST_JITTER_SPREAD_MS))
        try {
            messageManager.deleteInbox(target.first, target.second)
        } catch (_: Exception) { /* best effort — the orphan simply expires */ }
    }
    return true
}

