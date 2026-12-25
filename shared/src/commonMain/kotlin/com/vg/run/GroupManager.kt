package com.vg.run

import kotlin.concurrent.Volatile
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

// ---------------------------------------------------------------------------
// GroupManager — the session's one entry point for groups and the control sweep.
//
// Groups are relay groups in roster format 8 (GroupV2*.kt, GroupV3*.kt; contract
// docs/relay-groups-wire.md): the façade below routes every group call to
// [GroupV2Manager], and a group id with no relay-group record is refused. The
// pairwise fan-out groups of 2.0 are gone: V3FirstUnlock removes their data at the
// first unlock and nothing here can create, read or send one.
//
// The class also hosts what every contact needs and the platforms already call
// through it: the control sweep ([pollAllControls]; referral controls, inbox
// announces, the sealed relay-group kinds), the 1:1 conversation polls, the
// contact unread sweep and the connect-time prime, and the screenshot notices.
//
// Messages stay ephemeral (never persisted). NO-PARK: what a screen's poll fetches
// is shown in that screen and is never held for another conversation.
// ---------------------------------------------------------------------------

class GroupManager private constructor(
    private val vault: VaultDatabase,
    private val v2Presence: GroupV2Presence,
    // Provider, not instance: MessageManager is recreated on Tor reconnect.
    private val messageManager: () -> MessageManager?,
) {
    /** The one public constructor: both platforms build it through [createSessionManagers]. */
    constructor(vault: VaultDatabase, messageManager: () -> MessageManager?) :
        this(vault, GroupV2Presence(vault), messageManager)

    companion object {
        private const val TAG = "GroupManager"

        /** `strings_shared.xml` keys for the client-synthesised departure notices
         *  (`%1$s` = member alias) and the alias fallback. See relayDeparture. */
        const val NOTICE_LEFT_KEY = "group_notice_left"
        const val NOTICE_REMOVED_KEY = "group_notice_removed"
        const val NOTICE_MEMBER_FALLBACK_KEY = "group_notice_member_fallback"
        /** Relay group: "a message you sent may not have been delivered" (no argument). */
        const val NOTICE_SEND_NOT_DELIVERED_KEY = "group_notice_send_not_delivered"
        /** Relay group: "%1$s joined the group." (the member's name as this phone draws it, contract 6.2). */
        const val NOTICE_JOINED_KEY = "group_notice_joined"
        /** Relay group: "%1$s is now the admin." (the new admin's name as this phone draws it). */
        const val NOTICE_NEW_ADMIN_KEY = "group_notice_new_admin"
        const val NOTICE_NEW_ADMIN_SELF_KEY = "group_notice_new_admin_you"

        /** Relay group: a member with no contact and no introduction offer, "Member %1$d" (slot + 1). Contract 6.2 step 3. */
        const val MEMBER_UNNAMED_KEY = GroupV2Manager.MEMBER_UNNAMED_KEY
        /** Relay group: this phone's own entry in a member list or notice, "You". */
        const val MEMBER_SELF_KEY = GroupV2Manager.MEMBER_SELF_KEY

        /** The removed "last used nickname" singleton (contract 6.1): no longer written, deleted when found. */
        internal const val LEGACY_RELAY_GROUP_NICK_META = "grp_v2nick"

        /** At most one background relay-group sweep per this interval. */
        internal const val RELAY_GROUP_SWEEP_MIN_INTERVAL_MS = 45_000L
        /** Push wake: how long after it began the relay-group peek may still take tag / ask blobs off an inbox. */
        internal const val RELAY_GROUP_WAKE_ABSORB_BUDGET_MS = 8_000L

        /** A sweep "in flight" for longer than this is treated as lost (a launcher that dropped it). */
        internal const val RELAY_GROUP_SWEEP_STALE_MS = 10L * 60 * 1000

        /**
         * Ceiling on UNDRAINED screenshot notices held per conversation IN RAM. A
         * member is authenticated but not trusted; without a bound one could park
         * unbounded notices in RAM (and hand the UI an unbounded render list)
         * between two drains. Far above honest use — a screenshot notice is a rare,
         * deliberate user action — and the excess is dropped, never queued.
         *
         * [ScreenshotNoticeStore.MAX_PER_CONVERSATION] is the same bound on the
         * DURABLE side (there the oldest row is evicted rather than the newest
         * dropped, so the vault always holds the most recent notices).
         */
        internal const val MAX_PENDING_SCREENSHOT_NOTICES_PER_CONVERSATION = 16

        /**
         * How many CONSECUTIVE steady sweeps may answer UNKNOWN for a contact's text
         * inbox while its contact dot is still carried ([contactUnreadSweep]). Long
         * enough to ride out a transient peek failure (one Tor timeout, a 429, a
         * cap-rotation 404), short enough that an inbox which never answers again
         * stops holding a dot: 3 idle cycles is ~3–5 minutes.
         */
        internal const val MAX_UNKNOWN_UNREAD_CARRY = 3

        /**
         * Requests in flight during [primeUnreadCounts], and simultaneously the
         * CEILING its `maxConcurrency` argument is clamped to — a caller may ask for
         * fewer, never more.
         *
         * Three, not "as many contacts as there are": fully concurrent request bursts
         * over Tor's single constrained circuit were tried (the concurrent
         * inbox mint) and REVERTED as observably unreliable — on a physical device the
         * cheap warm-gate GET reached the relay while the concurrent requests failed
         * for minutes. Both platforms also open a FRESH stream per request (no
         * connection pooling), so every extra in-flight peek is another rendezvous for
         * one circuit to carry. Three is the compromise: a large win over the fully
         * sequential sweep, far short of a burst that trips the same failure.
         */
        internal const val PRIME_CONCURRENCY = 3

        /**
         * Control-inbox `/peek`s in flight during a STEADY-STATE control sweep.
         * Same number and the same reasoning as
         * [PRIME_CONCURRENCY]: three is a large win over a fully sequential
         * sweep and far short of a burst that trips Tor's single circuit.
         *
         * Measured motivation: `control poll done: 6-20 contacts in 13.9 / 15.6 /
         * 15.3 / 15.5 s` on a ~34 s cadence — 16 contacts × (≈0.9 s peek +
         * 100–400 ms jitter), i.e. ≈45 % of the foreground session inside a
         * sweep, against `1-5 contacts in 0.7 s` on a smaller phone.
         *
         * ONLY THE PEEK FANS OUT. The DRAIN stays strictly sequential even when
         * the peek is parallel, because a drain is vault-heavy
         * (`pollControlMessages` reads rows, persists anti-replay counters,
         * applies inbox announces, steps the ratchet) and `DatabaseManager` /
         * `IosVaultDatabase` thread-safety under genuinely concurrent access is
         * unproven on both platforms — the same rule
         * [primeUnreadCounts]/[MessageManager.peekInboxRef] already follow. The
         * common case is an EMPTY control inbox, so the peek phase is where
         * essentially all of the latency lives.
         */
        internal const val CONTROL_PEEK_CONCURRENCY = 3

        /**
         * Per-request stagger (ms, uniform 0..this) inside the parallel peek
         * phase. The steady-state sweeps jitter 100–400 ms BETWEEN contacts
         * because a REPEATING background sweep could otherwise be aligned across
         * cycles by an observer (see [primeUnreadCounts], which is exempt only
         * because it fires once). That reason does not go away when the peeks
         * run three at a time, so each peek still starts at a CSPRNG-drawn
         * offset; the sweep is simply three times denser.
         */
        internal const val CONTROL_PEEK_JITTER_MS = 400

        /**
         * The [ConversationBuffers] screen buffers
         * hold DECRYPTED plaintext between a screen's poll and that screen's take
         * (POLL-HANDOFF-1). Without a ceiling an authenticated peer (any paired contact, or a group
         * co-member) could park an unbounded amount of plaintext in RAM by sending
         * texts into a conversation the victim never opens, eventually escaping every
         * `catch (e: Exception)` on the poll path with an `OutOfMemoryError`. Both a
         * per-key ceiling and a global ceiling, far above any honest backlog (the
         * relay only retains 24h of traffic).
         */
        internal const val MAX_PENDING_CONTENT_PER_KEY = 256
        internal const val MAX_PENDING_CONTENT_TOTAL = 1024

        /** Hard cap on group size — IRL-paired groups are small by design,
         *  and the cap bounds the roster size. */
        const val MAX_GROUP_MEMBERS = 64

        /** Cap a peer-supplied group name for display sanity. */
        const val MAX_GROUP_NAME_CHARS = 64

        // Invite-flood bounds for relay-group invites. An invite only parks until the
        // user answers (the consent gate), but one paired contact could still spam
        // them: cap how many invites ONE contact can have parked at once, and rate-limit
        // invites per contact per window. Both sit far above real use.
        internal const val MAX_FORCED_GROUPS_PER_CONTACT = 8
        internal const val INVITE_RATE_WINDOW_MS = 60L * 60 * 1000   // 1 hour
        internal const val MAX_INVITES_PER_WINDOW = 8
        private const val INVITE_RL_META_PREFIX = "grp_inv_rl:"

    }

    // -----------------------------------------------------------------------
    // In-memory SCREEN buffers (POLL-HANDOFF-1). Keyed by the screen whose poll
    // fetched the item — never by "the conversation the item belongs to"
    // (NO-PARK). Session-scoped, never persisted.
    // -----------------------------------------------------------------------

    // Sink for direct referral control messages drained alongside group
    // controls (set by the platform layer to ReferralManager::handleControl).
    // GroupManager stays agnostic — it just forwards by kind.
    var onReferralControl: ((senderContactId: String, kind: String, body: String) -> Unit)? = null

    // Fired ONCE per control sweep, right after the transport check and before any
    // inbox is touched (set by SessionManagers to ReferralManager::runMaintenance).
    // The referral handshake's TTL GC and its two bounded redrive obligations need
    // a cadence with a live transport; this is that loop, and reusing it keeps
    // ReferralManager free of a timer of its own. GroupManager stays agnostic.
    var onControlSweep: (() -> Unit)? = null

    // Fired from inside [contactUnreadSweep], on the sweep's thread, when the relay-group
    // dots have been set from the peek and the in-group looks (a lease and its release per
    // group, each of which can hang for the transport's timeout) are about to start. Both
    // platforms read [groupUnreadCounts] only when the sweep has returned, so without this
    // the peek's dot reaches no screen before the looks are done, and never in a session
    // that ends inside one (review of 36a882e, 2026-12-02). Set by the platform control
    // loop to "publish [groupUnreadCounts] now, if this session is still the open one".
    // Not fired when no look is needed: the sweep then returns at once.
    @Volatile
    var onRelayGroupUnreadPeeked: (() -> Unit)? = null

    // The block set (iOS Block feature — Android ships none, so the
    // default empty set is correct there). The control channel must honor Block
    // exactly as the text peek already does (peekUnreadCounts): a blocked contact's
    // control inbox is NOT polled (severs the polling relationship, not just the
    // display), and any invite / referral-offer / inbox-announce that nonetheless
    // reaches ingest (e.g. via a shared group's member poll) from a blocked sender
    // is dropped before it can surface a modal or mutate the vault. Set by the
    // platform layer to BlockStore.blockedOrUnknown().
    //
    // G-03: the provider answers NULL when the list could not be read (unknown), which is
    // not the same as an empty list. The receive paths below keep their documented
    // best-effort bound ([blockedContactsSafe]: unknown filters nothing, so a read failure
    // cannot stop receiving). A SEND that the block set must keep away from a blocked
    // co-member asks [blockedContactsKnown] and does not go out while the answer is unknown.
    var blockedContacts: (() -> Set<String>?) = { emptySet() }

    /** The block set, or null when it could not be read (a throwing provider counts as unknown). */
    private fun blockedContactsKnown(): Set<String>? =
        try { blockedContacts() } catch (e: Exception) {
            platformLogWarn(TAG, "blockedContacts provider failed: ${e::class.simpleName}"); null
        }

    private fun blockedContactsSafe(): Set<String> = blockedContactsKnown() ?: emptySet()

    // Clock seam for the two connection-log pass timers ([pollAllControls],
    // [primeUnreadCounts]), so a unit test can assert their seconds exactly.
    internal var clockMs: () -> Long = { currentTimeMillis() }

    // Conversation screen buffers and RAM screenshot notices: see [ConversationBuffers]
    // (one lock; NO-PARK is defined in its header).
    private val buffers = ConversationBuffers()

    // The DURABLE side of screenshot notices (the RAM side is [ConversationBuffers]):
    // one bounded, self-expiring `_meta` row per received notice, so a notice drained by the background control sweep is
    // still there when the user next opens that conversation. Holds no cache, so it
    // takes no part in [scrubInMemory]. See ScreenshotNoticeStore.kt for the format,
    // the purge coupling and the fail-soft rule.
    private val screenshotStore = ScreenshotNoticeStore(vault)

    /**
     * TRANSITION-latched "no transport" logging. A missing MessageManager (Tor down /
     * being rebuilt) makes every drain a silent no-op — and for a 1:1 TEXT inbox, which
     * is only ever drained from its open conversation, that silent skip IS the stall:
     * the relay holds the message (peek keeps reporting pending>0) and nothing ever
     * retrieves it. So it must be logged. But the callers are HOT — the 1:1 poll loops
     * run at ~1 Hz (iOS has no transport guard at all) and the group loops every few
     * seconds — so logging per call would emit ~1 line/s into the 2000-entry LogBuffer
     * ring and evict the Tor/relay lines that are the actual diagnostic payload (on iOS
     * that ring is the only log surface). Log the EDGE instead: once when transport
     * goes away, once when it returns.
     */
    private var noTransportLogged = false

    private fun transport(where: String): MessageManager? {
        val mgr = messageManager()
        if (mgr == null) {
            if (!noTransportLogged) {
                noTransportLogged = true
                platformLogWarn(TAG, "$where skipped — no transport (nothing is draining; waiting for Tor)")
            }
        } else if (noTransportLogged) {
            noTransportLogged = false
            platformLog(TAG, "transport back — draining resumed")
        }
        return mgr
    }

    // One-shot connect-time unread prime ([primeUnreadCounts]) — at most one pass
    // may be in flight. A Tor reconnect re-wires the transport and can re-fire the
    // prime while the previous pass is still working through its permits, and two
    // live primes are 2 × [PRIME_CONCURRENCY] streams on one circuit, i.e. exactly
    // the burst the concurrent-mint lesson bounds. A SyncLock-guarded flag rather than an
    // atomic: commonMain has no atomics here, which is why every other cross-thread
    // field in this file is lock-guarded too. Deliberately NOT cleared by
    // [scrubInMemory] — it is not sensitive state, and clearing it under a live pass
    // would re-admit the second prime this exists to stop.
    private val primeLock = SyncLock()
    private var primeInFlight = false

    // MUTUAL EXCLUSION for the CONTROL SWEEP: a second [pollAllControls] (a platform
    // loop re-wired on a Tor reconnect while the previous sweep is still running) must
    // not drain the same control inboxes at once. Two concurrent drains of one inbox double the "a response lost on a cold circuit
    // destroys those invites/rosters for good" exposure, and race the per-contact
    // anti-replay counter persist (safe only because it re-reads under the row lock and
    // clamps monotonically — not something to lean on deliberately).
    //
    // The second caller SKIPS rather than waits: the work is already being done by the
    // holder, and a control sweep can block for MINUTES on a cold circuit, so waiting
    // would park the poll loop (and its push re-sync + unread publish) behind it. A
    // SyncLock-guarded flag rather than an atomic, matching [primeInFlight] — commonMain
    // has no atomics here.
    private val controlSweepLock = SyncLock()
    private var controlSweepInFlight = false

    // Set when relay-group work outside the drain itself changed what the UI shows (a
    // relay-group control applied, the relay-group sweep moved a roster); CONSUMED (and
    // cleared) by the next [pollAllControls]. Both platform loops nudge their
    // vault-observing UIs off pollAllControls' return value — that is what makes an
    // applied invite surface a group row with NO navigation. Holds
    // one boolean, no ids: nothing sensitive, but it is cleared in [scrubInMemory]
    // anyway so a torn-down session cannot hand a stale nudge to the next one.
    private val controlNudgeLock = SyncLock()
    private var pendingControlNudge = false


    // Departure notices already posted this session (groupId → memberIds), so a
    // member's exit is announced exactly once even when two relay events describe it.
    private val departureLock = SyncLock()
    private val departureAnnounced = mutableMapOf<String, MutableSet<String>>()

    // Guards [relayInvites] (the relay-group invites parked for consent, refreshed off
    // the main thread) and the per-contact invite admission. Both platforms read
    // [pendingInvites] from the main thread every 4 s, so the lock stays CHEAP: no vault
    // write and no vault scan is ever made while it is held.
    private val pendingInviteLock = SyncLock()

    init {
        // RÚN-06: expired screenshot notices go at session start too, not only on the
        // control sweep — the sweep needs a live transport, so a session that never
        // reached the relay (no Tor, a move-frozen old phone) never pruned them. Local
        // vault reads/deletes only; never throws.
        pruneExpiredScreenshotNotices()
    }

    /** THE TAKE for a group screen: everything its polls fetched plus its system
     *  notices, in arrival order. RAM-only, non-suspending. */
    fun takeGroupScreenItems(groupId: String): List<GroupMessage> = buffers.takeGroupScreenItems(groupId)

    // -----------------------------------------------------------------------
    // "Screenshot taken" notices (see ScreenshotNotice.kt). ONE surface for both
    // contexts: the 1:1 notice is applied by MessageManager (never surfaced as a
    // message) and collected from there; a relay group's notice arrives on the group's
    // delivery inbox and is buffered by [relayEventNotices].
    // -----------------------------------------------------------------------

    /**
     * Moves any 1:1 notices the TRANSPORT has collected into the per-conversation
     * buffers. Called from every poll entry point and from
     * [drainScreenshotNotices], so a notice drained on the background control
     * sweep survives a later MessageManager rebuild (Tor reconnect) instead of
     * dying with the transport instance.
     *
     * ALSO the PERSIST point for the 1:1 leg: each collected notice is written to
     * the vault ([screenshotStore]) before it is buffered, which is what makes it
     * survive the session teardown that follows every backgrounding. The write is a
     * no-throw fail-soft — a refusal (iOS locked keybag) only costs durability, and
     * the RAM buffer below still serves an open conversation.
     *
     * The alias is resolved HERE, from the vault, at collection time — the wire
     * carries no sender field, and no alias is ever persisted. A notice whose
     * contact has since been deleted is dropped (there is no conversation left to
     * render it in), and a BLOCKED contact's notice is dropped too: the block set
     * must silence every surface, and the transport has no view of it (mirrors
     * [ingest]'s backstop).
     *
     * Both the vault write and [ConversationBuffers.bufferScreenshotNotice] run OUTSIDE any lock we hold
     * — [SyncLock] is non-reentrant on iOS, and a SQLCipher write under the buffers' lock
     * would serialise every other buffer behind the database.
     */
    private fun collectDirectScreenshotNotices() {
        val drained = messageManager()?.drainDirectScreenshotNotices() ?: return
        if (drained.isEmpty()) return
        val blocked = blockedContactsSafe()
        for (n in drained) {
            if (n.contactId in blocked) continue
            val alias = vault.getContact(n.contactId)?.alias ?: continue
            val stored = screenshotStore.record(
                conversationId = n.contactId,
                isGroup = false,
                senderContactId = n.contactId,
                senderClaimedTakenAtMs = n.claimedTakenAt,
            )
            val receivedAt = stored?.receivedAt ?: n.receivedAt
            buffers.bufferScreenshotNotice(
                ScreenshotNotice(
                    conversationId = n.contactId,
                    isGroup = false,
                    senderContactId = n.contactId,
                    senderAlias = alias,
                    timestamp = stored?.takenAt
                        ?: ScreenshotNoticeStore.clampTakenAt(n.claimedTakenAt, receivedAt),
                    receivedAt = receivedAt,
                    expiresAt = receivedAt + SCREENSHOT_NOTICE_TTL_MS,
                )
            )
        }
    }

    /**
     * THE LOAD-ON-OPEN SURFACE, and the non-destructive twin of
     * [drainScreenshotNotices]: every UNEXPIRED persisted notice for one
     * conversation, oldest first. [conversationId] is a contactId for a 1:1 and a
     * groupId for a group.
     *
     * Repeatable — it returns the same rows until they expire — so a UI calls it
     * ONCE when the conversation opens and then appends new arrivals through the
     * existing drain on each poll tick. Never call it per tick: it scans and parses
     * the `ssn:` namespace.
     *
     * Aliases are resolved here from the vault (never persisted), and a BLOCKED
     * sender's notices are filtered out, so the block set silences this surface too.
     * A group notice from a since-deleted contact renders with the localized member fallback; a 1:1 notice with no contact row is dropped, since
     * there is no conversation left to render it in.
     *
     * Touches the vault — background dispatcher only, like the polls. Never throws.
     */
    fun screenshotNotices(conversationId: String): List<ScreenshotNotice> {
        val stored = try {
            screenshotStore.list(conversationId)
        } catch (e: Exception) {
            platformLogWarn(TAG, "screenshot notice load failed: ${e::class.simpleName}")
            return emptyList()
        }
        if (stored.isEmpty()) return emptyList()
        val blocked = blockedContactsSafe()
        return stored.mapNotNull { s ->
            if (s.senderContactId in blocked) return@mapNotNull null
            val alias = vault.getContact(s.senderContactId)?.alias
                ?: if (s.isGroup) platformString(NOTICE_MEMBER_FALLBACK_KEY) else return@mapNotNull null
            ScreenshotNotice(
                conversationId = s.conversationId,
                isGroup = s.isGroup,
                senderContactId = s.senderContactId,
                senderAlias = alias,
                timestamp = s.takenAt,
                receivedAt = s.receivedAt,
                expiresAt = s.expiresAt,
            )
        }
    }

    /**
     * Drops every expired (or undecodable) persisted screenshot notice, across all
     * conversations. There is NO dedicated timer: this runs once from `init` (session
     * start, no transport needed — RÚN-06) and rides the background control sweep
     * (wired in `createSessionManagers`), and [screenshotStore] additionally prunes the
     * touched conversation on every write and every load. Never throws.
     */
    fun pruneExpiredScreenshotNotices() {
        try {
            screenshotStore.pruneExpired()
        } catch (e: Exception) {
            platformLogWarn(TAG, "screenshot notice prune failed: ${e::class.simpleName}")
        }
    }

    // Deletes every `grp_inv_rl:<contactId>` row whose stamps are ALL outside the
    // invite rate window. Such a row admits exactly like an absent one (the window
    // discards every stamp in it), so deleting it changes no admission; it only
    // stops the time a contact last sent an invite from staying on disk after the
    // window. A row with a live stamp is left byte-for-byte as it is. Rides the
    // control sweep (wired in `createSessionManagers`); never throws.
    //
    // The delete is made under [pendingInviteLock] (the lock [inviteAllowed] runs
    // under) and only if the row still holds the value that was judged stale, so a
    // stamp an invite charged meanwhile is never dropped. The scan itself runs
    // outside the lock: the main-thread poll takes it every 4 s.
    fun pruneStaleInviteRateWindows() {
        try {
            val now = clockMs()
            for (key in vault.metaKeys()) {
                if (!key.startsWith(INVITE_RL_META_PREFIX)) continue
                val seen = vault.getMeta(key) ?: continue
                if (!RollingWindow.isSpent(seen, now, INVITE_RATE_WINDOW_MS)) continue
                pendingInviteLock.withLock {
                    if (vault.getMeta(key) == seen) vault.deleteMeta(key)
                }
            }
        } catch (e: Exception) {
            platformLogWarn(TAG, "invite rate-window prune failed: ${e::class.simpleName}")
        }
    }

    /**
     * THE PER-TICK SURFACE for the UI leg. Returns (and clears) the screenshot
     * notices BUFFERED for one conversation — [conversationId] is a contactId for a
     * 1:1 and a groupId for a group.
     *
     * Destructive with respect to the RAM buffer only, and that is unchanged: the
     * caller renders each notice once as it arrives. The notices it returns have
     * ALSO been persisted (by [collectDirectScreenshotNotices] for a 1:1, by the
     * relay-group drain for a group), so re-opening the conversation still shows them —
     * [screenshotNotices] is the non-destructive load-on-open surface.
     *
     * Cheap on a poll tick (one lock; collecting from the transport is a no-op
     * when nothing arrived) but it may touch the VAULT to resolve an alias and to
     * persist a freshly arrived notice, so call it from the same background context
     * as the polls — never the main thread.
     */
    fun drainScreenshotNotices(conversationId: String): List<ScreenshotNotice> {
        collectDirectScreenshotNotices()
        return buffers.drainScreenshotNotices(conversationId)
    }

    /** THE TAKE for a 1:1 screen: its 1:1 texts, in arrival order. RAM-only, non-suspending. */
    fun takeDirectScreenItems(contactId: String): List<DirectItem> = buffers.takeDirectScreenItems(contactId)

    /**
     * A drain that failed because the vault CLOSED under it is session teardown,
     * not a fault. Android's `lockSession` cancels the poll jobs but a blocking relay
     * or SQL call already in flight finishes against the closed handle. Quiet
     * then; a failure with the vault still open stays a warning.
     */
    private fun drainFailed(what: String, e: Exception) {
        if (vault.isOpen) platformLogWarn(TAG, "$what failed: ${e::class.simpleName}")
        else platformLog(TAG, "$what skipped — vault closed (session teardown)")
    }

    /**
     * Scrub every in-memory buffer that can hold
     * decrypted CONTENT (message text in the [ConversationBuffers]; group names and
     * inviter aliases in [relayInvites]) or social-graph ids ([departureAnnounced], the
     * relay-group dots). The platform layer
     * "clears" this state by nulling its GroupManager reference on lock AND on panic
     * wipe, but nulling a reference only makes the old instance GC-eligible — it does NOT
     * zero the still-resident maps while the process is deliberately kept alive on the
     * deniability screen, so a live/AFU RAM image recovers the plaintext. Emptying the
     * collections drops every reference to that plaintext (String contents are immutable
     * and cannot be overwritten in place). Idempotent; each lock is taken
     * SEQUENTIALLY, never nested (SyncLock is non-reentrant on iOS).
     *
     * WHO MUST CALL THIS: the platform teardown sites, immediately BEFORE `groupManager
     * = null` — Android `RunViewModel.performEmergencyWipe()` + `onCleared()`, iOS
     * `IosAppController.lock()` + `emergencyWipe()`.
     */
    fun scrubInMemory() {
        // Message text and the RAM screenshot notices (aliases + contactIds); the
        // DURABLE `ssn:` rows are untouched — see [ConversationBuffers.scrub]. It also
        // SEALS the buffers (RÚN-05): a poll that still holds this instance (iOS detached
        // poll tasks capture it) and finishes after the lock can no longer park plaintext
        // here. Safe because this instance is never used again after its scrub — both
        // platforms drop it right after.
        buffers.scrub()
        // The contact-dot carry's unknown-peek streaks: contactIds, same class.
        unknownPeekLock.withLock { unknownTextPeekStreak.clear() }
        departureLock.withLock { departureAnnounced.clear() }
        // Not sensitive (one boolean) — cleared so a nudge latched just before the
        // session ended cannot fire a spurious UI re-query on the next one.
        // [controlSweepInFlight] is deliberately NOT cleared, for the same reason
        // [primeInFlight] is not: clearing it under a live sweep would re-admit the
        // second concurrent drain it exists to stop.
        controlNudgeLock.withLock { pendingControlNudge = false }
        // FAST-cadence condition: screen keys carry groupIds (social-graph state, same
        // class as the maps above) and a locked session has no screen.
        clearGroupConversationForeground()
        // Relay groups: fence every in-flight write and wipe the chain keys and pair-key
        // caches in RAM, then the façade's own RAM (invites, dots, ids).
        GroupV2ContactGain.clearNudge(contactGainNudge)
        v2AbsorbLock.withLock { v2AbsorbedAt.clear() }
        try { v2?.scrubInMemory() } catch (e: Exception) {
            platformLogWarn(TAG, "relay group scrub failed: ${e::class.simpleName}")
        }
        pendingInviteLock.withLock { relayInvites.clear() }
        v2UnreadLock.withLock { v2Unread.clear() }
        v2Presence.scrub()
    }

    /** Count of decrypted texts this session's buffers hold (RÚN-05 tests). */
    internal fun heldTextCountForTest(): Int = buffers.heldTextCount()

    private fun clearGroupConversationForeground() {
        groupConversationForegroundLock.withLock {
            groupConversationForegroundKeys.clear()
            groupConversationForeground = false
        }
    }

    // -----------------------------------------------------------------------
    // Polling entry points — one per screen type. Blocking I/O — call from a
    // background dispatcher.
    // -----------------------------------------------------------------------

    /** A 1:1 conversation's TEXT-inbox drain in persist mode, routed to this screen's
     *  buffer; its acks go out as one POST after what it returned was routed (the
     *  screens' uncommitted twin is [pollDirectPending]). */
    private fun drainTextInbox(mgr: MessageManager, contactId: String) {
        val acks = MessageManager.AckBatch()
        try {
            val text = try {
                mgr.pollChannelAcking(contactId, MessageManager.Chan.MAIN, acks)
            } catch (e: Exception) {
                drainFailed("text drain", e)
                emptyList()
            }
            ingest(contactId, text, bufferAll = true)
        } finally {
            mgr.flushAcks(acks)
        }
    }

    // -----------------------------------------------------------------------
    // POLL-HANDOFF-1: a conversation poll PARKS what it drains; the
    // screen TAKES it in a separate, synchronous step.
    //
    // A conversation poll (before the leasing relay: a DESTRUCTIVE relay drain) also
    // steps the ratchet, so once it has run, the RAM copy it produced is the ONLY copy of each message.
    // It is not handed back as the poll's RETURN VALUE because both platforms run
    // the poll as a blocking call off the UI, awaited by a cancellable consumer
    // (Android: `async(Dispatchers.IO)` inside the screen's `LaunchedEffect`; iOS: a
    // detached task awaited by the view's poll task through `awaitDrain`). A
    // blocking HTTP read does not stop on cancellation, so a consumer that goes away
    // mid-poll would leave the drain to complete, consume the blobs, and return its
    // messages to nobody — permanent, silent loss. It needs only a slow circuit plus
    // ordinary navigation (on Android opening Group Info is a separate NavHost
    // destination, which disposes the conversation's composition).
    //
    // So the hand-off has NO window: [pollGroupIntoBuffer] /
    // [pollDirectIntoBuffer] leave EVERYTHING they drain in the polling SCREEN's RAM
    // buffer ([ConversationBuffers], capacity-bounded, scrubbed with the
    // session), and the screen collects with [takeGroupScreenItems] /
    // [takeDirectScreenItems] — RAM-only,
    // non-suspending, issued on the UI thread with nothing cancellable between that
    // take and the append to the visible list. A consumer that is gone simply never
    // takes; the messages stay parked and surface on the next poll of that
    // conversation (and a group's OWN items light its dot meanwhile — see
    // [groupUnreadCounts]). [pollGroup] / [pollDirect] keep their list-returning contract
    // as `IntoBuffer + drain`, in the same order (parked first, then fresh).
    //
    // What it does NOT change: the relay traffic (same GETs, same order), the
    // ratchet/anti-replay handling, the routing of OTHER conversations' traffic, and
    // the screen-buffer ceilings — a single poll that drained more than
    // [MAX_PENDING_CONTENT_PER_KEY] messages for ONE conversation evicts its
    // oldest beyond that. 256 is far above any honest backlog of an OPEN
    // conversation (it polls every few seconds), and an unbounded return value would
    // itself be the unbounded-buffer shape.
    // -----------------------------------------------------------------------

    /** Poll for a 1:1 conversation: returns this screen's items (untaken + fresh).
     *  A UI consumer that can be cancelled mid-poll must use
     *  [pollDirectIntoBuffer] + [takeDirectScreenItems] instead — see POLL-HANDOFF-1. */
    fun pollDirect(contactId: String): List<DirectItem> {
        pollDirectIntoBuffer(contactId)
        return takeDirectScreenItems(contactId)
    }

    /** POLL-HANDOFF-1: [pollDirect]'s drain, with every item it produces left in
     *  this 1:1 screen's buffer for the caller to take with [takeDirectScreenItems].
     *  Blocking I/O — background dispatcher only. */
    fun pollDirectIntoBuffer(contactId: String) {
        // Polling a 1:1 means its conversation is OPEN, so its persisted notices are
        // seen and their unseen term leaves the contact dot. Deliberately ahead of
        // the transport check: the user is looking at the conversation whether or not
        // Tor is up, and marking seen only clears a dot — it never drops a notice.
        // Cheap in the steady state (one key scan, zero writes once all are seen).
        // The same reason stamps the read for the contact dot ([ReadStamps]):
        // an unread peek that started before this poll must not light it again.
        ReadStamps.markRead(contactId)
        screenshotStore.markSeen(contactId)
        val mgr = transport("pollDirect") ?: return
        // POLL-HANDOFF-1: everything goes to this screen's buffer.
        drainTextInbox(mgr, contactId)
        // Any 1:1 screenshot notice this drain applied at the transport is now
        // buffered for its conversation (see collectDirectScreenshotNotices).
        collectDirectScreenshotNotices()
        // Again once the drain has returned: a peek that started while it was in
        // flight may have counted the texts this drain just took.
        ReadStamps.markRead(contactId)
    }

    /** Poll for a relay group's conversation: returns this screen's items (untaken +
     *  fresh). A UI consumer that can be cancelled mid-poll must use
     *  [pollGroupIntoBuffer] + [takeGroupScreenItems] instead — see POLL-HANDOFF-1. */
    fun pollGroup(groupId: String): List<GroupMessage> {
        pollGroupIntoBuffer(groupId)
        return takeGroupScreenItems(groupId)
    }

    /** POLL-HANDOFF-1: [pollGroup]'s drain of the group's delivery inbox, with every
     *  item it produces left in this group screen's buffer for the caller to take
     *  with [takeGroupScreenItems]. A group id that is not a relay group is ignored.
     *  Blocking I/O — background dispatcher only. */
    fun pollGroupIntoBuffer(groupId: String) {
        if (!servesRelayGroup(groupId)) return
        screenshotStore.markSeen(groupId)
        drainRelayGroupIntoBuffer(groupId)
        markGroupRead(groupId)
    }

    // -----------------------------------------------------------------------
    // Retrieve-ack: the conversation screens' UNCOMMITTED polls.
    //
    // POLL-HANDOFF-1 above exists because a destructive drain made the RAM copy the
    // only copy. With the leasing relay a drain is not destructive: these polls decrypt
    // WITHOUT persisting the ratchet / anti-replay state and return a
    // [PendingDrain] — the screen shows its messages and THEN commits (persist +
    // ack). A screen that goes away before commit loses nothing: nothing was
    // persisted or acked, the relay re-delivers after its lease, the blobs decrypt
    // again. The items are RETURNED (never parked in the screen buffer). Items an
    // earlier path already parked in the screen's buffer (a background-routed text,
    // system notices) are returned first and removed from the buffer only on commit.
    // -----------------------------------------------------------------------

    /**
     * The 1:1 screen's poll ([pollDirectIntoBuffer]'s drain), uncommitted: this
     * contact's TEXT inbox, one drain group. Blocking I/O — background dispatcher only.
     */
    fun pollDirectPending(contactId: String): PendingDrain<DirectItem> {
        // The conversation is open: an unread peek that started before this poll must
        // not light its contact dot again ([ReadStamps], see pollDirectIntoBuffer).
        ReadStamps.markRead(contactId)
        screenshotStore.markSeen(contactId)
        val mgr = transport("pollDirect") ?: return buffers.parkedDirectOnly(contactId, null)
        val drainGroup = Any()
        val parts = mutableListOf<MessageManager.PendingPart>()
        val text = try { mgr.pollChannelPendingOutcome(contactId, MessageManager.Chan.MAIN, drainGroup) } catch (e: Exception) {
            drainFailed("text drain", e); MessageManager.DrainOutcome.EMPTY
        }
        text.part?.let { parts.add(it) }
        val items = ingest(contactId, text.messages)
        collectDirectScreenshotNotices()
        // Again once the drain has returned (a peek in flight meanwhile may have
        // counted the texts it took).
        ReadStamps.markRead(contactId)
        return buffers.parkedDirectOnly(contactId, mgr, items, parts)
    }

    /**
     * The group screen's poll of a relay group's delivery inbox, uncommitted ([pollRelayGroupPending]).
     * A group id that is not a relay group yields only what its screen buffer holds.
     * Blocking I/O — background dispatcher only.
     */
    fun pollGroupPending(groupId: String): PendingDrain<GroupMessage> =
        if (servesRelayGroup(groupId)) pollRelayGroupPending(groupId)
        else buffers.parkedGroupOnly(groupId, null)

    /**
     * Drains every contact's CONTROL inbox and applies what arrives: referral
     * controls, inbox announces and the sealed relay-group kinds. The platform layer
     * runs it on a jittered background loop while the vault is unlocked. Control
     * inboxes are safe to drain any time (no relay-retention requirement, unlike
     * texts). Blocking — background dispatcher only.
     * The drain is PEEK-FIRST — see the rationale at the loop below. Delivery
     * semantics are unchanged: only a peek that positively answered "0 queued"
     * skips a drain, and every uncertain answer still drains.
     *
     * @return true when at least one control batch was drained this sweep.
     * The platform layer uses this to nudge vault-observing UIs (e.g. the
     * contact list) to re-query — an applied invite must surface a group row
     * WITHOUT navigation, which is the whole point of the control channel.
     */
    fun pollAllControls(): Boolean {
        val mgr = transport("control sweep") ?: return false
        if (!vault.isOpen) return false  // session teardown already closed the vault — nothing to sweep into
        // Consume the pre-drain's latch FIRST, and report it even on the skip path
        // below: it describes control traffic that has ALREADY been applied to the
        // vault, so the UI nudge it stands for is owed either way.
        val latchedNudge = controlNudgeLock.withLock {
            val v = pendingControlNudge
            pendingControlNudge = false
            v
        }
        if (!beginControlSweep("control sweep")) return latchedNudge
        // Pass timer for the closing panel line below.
        val startedAtMs = clockMs()
        try {
            // Referral housekeeping rides this sweep (TTL GC + the bounded accept /
            // relay redrives). Never fatal to the sweep. Deliberately NOT run by the
            // prime's pre-drain: it is this loop's housekeeping cadence, and firing its
            // redrives inside the connect burst would only add traffic there.
            try { onControlSweep?.invoke() } catch (e: Exception) {
                platformLogWarn(TAG, "control-sweep hook failed: ${e::class.simpleName}")
            }
            // Never poll a blocked contact's control inbox — mirrors the
            // text peek's `it.contactId !in blockedContactIds`. Skipping the fetch both
            // stops the invite/offer/announce from ever being ingested AND severs the
            // ongoing polling relationship the block is supposed to end.
            val blocked = blockedContactsSafe()
            val contacts = vault.getAllContacts()
                .filter { it.contactId !in blocked }
                .secureShuffled().toMutableList()
            // The Add-contact scan-back screen is waiting on ONE contact's in-band
            // announce (a full sweep over a dozen contacts takes ~20 s; the scan-back
            // screen should not wait on it). Peek it first; the
            // rest keeps the shuffled order. Only while that screen is showing.
            mgr.pairingAwaitingContactId()?.let { cid -> contacts.moveToFront { it.contactId == cid } }
            val nudge = drainControlInboxes(mgr, contacts, allowConcurrency = true) || latchedNudge
            // Upgrade in place: a hello still owed this session goes now, with no drain (an
            // empty control inbox is never drained, so waiting for one could wait for good).
            try { mgr.serviceOwedUpgradeHellos(contacts.map { it.contactId }) } catch (e: Exception) {
                platformLogWarn(TAG, "owed hellos not serviced: ${e::class.simpleName}")
            }
            // Relay groups (v2): resume written-ahead steps, the admin duties and the
            // post-move rotation — after the control drains and on their own launcher,
            // single-flight and rate-limited, so a slow relay can never hold this sweep.
            scheduleRelayGroupSweep()
            // Connection-log panel: ONE line per PASS, at the end — never one per
            // contact. This sweep drains N control inboxes sequentially over the same
            // (at connect time, cold) circuit the health probe is trying to use; without
            // this line a whole sweep is invisible in the panel, which at connect time is
            // tens of seconds before the first probe line. COUNTS AND SECONDS ONLY — never a
            // contact id, an inbox id or an alias.
            ConnectionLog.append(
                ConnectionLog.Kind.RELAY,
                "control poll done: ${contacts.size} contacts in ${formatSeconds(clockMs() - startedAtMs)} s",
                ConnectionLog.Code.CONTROL_POLL_PASS,
            )
            return nudge
        } finally {
            endControlSweep()
        }
    }

    /**
     * Admits ONE control sweep at a time; see [controlSweepInFlight] for why the loser
     * skips instead of waiting. Returns true when the caller now HOLDS the sweep and
     * must therefore call [endControlSweep] in a `finally`.
     */
    private fun beginControlSweep(where: String): Boolean {
        val admitted = controlSweepLock.withLock {
            if (controlSweepInFlight) false else { controlSweepInFlight = true; true }
        }
        if (!admitted) platformLogWarn(TAG, "$where skipped — a control sweep is already in flight")
        return admitted
    }

    private fun endControlSweep() = controlSweepLock.withLock { controlSweepInFlight = false }

    /**
     * The per-contact control drain shared by the background sweep ([pollAllControls])
     * and the connect-time prime's pre-drain ([primeUnreadCounts]). Callers pass the
     * contact set they want covered (already blocked-filtered and shuffled) and MUST
     * hold the sweep ([beginControlSweep]). Returns true when at least one control
     * batch was drained — or a pending contact's inbox announce landed.
     *
     * [allowConcurrency] is the parallel-peek gate, and it is FALSE for the connect-time
     * pre-drain: that pass shares a COLD circuit with the health probe, and the
     * connect-time reveal (ConnectReveal) depends on it staying sequential (see the panel-line
     * comment in [pollAllControls]). The background sweep passes true and the
     * per-sweep decision is then [controlPeekConcurrency]'s.
     *
     * [prePeeked] is the BATCH-peek path: the connect-time prime has
     * already learned these contacts' control-inbox depths in its single
     * `POST /peek`, so it hands the answered map straight in and NO peek of any kind
     * is issued here. It feeds exactly the `peeked != null` branch the bounded peek
     * fan-out ([peekControlInboxesBounded]) already produces, so the delivery semantics are identical and
     * unchanged: **only a positively answered 0 may skip a drain**, and a contact
     * that is merely ABSENT from the map is UNKNOWN and drains.
     */
    private fun drainControlInboxes(
        mgr: MessageManager,
        contacts: List<ContactRecord>,
        allowConcurrency: Boolean = false,
        prePeeked: Map<String, Int>? = null,
    ): Boolean {
        // PEEK-FIRST. A control drain WAS destructive at the relay (it deleted what it
        // returned at request-handling time, so a response lost on a cold/wedged
        // circuit destroyed those invites/rosters/announces for good — since the
        // retrieve-ack lease it costs a re-delivery instead) and is expensive on
        // a cold circuit — and the overwhelmingly common case is an EMPTY control
        // inbox. One cheap non-destructive [MessageManager.peekControlPending] tells
        // us which case we are in.
        //
        // Skipped entirely while CONVERGING: a join→roster→resolve chain is in flight,
        // so traffic is expected and the probe would just add a round-trip per hop to
        // the exchange the fast window exists to accelerate. Decided ONCE per sweep so
        // every contact in a cycle is treated alike (and so the relay sees a uniform
        // request shape across the sweep). An unreadable answer falls back to TRUE =
        // drain unconditionally, i.e. exactly the pre-peek behaviour.
        val converging = try { mgr.isControlConverging() } catch (_: Exception) { true }
        val firstRelayAnswerSeen =
            try { mgr.hasCompletedRelayRoundTrip() } catch (_: Exception) { false }
        val concurrency = controlPeekConcurrency(
            contactCount = contacts.size,
            converging = converging,
            firstRelayAnswerSeen = firstRelayAnswerSeen && allowConcurrency,
        )
        // The whole PEEK phase up front, three in flight, when this is a
        // steady-state sweep. `null` = the phase did not run (or could not), and the
        // per-contact serial peek below is then used exactly as before — never a
        // silent "assume empty". [prePeeked] (the connect-time BATCH peek) short-
        // circuits it with an already-answered map of the same shape.
        val peeked = prePeeked
            ?: if (concurrency > 1) peekControlInboxesBounded(mgr, contacts, concurrency) else null
        var anyReceived = false
        var drains = 0
        // Retrieve-ack: ONE `POST /ack` per sweep (≤ 64 inboxes per body), sent after
        // every drained control batch has been applied — persist, apply, then ack.
        val acks = MessageManager.AckBatch()
        try {
            for ((index, c) in contacts.withIndex()) {
                if (peeked != null) {
                    // ABSENT = UNKNOWN = DRAIN. `peeked` holds only the contacts whose
                    // peek POSITIVELY answered; a 404 / 429 / timeout / unreadable body,
                    // a contact with no control inbox and a snapshot that skipped the
                    // row are all simply missing from it.
                    // A contact whose DEFERRED sealed control is due (hold expired, or a
                    // retry requested by a text drain) drains anyway — the drain is what
                    // retries / ages out the deferral. A merely-held deferral does not.
                    if (peeked[c.contactId] == 0 && !hasDeferredSealedControl(mgr, c.contactId)) continue
                    // The peeks are done and were jittered inside the fan-out; only a
                    // DRAIN is still a request, so only a drain pays the inter-request
                    // sleep. Paying it per CONTACT here would spend 16 × 250 ms on
                    // contacts that are not going to make a request at all — which is a
                    // large share of what the parallel peek removes.
                    if (drains > 0) sleepMillis(100L + secureRandomInt(300).toLong())
                    drains++
                } else {
                    if (index > 0) sleepMillis(100L + secureRandomInt(300).toLong())
                    // UNKNOWN (null) DRAINS. Only a peek that positively answered "0 queued"
                    // may skip the drain; a 404 / 429 / timeout / unreadable body says nothing
                    // about what is waiting, and treating it as empty would starve control
                    // delivery behind a transient failure (the drain also still owns the
                    // relay-loss 404 bookkeeping).
                    if (!converging) {
                        val pending = try {
                            mgr.peekControlPending(c.contactId)
                        } catch (e: Exception) {
                            platformLogWarn(TAG, "control peek failed: ${e::class.simpleName}")
                            null
                        }
                        // Nothing queued → nothing to drain, and nothing can have changed
                        // this contact's awaiting state either (an announce arrives only
                        // through a drain), so the transition check below is moot as well.
                        if (pending == 0 && !hasDeferredSealedControl(mgr, c.contactId)) continue
                    }
                }
                // An inbox announce is applied as a vault side-effect INSIDE the poll
                // and is never returned as a surfaced message, so the drain below can
                // look empty even though a pending contact just became ready. Snapshot
                // the awaiting state around the poll to catch that transition.
                val wasAwaiting = contactAwaitingPeerInbox(vault, c.contactId)
                val received = try {
                    mgr.pollChannelAcking(c.contactId, MessageManager.Chan.CTL, acks)
                } catch (e: Exception) {
                    platformLogWarn(TAG, "control poll failed: ${e::class.simpleName}")
                    continue
                }
                if (received.isNotEmpty()) {
                    anyReceived = true
                    ingest(c.contactId, received, bufferAll = true, background = true)
                }
                // Peer's inbox just landed (awaiting → ready) with no surfaced message:
                // still a meaningful drain, so the UI re-queries and "Waiting for their
                // inbox…" clears in place — the whole point of the control channel.
                if (wasAwaiting && !contactAwaitingPeerInbox(vault, c.contactId)) {
                    anyReceived = true
                }
            }
        } finally {
            mgr.flushAcks(acks)
        }
        // The control sweep is the path a 1:1 screenshot notice normally arrives
        // on (no conversation need be open) — move what the transport applied into
        // the per-conversation buffers.
        collectDirectScreenshotNotices()
        return anyReceived
    }

    /**
     * How many control-inbox `/peek`s a sweep may keep in flight. Pure, so
     * the gate is unit-pinnable without a relay.
     *
     * 1 (= strictly sequential) in three cases, each of them
     * load-bearing:
     *  - **CONVERGING.** The peek is skipped entirely in that state, so there is
     *    nothing to fan out; every contact drains, and a drain is vault-heavy and
     *    stays serial.
     *  - **BEFORE THE FIRST RELAY ANSWER.** The connect-time sweep shares a COLD
     *    circuit with the health probe, and the connect-time reveal (ConnectReveal)
     *    depends on it staying sequential — a three-wide burst onto a circuit that has not
     *    answered once is exactly the 6a0c138 failure. The caller additionally
     *    forces this false for the prime's pre-drain, which IS the connect-time
     *    sweep. [MessageManager.hasCompletedRelayRoundTrip] is the monotonic latch
     *    the rest of the app already reads for "the relay answered".
     *  - **FEWER THAN TWO CONTACTS.** Nothing to parallelise, and it keeps a
     *    one-contact device on a code path that is byte-for-byte what it was.
     */
    private fun hasDeferredSealedControl(mgr: MessageManager, contactId: String): Boolean =
        try { mgr.sealedControlDrainDue(contactId) } catch (_: Exception) { false }

    internal fun controlPeekConcurrency(
        contactCount: Int,
        converging: Boolean,
        firstRelayAnswerSeen: Boolean,
    ): Int =
        if (converging || !firstRelayAnswerSeen || contactCount < 2) 1 else CONTROL_PEEK_CONCURRENCY

    /**
     * The BOUNDED-PARALLEL peek phase of a steady-state control sweep.
     *
     * Returns contactId → count for the peeks that POSITIVELY ANSWERED, and null
     * when the phase did not run at all (nothing resolvable to peek, or it failed) —
     * which sends the caller back to the per-contact serial peek. An answered 0 is
     * the ONLY thing that may skip a drain, so a contact that is merely missing from
     * the map is UNKNOWN and drains, exactly as a null from
     * [MessageManager.peekControlPending] does.
     *
     * Four properties, each load-bearing:
     *  - **SNAPSHOT FIRST, THEN FAN OUT.** Every vault read/write of the phase — the
     *    contact row, the read-cap reconcile, the inbound-ctl row — happens in
     *    [MessageManager.inboundControlPeekTargets] on THIS thread before any worker
     *    exists; the workers run [MessageManager.peekControlRef], which touches no
     *    vault. `DatabaseManager` / `IosVaultDatabase` thread-safety under genuinely
     *    concurrent access is unproven on both platforms and must not gain a second
     *    concurrent caller.
     *  - **THE DRAIN NEVER FANS OUT.** `pollControlMessages` persists counters,
     *    applies announces and steps the ratchet; it stays on the sweep's own thread.
     *  - **BOUNDED AND JITTERED.** [CONTROL_PEEK_CONCURRENCY] permits, and every peek
     *    still starts at a CSPRNG offset ([CONTROL_PEEK_JITTER_MS]) because this is a
     *    REPEATING sweep an observer could otherwise align across cycles.
     *  - **NEVER THROWS.** A control sweep that threw would cross the Swift bridge as
     *    an uncatchable error; anything unexpected degrades to null → the serial
     *    path.
     */
    private fun peekControlInboxesBounded(
        mgr: MessageManager,
        contacts: List<ContactRecord>,
        concurrency: Int,
    ): Map<String, Int>? = try {
        val targets = mgr.inboundControlPeekTargets(contacts.map { it.contactId })
        if (targets.isEmpty()) {
            null
        } else {
            val answered = mutableMapOf<String, Int>()
            val answerLock = SyncLock()
            runBlockingIo {
                val gate = Semaphore(concurrency.coerceIn(1, CONTROL_PEEK_CONCURRENCY))
                coroutineScope {
                    for (target in targets) {
                        launch(ioDispatcher) {
                            // Stagger OUTSIDE the permit, so a permit is only ever
                            // held for an actual request.
                            delay(secureRandomInt(CONTROL_PEEK_JITTER_MS).toLong())
                            gate.withPermit {
                                val n = try {
                                    mgr.peekControlRef(target)
                                } catch (e: Exception) {
                                    platformLogWarn(TAG, "control peek failed: ${e::class.simpleName}")
                                    null
                                }
                                if (n != null) answerLock.withLock { answered[target.contactId] = n }
                            }
                        }
                    }
                }
            }
            answered
        }
    } catch (e: Exception) {
        platformLogWarn(TAG, "control peek fan-out failed: ${e::class.simpleName}")
        null
    }

    /**
     * An arming condition for the FAST control-poll cadence:
     * "a group conversation is open in the foreground". The others are a control
     * SEND (the persistent window), control traffic received this cycle and the
     * Add-contact scan-back screen ([MessageManager.notePairingAwaitingPeer]).
     *
     * **Why.** A passive member that never sends anything learns of a kick, an admin
     * handoff or a re-add only on its next IDLE sweep (60–90 s). Measured on test phones:
     * an admin hand-off surfaced after 210 s, a member-count change after 81 s — and
     * users see the same lag on the screen where it matters most.
     *
     * **Trade-off, stated plainly.** While a group
     * conversation is on screen the device polls the control channel every 2.5–5 s
     * instead of 60–90 s. The TEXT channel already polls every 1–2 s inside an open
     * conversation, so the extra control peek barely changes the traffic shape a relay
     * or network observer sees; and the condition ends WITH THE SCREEN — it is not a
     * timer, so it cannot be re-armed by anything a peer sends, and it dies on lock,
     * wipe and background (which tears the session down on both platforms).
     *
     * **What it deliberately does NOT do.** It is OR-ed into the per-cycle
     * `convergingNow` argument of [MessageManager.controlPollDelayMs] at the two
     * platform loops ONLY. It never arms the persistent convergence window, so
     * [MessageManager.isControlConverging] stays false and the peek-before-drain
     * stays ON for every contact (an unconditional drain on every 2.5 s
     * sweep is exactly the hazard the episode cap exists for). It does not touch
     * [hasUnresolvedMembers] or its bounds. 1:1 conversations do not set it.
     *
     * Keyed by SCREEN, not a bare boolean: Android's Compose navigation can dispose
     * the conversation AFTER the group-info screen it navigated to has already
     * composed (and SwiftUI may deliver a duplicate onAppear), so a single boolean
     * would be cleared by the departing screen while its successor is still visible.
     * Each surface passes a stable key (e.g. "conv:<groupId>"); the flag is "any key
     * present". Set/clear are idempotent. RAM-only; cleared by [scrubInMemory].
     */
    fun setGroupConversationForeground(screenKey: String, open: Boolean) {
        groupConversationForegroundLock.withLock {
            if (open) groupConversationForegroundKeys.add(screenKey)
            else groupConversationForegroundKeys.remove(screenKey)
            groupConversationForeground = groupConversationForegroundKeys.isNotEmpty()
        }
    }

    /** @see setGroupConversationForeground — read once per control-poll cycle and once
     *  per idle-sleep slice by both platform loops; a lock-free volatile read. */
    fun isGroupConversationForeground(): Boolean = groupConversationForeground

    private val groupConversationForegroundLock = SyncLock()
    private val groupConversationForegroundKeys = mutableSetOf<String>()
    @Volatile
    private var groupConversationForeground = false

    /**
     * Routes a batch of decrypted messages from [contactId]'s inbox. NO-PARK —
     * nothing is held for another conversation:
     *  - a 1:1 text is an item of the 1:1 screen with this contact;
     *  - a direct referral control goes to ReferralManager;
     *  - a sealed relay-group control kind goes to the relay-group code;
     *  - anything else naming a group (the 2.0 fan-out groups' texts and controls)
     *    is dropped: no such group exists on 3.0.
     * [bufferAll] hands the 1:1 items to the screen's buffer (POLL-HANDOFF-1) instead
     * of returning them. [background] is the control sweep (no screen): MessageManager
     * already drops every non-control blob on the control inbox, so a text can only
     * reach here through an unforeseen path — it goes to its 1:1 screen buffer rather
     * than being destroyed.
     */
    internal fun ingest(
        contactId: String,
        received: List<ReceivedMessage>,
        bufferAll: Boolean = false,
        background: Boolean = false,
    ): List<DirectItem> {
        // Backstop: a blocked contact's traffic must never apply a
        // control (referral-offer / inbox-announce / relay-group kind) or surface a
        // message, regardless of which poll path reached here. pollAllControls already
        // skips blocked inboxes; this guards every other caller.
        if (contactId in blockedContactsSafe()) {
            // Count-only: the relay already deleted these at fetch.
            if (received.isNotEmpty()) platformLogWarn(TAG, "ingest: blocked contact — dropped ${received.size} drained message(s)")
            return emptyList()
        }
        val direct = mutableListOf<DirectItem>()
        for (rm in received) {
            val gid = rm.groupId
            if (gid == null) {
                routeDirect(contactId, rm, bufferAll || background, direct)
                continue
            }
            val kind = rm.controlKind
            if (kind != null && kind in MessageManager.GROUP_V2_CONTROL_KINDS) {
                // They can only have arrived sealed: the transport drops a
                // static-envelope copy. (A blocked sender never gets here.)
                routeRelayGroupControl(contactId, gid, kind, rm.controlBody ?: "")
            } else {
                platformLogWarn(TAG, "drop: old-style group item")
            }
        }
        return direct
    }

    /** [ingest] route 1: a message with no group id — a direct referral control
     *  (handed to ReferralManager) or a 1:1 text. */
    private fun routeDirect(contactId: String, rm: ReceivedMessage, toBuffer: Boolean, direct: MutableList<DirectItem>) {
        // Direct referral control (referral.md) — hand to ReferralManager
        // via the sink rather than buffering it as a 1:1 text.
        val ck = rm.controlKind
        if (ck != null && ck in MessageManager.DIRECT_REFERRAL_KINDS) {
            try { onReferralControl?.invoke(contactId, ck, rm.controlBody ?: "") }
            catch (e: Exception) { platformLogWarn(TAG, "referral control failed: ${e::class.simpleName}") }
            return
        }
        val item = DirectItem(contactId, rm.text, rm.timestamp, rm.dedupeId, blobKey = rm.blobKey)
        if (toBuffer) buffers.toDirectScreen(contactId, item) else direct.add(item)
    }

    // -----------------------------------------------------------------------
    // The group façade. Every group call routes to the relay-group code
    // ([GroupV2Manager]); a group id that is not a relay group — or whose kind cannot
    // be read right now — is refused (false / nothing sent). Blocking (vault +
    // network) — background dispatcher only.
    // -----------------------------------------------------------------------

    /** True only on POSITIVE evidence that [groupId] is a relay group this session can
     *  serve; an unreadable answer is false (the call is refused, never applied blind). */
    private fun servesRelayGroup(groupId: String): Boolean = v2Presence.state(groupId) == true && v2 != null

    /** Sends a group text ([sendRelayGroupMessage]: one post, the relay fans it out). */
    fun sendGroupMessage(groupId: String, text: String): GroupSendResult =
        if (servesRelayGroup(groupId)) sendRelayGroupMessage(groupId, text) else GroupSendResult(0, 0)

    /** Tells the group that we just took a screenshot of it. BEST-EFFORT and
     *  FIRE-AND-FORGET: a failure must never reach the conversation as an error. */
    fun sendGroupScreenshotNotice(groupId: String) {
        if (servesRelayGroup(groupId)) sendRelayGroupScreenshotNotice(groupId)
    }

    /**
     * RÚN-07: one screenshot, one notice per conversation whose text was in the
     * captured screen's list — the open conversation plus the origin of every row from
     * another conversation (see ScreenshotNoticeRouting.kt). Same contract as the two
     * single-conversation sends: BEST-EFFORT and FIRE-AND-FORGET — each conversation is
     * tried once (the ordinary transient retry inside each send aside), nothing is
     * queued, retried or persisted, and [origins] is the caller's snapshot, so a failure
     * here can never be attributed to a later screenshot or another screen. Blocked
     * contacts get nothing. Push is suppressed on every copy. The 1:1 conversations go
     * out in a CSPRNG order with the usual inter-send jitter between them. A relay group
     * takes its own path (one post, the relay fans it out); a group id that is not one
     * is skipped. Blocking (network + jitter) — background dispatcher only. Never
     * throws; returns counts only.
     */
    fun sendScreenshotNotices(origins: List<ScreenshotOrigin>): ScreenshotNoticeOutcome {
        var planned = 0
        var reached = 0
        for (gid in origins.filter { it.isGroup }.map { it.conversationId }.distinct()) {
            if (!servesRelayGroup(gid)) continue
            planned++
            if (sendRelayGroupScreenshotNotice(gid)) reached++
        }
        val directOrigins = origins.filter { !it.isGroup }
        if (directOrigins.isEmpty()) return ScreenshotNoticeOutcome(planned, reached)
        // G-03: a notice is a send too. While the block list cannot be read, none goes out
        // (it would tell a blocked contact that this phone is in the conversation right now).
        val blockedNow = blockedContactsKnown()
        if (blockedNow == null) {
            platformLogWarn(TAG, "screenshot notices held: the block list could not be read")
            return ScreenshotNoticeOutcome(planned, reached)
        }
        val plan = try {
            planScreenshotNotices(directOrigins, blocked = blockedNow, contactExists = { vault.getContact(it) != null })
        } catch (e: Exception) {
            platformLogWarn(TAG, "screenshot notice plan failed: ${e::class.simpleName}")
            return ScreenshotNoticeOutcome(planned, reached)
        }
        if (plan.isEmpty()) return ScreenshotNoticeOutcome(planned, reached)
        val mgr = transport("screenshot notice") ?: return ScreenshotNoticeOutcome(planned + plan.size, reached)
        var direct = 0
        for ((index, contactId) in plan.secureShuffled().withIndex()) {
            if (index > 0) interSendJitter()
            val ok = try { mgr.sendScreenshotNotice(contactId) } catch (e: Exception) {
                platformLogWarn(TAG, "screenshot notice send failed: ${e::class.simpleName}")
                false
            }
            if (ok) direct++
        }
        platformLog(TAG, "screenshot notice: $direct of ${plan.size} conversation(s) reached")
        return ScreenshotNoticeOutcome(planned + plan.size, reached + direct)
    }

    // Inter-send jitter between conversations. A seam so the JVM suite need not sleep
    // 0.25–2 s per gap; production is [sleepInterSendJitter].
    internal var interSendJitter: () -> Unit = { sleepInterSendJitter() }

    /** The admin adds a member ([addRelayGroupMember]). */
    fun addMember(groupId: String, contactId: String): Boolean =
        servesRelayGroup(groupId) && addRelayGroupMember(groupId, contactId)

    /** The admin removes a member ([removeRelayGroupMember]). */
    fun removeMember(groupId: String, memberId: String): Boolean =
        servesRelayGroup(groupId) && removeRelayGroupMember(groupId, memberId)

    /** The admin hands the admin role to another member ([transferRelayGroupAdmin]). */
    fun transferAdmin(groupId: String, newAdminMemberId: String): Boolean =
        transferAdminOutcome(groupId, newAdminMemberId) == GroupAdminTransferOutcome.DONE

    /**
     * Like [transferAdmin] but tells "done" from "a hand-over is open and being driven" ([PENDING]:
     * the successor's app has not acknowledged yet) from "failed or refused". The screens show no
     * error for [GroupAdminTransferOutcome.PENDING]: the open hand-over has its own status line.
     */
    fun transferAdminOutcome(groupId: String, newAdminMemberId: String): GroupAdminTransferOutcome =
        if (!servesRelayGroup(groupId)) GroupAdminTransferOutcome.FAILED
        else transferRelayGroupAdmin(groupId, newAdminMemberId)

    fun leaveGroup(groupId: String) = leaveGroup(groupId, null)

    /** Leaves the group ([leaveRelayGroup]): LOCAL deletion first, [onLocalDelete] right
     *  after it, then the relay is told. */
    fun leaveGroup(groupId: String, onLocalDelete: (() -> Unit)?) {
        if (servesRelayGroup(groupId)) leaveRelayGroup(groupId, onLocalDelete)
    }

    /** Invites awaiting the user's decision, for the consent UI. RAM only (the
     *  platforms call this from the main thread every 4 s): [relayInvites] is refreshed
     *  off the main thread. A blocked inviter's invite is not shown. */
    fun pendingInvites(): List<GroupInvite> {
        val invites = pendingInviteLock.withLock { relayInvites.toList() }
        if (invites.isEmpty()) return invites
        val blocked = blockedContactsSafe()
        return invites.filter { it.inviterContactId !in blocked }
    }

    fun declineInvite(groupId: String) = declineInvite(groupId, null)

    /**
     * Declines the invite card the user tapped: [inviterContactId] is that card's
     * [GroupInvite.inviterContactId] (review b6d61a4 — two contacts can each have parked a relay
     * invite for one group id, review K-L1; declining one must not decline the other, which may be
     * the valid one). Null (the one-argument form) declines an invite only when it is the only
     * card for that group; with two it declines neither.
     */
    fun declineInvite(groupId: String, inviterContactId: String?) {
        if (relayInviteFor(groupId) == null) return
        try { v2?.declineInvite(groupId, inviterContactId) } catch (e: Exception) {
            platformLogWarn(TAG, "relay group decline failed: ${e::class.simpleName}")
        }
        refreshRelayInvites()
    }

    /** Invite admission for a relay-group invite. Returns true (and records the invite in
     *  the rolling window) only if this contact is within BOTH the parked-invite cap AND
     *  the per-window invite rate; false if either is exceeded — no new stamp is charged
     *  (a window deny still persists the pruned list). [pendingFromContact] is the count of
     *  invites already parked from this contact (computed by the caller under the pending
     *  lock). */
    private fun inviteAllowed(contactId: String, now: Long, pendingFromContact: Int): Boolean {
        if (pendingFromContact >= MAX_FORCED_GROUPS_PER_CONTACT) return false
        val key = INVITE_RL_META_PREFIX + contactId
        val admission = RollingWindow.admit(vault.getMeta(key), now, INVITE_RATE_WINDOW_MS, MAX_INVITES_PER_WINDOW)
        vault.putMeta(key, admission.persist)
        return admission.allowed
    }

    // -----------------------------------------------------------------------
    // Unread badges — read by the platform contact list (group dot + the
    // group-adjusted per-contact dot).
    // -----------------------------------------------------------------------

    /**
     * Per-group unread count: the group screen's own buffered items PLUS the group's
     * UNSEEN persisted screenshot notices PLUS the relay-group peek count.
     *
     * The notice term is there because a notice is durable and is rendered when
     * the conversation is next opened — without it, a notice that arrived while the
     * app was backgrounded would sit in the group with nothing pointing at it. The
     * dot is a presence indicator, so +1 per unseen notice is the right shape; it is
     * cleared by [pollGroup] (i.e. by opening the group), exactly like the text term.
     */
    fun groupUnreadCounts(): Map<String, Int> {
        val unseen = screenshotStore.unseenCounts(isGroup = true)
        return withRelayGroupDots(UnreadCounts.groupCounts(buffers.ownGroupCounts(), unseen))
    }

    /**
     * Relay groups (v2): their delivery inbox carries only that group's messages, so its
     * peek count IS the dot. Added to the terms the same group may
     * have above (buffered items, unseen screenshot notices).
     */
    private fun withRelayGroupDots(local: Map<String, Int>): Map<String, Int> {
        val relay = v2UnreadLock.withLock { HashMap(v2Unread) }
        if (relay.values.none { it > 0 }) return local
        val out = HashMap(local)
        for ((gid, n) in relay) if (n > 0) out[gid] = (out[gid] ?: 0) + n
        return out
    }

    /**
     * THE CONTACT DOT. Its inputs are the contact's own TEXT-inbox /peek depth and
     * that contact's unseen persisted screenshot notices ([UnreadCounts.contactCounts]).
     *
     * The counts of [contactUnreadSweep], without its carry: what the arithmetic says
     * for the contacts whose peek ANSWERED. The platforms publish the sweep itself
     * ([ContactUnreadSweep.applyTo]); this stays for callers that want the bare
     * numbers. It runs the same sweep, with the same side effects.
     */
    fun contactUnreadCounts(
        blockedContactIds: Set<String> = emptySet(),
        onSweepFinished: ((complete: Boolean) -> Unit)? = null,
    ): Map<String, Int> {
        val sweep = contactUnreadSweep(blockedContactIds, onSweepFinished)
        return sweep.counts
    }

    /**
     * The steady-state CONTACT-dot sweep, as the platforms publish it:
     * `shown = contactUnreadSweep(...).applyTo(shown)`.
     *
     * The arithmetic is [UnreadCounts.contactCounts]; the peeking is [sweepUnreadInboxes]. Cleared by [pollDirect] — i.e. by opening the
     * conversation, which drains the inbox — and at once by the platforms'
     * `markContactRead`. Each text peek carries [ReadStamps.current] from just
     * before it, so the publish drops a count above 0 that predates the contact's
     * latest read ([ContactUnreadSweep.applyTo]).
     *
     * **Unknown is not zero (2026-11-18).** The platforms used to REPLACE their whole
     * map with the counts, so one failed peek blanked that contact's lit dot for a
     * cycle while the message was still waiting, and on Android a sweep with no
     * transport (Tor Failed/Idle, the loop still running) blanked EVERY contact dot
     * for the whole outage. [ContactUnreadSweep.carry] now names the contacts whose
     * dot is kept: a swept contact whose text peek did not answer, for at most
     * [MAX_UNKNOWN_UNREAD_CARRY] consecutive sweeps; and with no transport every
     * existing, non-blocked contact, WITHOUT spending that bound (with no transport
     * nothing on this device can drain the inbox; relay expiry is the only other
     * way a message leaves, and the first answered sweep corrects that). A
     * move-frozen device carries nothing — the session's gated provider answers
     * "no transport" for it, so that case is told apart here.
     *
     * [onSweepFinished] (optional) is told whether the sweep got a definite answer
     * from EVERY inbox it peeked ([MessageManager.UnreadPeek.complete]); `false` when
     * there was no transport. Called after the counts are computed, never with
     * anything but that one Boolean — it cannot influence the count.
     */
    fun contactUnreadSweep(
        blockedContactIds: Set<String> = emptySet(),
        onSweepFinished: ((complete: Boolean) -> Unit)? = null,
    ): ContactUnreadSweep {
        // Serves every back-to-list request made so far ([UnreadSweepWake]); one made
        // while this runs stays pending for the next sweep. [UnreadSweepWake.sweepEnded]
        // runs on every exit (the floor counts from it).
        UnreadSweepWake.sweepStarted()
        try {
            // For a count with no per-peek stamp (a contact the walk did not reach): the
            // stamp of the whole sweep, read before its first peek.
            val sweepReadStamp = ReadStamps.current()
            val peeked = sweepUnreadInboxes(blockedContactIds)
            if (peeked == null) {
                onSweepFinished?.invoke(false)
                return ContactUnreadSweep(emptyMap(), carryWithoutTransport(blockedContactIds))
            }
            val unseen = screenshotStore.unseenCounts(isGroup = false)
            val counts = UnreadCounts.contactCounts(peeked.text, unseen, blockedContactIds)
            val carry = noteUnknownTextPeeks(peeked.swept, peeked.textAnswered.keys)
            // Relay groups (v2): one peek round over the delivery inboxes, same cadence.
            transport("relay group unread")?.let { refreshRelayGroupUnread(it) }
            onSweepFinished?.invoke(peeked.complete)
            return ContactUnreadSweep(counts, carry, peeked.peekStamps, sweepReadStamp)
        } finally {
            UnreadSweepWake.sweepEnded()
        }
    }

    // Consecutive UNKNOWN text-peek sweeps per contact — see [contactUnreadSweep].
    // contactIds + small counts, RAM only, session-scoped: dies in [scrubInMemory].
    private val unknownPeekLock = SyncLock()
    private val unknownTextPeekStreak = mutableMapOf<String, Int>()

    /**
     * Steps the per-contact unknown-peek streak for one answered sweep and returns
     * the contacts whose shown dot is still carried. A contact that answered resets;
     * one no longer swept (deleted, blocked) is forgotten.
     */
    private fun noteUnknownTextPeeks(swept: Set<String>, answered: Set<String>): Set<String> =
        unknownPeekLock.withLock {
            unknownTextPeekStreak.keys.retainAll(swept)
            val carry = mutableSetOf<String>()
            for (contactId in swept) {
                if (contactId in answered) {
                    unknownTextPeekStreak.remove(contactId)
                    continue
                }
                val n = (unknownTextPeekStreak[contactId] ?: 0) + 1
                unknownTextPeekStreak[contactId] = n
                if (n <= MAX_UNKNOWN_UNREAD_CARRY) carry.add(contactId)
            }
            carry
        }

    /**
     * No transport: every existing, non-blocked contact keeps the dot already shown,
     * and the streak is not stepped. A move-frozen vault (or a frozen probe that
     * fails — [isMoveFrozen] fails toward frozen) and an unreadable contact list
     * carry nothing, which is the old behaviour.
     */
    private fun carryWithoutTransport(blockedContactIds: Set<String>): Set<String> {
        if (isMoveFrozen(vault)) return emptySet()
        return try {
            vault.getAllContacts()
                .onEach { it.sharedSecret.secureWipe() }
                .map { it.contactId }
                .filterTo(mutableSetOf()) { it !in blockedContactIds }
        } catch (e: Exception) {
            platformLogWarn(TAG, "unread carry: contact list unreadable: ${e::class.simpleName}")
            emptySet()
        }
    }

    /**
     * The steady-state unread SWEEP: one pass over every non-blocked contact's TEXT
     * inbox. Null = no transport (the caller answers with no counts, and carries the
     * dots already shown — see [contactUnreadSweep]).
     */
    private fun sweepUnreadInboxes(blockedContactIds: Set<String>): MessageManager.UnreadPeek? {
        val mgr = transport("contactUnreadCounts") ?: return null
        return mgr.peekUnreadSweep(blockedContactIds)
    }

    /**
     * ONE-SHOT bounded-parallel unread PRIME, fired the instant the relay transport
     * is wired (Tor `Connected`). Peeks every non-blocked contact's inbound TEXT
     * inbox concurrently and reports each result through [onContactUnread] the
     * moment it lands, so the contact-list "message waiting" dot appears in roughly
     * one round-trip instead of after a full sequential, jittered sweep.
     *
     * It ADDS a pass; it changes nothing about the steady state. `pollAllControls`,
     * [MessageManager.peekUnreadCounts] and [MessageManager.controlPollDelayMs] keep
     * their exact cadence and traffic discipline, and their first cycle still
     * replaces whatever this produced.
     *
     * **The pass normally costs ONE relay round trip**
     * ([primeUnreadCountsBatched] → [MessageManager.peekInboxesBatch]): every
     * contact's text inbox is peeked in a single `POST /peek`. An OLD
     * relay (no such route), a failed batch or nothing to ask about falls through
     * to the path described below, UNCHANGED, so every property listed here still
     * holds in its own right and is what the fallback is pinned against.
     *
     * Four design points, each load-bearing:
     *
     *  - **SNAPSHOT FIRST, THEN FAN OUT.** Every vault read happens up front, on the
     *    CALLING coroutine ([MessageManager.inboundTextPeekTargets]); the workers do
     *    pure HTTP ([MessageManager.peekInboxRef]) and touch no vault at all.
     *    `DatabaseManager` / `IosVaultDatabase` thread-safety under genuinely
     *    concurrent access is unproven on both platforms, and this must not become
     *    its first concurrent caller. A contact with no resolvable inbound inbox is
     *    silently skipped.
     *
     *  - **BOUNDED AT [PRIME_CONCURRENCY], never unbounded** — see that constant for
     *    the 6a0c138 Tor-concurrency lesson. [maxConcurrency] is CLAMPED to it, so a
     *    caller can only ask for fewer in-flight requests, never more.
     *
     *  - **NO inter-request sleeps**, unlike the steady-state sweeps. Those jitter
     *    100–400 ms between contacts because a REPEATING background sweep could
     *    otherwise be aligned across cycles by an observer. This fires exactly ONCE,
     *    at the moment the relay is already watching this device arrive (Tor connect,
     *    then the first control polls), so it contributes no repeating pattern to
     *    correlate — and being fast is the entire point. The ORDER is still
     *    CSPRNG-shuffled, which costs nothing.
     *
     *  - **MERGE-ONLY emission.** A failed peek (a 404 from an in-flight capability
     *    rotation, a 429, a timeout, a malformed body) emits NOTHING for that
     *    contact — never a 0 — so a transient failure can never blank a dot the
     *    caller is already showing. The steady-state cycle corrects any drift seconds
     *    later. A SUCCESSFUL peek always emits, including a genuine 0.
     *
     * [onContactUnread] is invoked **STRICTLY SERIALLY** — never from two workers at
     * once (emission is guarded by a [Mutex]) — so a platform driver can merge
     * naively with no lock of its own. It runs on a WORKER (background) thread while
     * that mutex is held, so keep it cheap and non-blocking, and do not call back
     * into this GroupManager from it. A throw from it is caught and dropped: one
     * contact's badge is never worth failing the prime.
     *
     * `count` is [MessageManager.peekInboxRef]'s raw pending total PLUS that contact's
     * unseen persisted screenshot notices ([UnreadCounts.primeCountFor], the same term
     * [contactUnreadCounts] adds), so a notice that landed while the app was
     * backgrounded still shows. The notice term is snapshotted with the targets, on this
     * coroutine, before any parallelism exists (the workers touch no vault), and it is
     * why a ZERO peek can still emit 1.
     *
     * Returns once every peek has settled. Per-contact failures never throw out of
     * here; cancellation of the caller's scope does propagate (structured
     * concurrency). A second call while one pass is still in flight is a logged
     * no-op — see [primeInFlight]. Suspends, so any caller context is fine; the
     * blocking I/O runs on [ioDispatcher] (`Dispatchers.IO` on both platforms).
     */
    suspend fun primeUnreadCounts(
        blockedContactIds: Set<String>,
        maxConcurrency: Int = PRIME_CONCURRENCY,
        onContactUnread: (contactId: String, count: Int) -> Unit,
    ) {
        val mgr = transport("primeUnreadCounts") ?: return
        val admitted = primeLock.withLock {
            if (primeInFlight) false else { primeInFlight = true; true }
        }
        if (!admitted) {
            platformLogWarn(TAG, "unread prime already in flight — skipping this one")
            return
        }
        // Pass timer for the closing panel line: its seconds cover the WHOLE pass.
        val startedAtMs = clockMs()
        try {
            // ONE ROUND TRIP FIRST. The whole pass — every contact's text-inbox
            // depth — in a single `POST /peek`, which is what the user's connect wait is
            // made of. It hands back `false` for an old relay, a failed batch or
            // nothing to ask about, and the pass then runs EXACTLY the pre-batch
            // code below, unchanged.
            if (!primeUnreadCountsBatched(mgr, blockedContactIds, startedAtMs, onContactUnread)) {
                primeUnreadCountsPerInbox(mgr, blockedContactIds, startedAtMs, maxConcurrency, onContactUnread)
            }
            // Relay groups (v2): their dots come from one peek of the delivery inboxes,
            // after the contact dots (which are what the user waits for at connect). The
            // peek only, no lease: both platforms publish the group dots when this
            // function has returned, so nothing slower than the peek may stand in between.
            if (v2 != null) withContext(ioDispatcher) { refreshRelayGroupUnread(mgr, absorb = false) }
        } finally {
            primeLock.withLock { primeInFlight = false }
        }
    }

    /**
     * The PRE-BATCH prime pass, byte-for-byte: what [primeUnreadCounts] runs when
     * [primeUnreadCountsBatched] answers false (old relay, failed batch, nothing to
     * ask). Vault snapshot, then the bounded peek fan-out.
     * Caller holds the [primeInFlight] admission and releases it.
     */
    private suspend fun primeUnreadCountsPerInbox(
        mgr: MessageManager,
        blockedContactIds: Set<String>,
        startedAtMs: Long,
        maxConcurrency: Int,
        onContactUnread: (contactId: String, count: Int) -> Unit,
    ) {
        // ALL remaining vault I/O for the whole pass, on this coroutine, before any
        // parallelism exists. See the kdoc's snapshot-then-fan-out point.
        val targets = try {
            mgr.inboundTextPeekTargets(blockedContactIds).toMutableList()
        } catch (e: Exception) {
            platformLogWarn(TAG, "unread prime snapshot failed: ${e::class.simpleName}")
            return
        }
        // Connection-log panel (COUNTS AND SECONDS ONLY — never an inbox id, a
        // contact id or an alias). Emitted at the first point the count exists.
        ConnectionLog.append(
            ConnectionLog.Kind.RELAY,
            "unread prime started: ${targets.size} inboxes",
            ConnectionLog.Code.PRIME_PASS,
        )
        if (targets.isEmpty()) {
            appendPrimePassDone(answered = 0, total = 0, startedAtMs = startedAtMs)
            return
        }
        // Part of the same up-front vault snapshot as `targets` — the workers
        // below must not touch the vault (see the kdoc's snapshot-then-fan-out
        // point). Immutable from here on, so it is safe to read from a worker.
        val unseen = screenshotStore.unseenCounts(isGroup = false)
        // CSPRNG Fisher–Yates, matching the steady-state sweeps: the ORDER of a
        // burst is observable even when its inter-request jitter is not.
        targets.secureShuffle()
        val gate = Semaphore(maxConcurrency.coerceIn(1, PRIME_CONCURRENCY))
        // Serialises EMISSION only, never the peeks — the platform drivers merge
        // without a lock of their own.
        val emitLock = Mutex()
        // Peeks that ANSWERED (any non-null count, including a genuine 0), for the
        // closing panel line. An IntArray rather than a captured `var`: it is
        // incremented from the workers, and only ever inside [emitLock], which is
        // what makes it safe on Native as well.
        val answered = intArrayOf(0)
        coroutineScope {
            for (target in targets) {
                // null ⇒ MERGE-ONLY: [launchPeek] calls back only for an answer, so a
                // failed peek emits nothing at all for this contact.
                launchPeek(gate, mgr, target, "unread prime peek failed") { raw ->
                    val count = UnreadCounts.primeCountFor(target.contactId, raw, unseen)
                    emitLock.withLock {
                        answered[0]++
                        try {
                            onContactUnread(target.contactId, count)
                        } catch (e: Exception) {
                            platformLogWarn(TAG, "unread prime callback threw: ${e::class.simpleName}")
                        }
                    }
                }
            }
        }
        platformLog(TAG, "unread prime: peeked ${targets.size} contact(s)")
        appendPrimePassDone(answered[0], targets.size, startedAtMs)
    }

    /**
     * One prime worker: under [gate], peeks [target] on [ioDispatcher] and hands a
     * non-null answer to [onAnswer]. A throw degrades to "no answer" after a warn
     * line with the fixed [failPhrase] (peekInboxRef is already non-throwing; this
     * is belt-and-braces so one inbox can never fail the whole prime).
     */
    private fun CoroutineScope.launchPeek(
        gate: Semaphore,
        mgr: MessageManager,
        target: MessageManager.PeekTarget,
        failPhrase: String,
        onAnswer: suspend (raw: Int) -> Unit,
    ) {
        launch(ioDispatcher) {
            gate.withPermit {
                val raw = try {
                    mgr.peekInboxRef(target.inboxId, target.readCap)
                } catch (e: Exception) {
                    platformLogWarn(TAG, "$failPhrase: ${e::class.simpleName}")
                    null
                }
                if (raw != null) onAnswer(raw)
            }
        }
    }

    /**
     * THE ONE-ROUND-TRIP unread prime.
     * Returns **true when it handled the whole pass** — every control
     * drain applied and every unread count emitted — and **false when the caller
     * must run the pre-batch path**, which is left byte-for-byte as it was.
     *
     * What it replaces: a 3-wide `/peek` fan-out over every contact, on the coldest
     * circuit of the session, inside the wait before the contact list appears.
     *
     * Three properties, each load-bearing:
     *
     *  - **SNAPSHOT FIRST, and there is no fan-out at all.** Every vault read of
     *    the pass (the text-inbox refs, [MessageManager.inboundTextPeekTargets])
     *    happens here, before the request. The batch itself touches no vault.
     *
     *  - **UNKNOWN IS NEVER ZERO.** A per-item `status` (404/429) and an inbox
     *    missing from the answer are both `null`: a text inbox then emits NOTHING
     *    (merge-only — never a 0 that would blank a live dot).
     *
     *  - **The relay is UNTRUSTED.** Nothing destructive rides on its answer: the
     *    worst a lie buys is one delayed dot — exactly what withholding the blobs
     *    already buys it.
     */
    private suspend fun primeUnreadCountsBatched(
        mgr: MessageManager,
        blockedContactIds: Set<String>,
        startedAtMs: Long,
        onContactUnread: (contactId: String, count: Int) -> Unit,
    ): Boolean {
        // One wasted round trip per TRANSPORT on an old relay, never one per prime.
        if (mgr.isBatchPeekUnsupported()) return false
        val textTargets = try {
            mgr.inboundTextPeekTargets(blockedContactIds)
        } catch (e: Exception) {
            // Fall back rather than guess: the per-inbox path re-reads the same vault
            // and handles a throw exactly as it always has.
            platformLogWarn(TAG, "unread prime batch snapshot failed: ${e::class.simpleName}")
            return false
        }
        val refs = mutableListOf<MessageManager.PeekRef>()
        for (t in textTargets) refs.add(MessageManager.PeekRef(t.inboxId, t.readCap))
        // Nothing peekable (no contacts, everything blocked, a vault of stale rows):
        // let the per-inbox path close the pass the way it always has — and make
        // ZERO relay requests doing it.
        if (refs.isEmpty()) return false
        refs.secureShuffle()
        val batchStartedAtMs = clockMs()
        val outcome = withContext(ioDispatcher) { mgr.peekInboxesBatch(refs) }
        // Unsupported (old relay) or Failed (transport/timeout/unreadable) ⇒ the
        // per-inbox path runs in full. Never "assume empty".
        val counts = (outcome as? MessageManager.BatchPeekOutcome.Counts)?.byInboxId ?: return false
        // Connection-log panel: COUNTS AND SECONDS ONLY — never an inbox id, a
        // contact id or an alias. It shares [ConnectionLog.Code.PRIME_PASS] with the
        // two lines below deliberately: the fixed phrase tells the rungs apart, and
        // a NEW code would make a relay that has not allowlisted it reject the whole
        // connect report (see ConnectionLog.Code — ship the relay first).
        ConnectionLog.append(
            ConnectionLog.Kind.RELAY,
            "unread prime batch: ${refs.size} inboxes in ${formatSeconds(clockMs() - batchStartedAtMs)} s",
            ConnectionLog.Code.PRIME_PASS,
        )
        ConnectionLog.append(
            ConnectionLog.Kind.RELAY,
            "unread prime started: ${textTargets.size} inboxes",
            ConnectionLog.Code.PRIME_PASS,
        )
        // Immutable from here on.
        val unseen = screenshotStore.unseenCounts(isGroup = false)
        // The emissions run on [ioDispatcher] for the same reason the fan-out's did:
        // [onContactUnread] has always been invoked from a background worker, and
        // both platform drivers are written for that. Serial by construction here —
        // one coroutine, no mutex needed.
        val answered = withContext(ioDispatcher) {
            var n = 0
            for (target in textTargets) {
                // null ⇒ a per-item `status`, or an inbox the relay did not answer
                // for ⇒ MERGE-ONLY: emit nothing at all for this contact.
                val raw = counts[target.inboxId] ?: continue
                n++
                try {
                    onContactUnread(target.contactId, UnreadCounts.primeCountFor(target.contactId, raw, unseen))
                } catch (e: Exception) {
                    platformLogWarn(TAG, "unread prime callback threw: ${e::class.simpleName}")
                }
            }
            n
        }
        platformLog(TAG, "unread prime: one batch covered ${refs.size} inbox(es)")
        appendPrimePassDone(answered, textTargets.size, startedAtMs)
        return true
    }

    /**
     * The unread prime's closing panel line. Counts and seconds ONLY — the pass knows
     * inbox ids, read capabilities, contact ids and aliases, and none of them may reach
     * [ConnectionLog] (which ships in release and is screenshot-able).
     *
     * Deliberately NOT emitted from a `finally`: on lock/wipe the pass is cancelled and
     * [ConnectionLog.clear] has already run, and a line appended after that clear would
     * outlive the session it describes.
     */
    private fun appendPrimePassDone(answered: Int, total: Int, startedAtMs: Long) {
        ConnectionLog.append(
            ConnectionLog.Kind.RELAY,
            "unread prime done: $answered/$total answered in ${formatSeconds(clockMs() - startedAtMs)} s",
            ConnectionLog.Code.PRIME_PASS,
        )
    }

    /** Clear a group's unread dot — call when its conversation is opened. RAM-only
     *  (both platforms call it on the main thread). */
    fun markGroupRead(groupId: String) {
        // First: a relay-group peek or look that started before this read can then no
        // longer write the dot back ([ReadStamps]; checked under [v2UnreadLock]).
        ReadStamps.markGroupRead(groupId)
        v2UnreadLock.withLock { v2Unread.remove(groupId) }
    }

    // -----------------------------------------------------------------------
    // Relay groups (v2). Every group function above dispatches here when the group id
    // is a relay group ([servesRelayGroup]). Contract: docs/relay-groups-wire.md.
    // -----------------------------------------------------------------------

    /** The session's relay-group manager, attached by [createSessionManagers] (null in tests without one). */
    internal var v2: GroupV2Manager? = null
        private set
    private var relayApi: RelayGroupApi? = null
    private var relayHttp: RelayHttp? = null
    private var relayBaseUrl: () -> String = { "" }

    /**
     * Where the background relay-group work runs (sweep, resume, rotation, invite
     * refresh). Synchronous by default (the JVM suite); [createSessionManagers] hands
     * it the platform's background launcher so the v1 control sweep never waits on it.
     */
    internal var relayGroupWorkLauncher: (() -> Unit) -> Unit = { it() }

    internal fun attachRelayGroups(manager: GroupV2Manager, api: RelayGroupApi, http: RelayHttp, baseUrl: () -> String) {
        v2 = manager
        relayApi = api
        relayHttp = http
        relayBaseUrl = baseUrl
        // Contract 6.3: a gained contact (pairing commit, introduction finalize) asks for a sweep soon.
        GroupV2ContactGain.setNudge(contactGainNudge)
    }

    /** The session's contact-gain trigger (one instance, so [scrubInMemory] clears only its own). */
    private val contactGainNudge: () -> Unit = { scheduleRelayGroupSweep() }

    // Relay-group invites parked for consent, as GroupInvite rows (RAM copy of the v2
    // store, refreshed off the main thread). Guarded by [pendingInviteLock].
    private val relayInvites = ArrayList<GroupInvite>()

    // Relay-group unread dots: the delivery inbox peek count per group (RAM).
    private val v2UnreadLock = SyncLock()
    private val v2Unread = HashMap<String, Int>()

    private val v2SweepLock = SyncLock()
    private var v2SweepStartedMs = 0L
    private var v2SweepInFlight = false

    private fun relayInviteFor(groupId: String): GroupInvite? =
        pendingInviteLock.withLock { relayInvites.firstOrNull { it.groupId == groupId } }

    /**
     * Serialises [refreshRelayInvites] as a whole (read AND write). Taken first and only there;
     * nothing is called under it that takes it again, and no caller holds [pendingInviteLock] or
     * the v2 manager's invite lock when it calls the refresh, so the order is always this lock →
     * those two.
     */
    private val relayInviteRefreshLock = SyncLock()

    /**
     * Re-reads the parked relay-group invites into RAM. Vault I/O — never the main thread.
     *
     * One refresh at a time (cross:multi3 step 17, 2026-12-03: two invitations ingested at once,
     * one never shown). Callers run on different threads right after unlock (the unlock pass, the
     * control ingest, the relay-group sweep, accept / decline). Unserialised, a refresh that read
     * the store before an invite was parked could write its older list AFTER a later refresh had
     * written the newer one, and the parked invite was gone from RAM (the platforms show only RAM)
     * until some later refresh. Under one lock the refresh that finishes last also read last.
     */
    internal fun refreshRelayInvites() {
        val m = v2 ?: return
        relayInviteRefreshLock.withLock { refreshRelayInvitesLocked(m) }
    }

    private fun refreshRelayInvitesLocked(m: GroupV2Manager) {
        val fresh = try {
            m.pendingInvites().mapNotNull { i ->
                val alias = try { vault.getContact(i.inviterContactId)?.alias } catch (_: Exception) { null } ?: return@mapNotNull null
                GroupInvite(
                    groupId = i.groupId, inviterContactId = i.inviterContactId, inviterAlias = alias,
                    groupName = i.groupName, relayMemberCount = i.memberCount,
                )
            }
        } catch (e: Exception) {
            platformLogWarn(TAG, "relay invite refresh failed: ${e::class.simpleName}")
            return
        }
        pendingInviteLock.withLock { relayInvites.clear(); relayInvites.addAll(fresh) }
    }

    /** A received g2inv / g2join / g2dec (already known to have arrived sealed). */
    private fun routeRelayGroupControl(contactId: String, groupId: String, kind: String, body: String) {
        val m = v2 ?: return
        if (kind == GroupV2Manager.KIND_INVITE) {
            // A group row with this id that is not a relay group (a 2.0 leftover the
            // first unlock has not removed yet) is not ours to replace.
            val foreign = v2Presence.state(groupId) == false &&
                (try { vault.getGroup(groupId) } catch (_: Exception) { null }) != null
            if (foreign) {
                platformLogWarn(TAG, "relay invite dropped: a group row that is not a relay group has that id")
                return
            }
            // The per-contact invite rate limit and parked-invite cap apply (the v2
            // manager only has a global cap). A repeat is free and uncharged: the admin
            // re-sends an unanswered invite until its slot is joined (review S-H2), and a
            // repeat of one this phone holds parked, declined or accepted never prompts again.
            val repeat = try { m.isRepeatInvite(contactId, groupId) } catch (_: Exception) { false }
            val allowed = pendingInviteLock.withLock {
                if (repeat || relayInvites.any { it.groupId == groupId && it.inviterContactId == contactId }) true
                else {
                    val pendingFromContact = relayInvites.count { it.inviterContactId == contactId }
                    try { inviteAllowed(contactId, currentTimeMillis(), pendingFromContact) } catch (_: Exception) { false }
                }
            }
            if (!allowed) {
                platformLogWarn(TAG, "relay invite dropped: rate limit or cap reached for that contact")
                return
            }
        }
        try { m.onControl(contactId, groupId, kind, body) } catch (e: Exception) {
            platformLogWarn(TAG, "relay group control failed: ${e::class.simpleName}")
        }
        if (kind == GroupV2Manager.KIND_INVITE) refreshRelayInvites()
        // A join may have changed the roster (admin side): the UI re-queries.
        controlNudgeLock.withLock { pendingControlNudge = true }
    }

    /** The v2 group's events as system notices (screenshot notices go to the notice buffer). */
    private fun relayEventNotices(groupId: String, events: List<GroupV2Event>, blocked: Set<String>): List<GroupMessage> {
        if (events.isEmpty()) return emptyList()
        val out = ArrayList<GroupMessage>()
        val now = currentTimeMillis()
        // A phone that was away learns the roster without a member (MEMBER_GONE, handed out
        // first) in the same poll that reads that member's own leaving notice: the member left,
        // nobody removed it. Without this every leave read "… was removed from the group" on the
        // other phones (dynamic device run 2026-11-30: three leaves, three times "removed").
        val leftNow = events.filter { it.kind == GroupV2EventKind.LEAVING_NOTICE && it.memberId.isNotEmpty() }
            .mapTo(HashSet()) { it.memberId }
        for (e in events) {
            val cid = e.contactId
            if (cid != null && cid in blocked) continue
            val name = e.name.ifEmpty { platformString(NOTICE_MEMBER_FALLBACK_KEY) }
            when (e.kind) {
                GroupV2EventKind.SCREENSHOT -> {
                    val stored = cid?.let { screenshotStore.record(groupId, isGroup = true, senderContactId = it, senderClaimedTakenAtMs = e.timestampMs) }
                    val receivedAt = stored?.receivedAt ?: now
                    buffers.bufferScreenshotNotice(
                        ScreenshotNotice(
                            conversationId = groupId, isGroup = true, senderContactId = cid ?: "", senderAlias = name,
                            timestamp = stored?.takenAt ?: ScreenshotNoticeStore.clampTakenAt(e.timestampMs, receivedAt),
                            receivedAt = receivedAt, expiresAt = receivedAt + SCREENSHOT_NOTICE_TTL_MS,
                        )
                    )
                }
                GroupV2EventKind.LEAVING_NOTICE -> relayDeparture(groupId, name, cid, e.memberId, NOTICE_LEFT_KEY, now)?.let { out.add(it) }
                GroupV2EventKind.MEMBER_GONE ->
                    relayDeparture(groupId, name, cid, e.memberId, if (e.memberId in leftNow) NOTICE_LEFT_KEY else NOTICE_REMOVED_KEY, now)?.let { out.add(it) }
                // One per accepted roster that adds the member (the v2 manager emits each
                // roster change once); a later departure of the same member is announced again.
                GroupV2EventKind.MEMBER_JOINED -> {
                    departureLock.withLock { departureAnnounced[groupId]?.remove(departureKey(name, e.memberId)) }
                    out.add(relayNotice(groupId, name, cid, e.memberId, platformString(NOTICE_JOINED_KEY, name), now))
                }
                // The user's own promotion has its own sentence ("You are now the admin."):
                // "You" put into the third-person one reads wrong in every language.
                GroupV2EventKind.ADMIN_CHANGED ->
                    out.add(relayNotice(groupId, name, cid, e.memberId,
                        if (e.isSelf) platformString(NOTICE_NEW_ADMIN_SELF_KEY) else platformString(NOTICE_NEW_ADMIN_KEY, name), now))
                GroupV2EventKind.SEND_NOT_DELIVERED -> out.add(
                    GroupMessage(
                        groupId = groupId, senderContactId = "", senderAlias = "",
                        text = platformString(NOTICE_SEND_NOT_DELIVERED_KEY), timestamp = now, counter = 0,
                        isSystem = true,
                    )
                )
            }
        }
        return out
    }

    private fun departureKey(name: String, memberId: String) = if (memberId.isNotEmpty()) "v2m:$memberId" else "v2n:$name"

    /**
     * "X left" / "X was removed", once per departure: a member's leaving notice and the
     * roster without them both report it, and a re-delivered drain repeats the notice.
     * Keyed by the member id (the nickname only when it is unknown); a re-join clears it.
     */
    private fun relayDeparture(groupId: String, name: String, contactId: String?, memberId: String, key: String, now: Long): GroupMessage? {
        val first = departureLock.withLock { departureAnnounced.getOrPut(groupId) { mutableSetOf() }.add(departureKey(name, memberId)) }
        if (!first) return null
        return relayNotice(groupId, name, contactId, memberId, platformString(key, name), now)
    }

    private fun relayNotice(groupId: String, name: String, contactId: String?, memberId: String, text: String, now: Long) =
        GroupMessage(
            groupId = groupId, senderContactId = contactId ?: "", senderAlias = name,
            text = text, timestamp = now, counter = 0,
            isSystem = true, senderKey = memberId,
        )

    private fun keepUnblocked(messages: List<GroupMessage>, blocked: Set<String>): List<GroupMessage> =
        if (blocked.isEmpty()) messages else messages.filter { it.senderContactId.isEmpty() || it.senderContactId !in blocked }

    /**
     * The old screen poll's relay-group leg ([pollGroupIntoBuffer] → [pollGroup]): committed
     * at once, its items handed to the calling screen through the buffer it takes from
     * straight away. ONLY that screen path calls it (review S-M1): the façade never drains a
     * relay group on its own — not before a removal, not to let a deferred step go ahead —
     * because a drain acknowledges, and messages held only in a RAM buffer burn with the
     * session (a removal made from group info, then the app is left: they were acknowledged
     * and never shown). A step the manager defers (DRAIN_FIRST /
     * advanceDeferred: its roster advance would erase keys of blobs still waiting) is
     * reported as not done; the conversation screen's drain ([pollRelayGroupPending]: show,
     * then persist, then acknowledge) makes room, and the next attempt goes ahead.
     * No transport ⇒ nothing.
     */
    private fun drainRelayGroupIntoBuffer(groupId: String) {
        val m = v2 ?: return
        if (transport("relay group drain") == null) return
        val r = try { m.drainDetailed(groupId) } catch (e: Exception) {
            platformLogWarn(TAG, "relay group drain failed: ${e::class.simpleName}"); return
        }
        forgetLooksOfGroup(groupId)
        val blocked = blockedContactsSafe()
        for (gm in keepUnblocked(r.messages, blocked)) buffers.toGroupScreen(groupId, gm)
        for (n in relayEventNotices(groupId, r.events, blocked)) buffers.toGroupScreen(groupId, n)
    }

    /** The group screen's poll of a relay group: show first, then commit (persist + ack). */
    private fun pollRelayGroupPending(groupId: String): PendingDrain<GroupMessage> {
        screenshotStore.markSeen(groupId)
        val m = v2 ?: return buffers.parkedGroupOnly(groupId, null)
        transport("pollGroup") ?: return buffers.parkedGroupOnly(groupId, null)
        val p = try { m.drainPending(groupId) } catch (e: Exception) {
            platformLogWarn(TAG, "relay group poll failed: ${e::class.simpleName}")
            return buffers.parkedGroupOnly(groupId, null)
        }
        val blocked = blockedContactsSafe()
        val fresh = keepUnblocked(p.result.messages, blocked) + relayEventNotices(groupId, p.result.events, blocked)
        markGroupRead(groupId)
        if (fresh.isEmpty()) {
            // Nothing to show (empty, dropped or blocked blobs only): commit now — the
            // screens skip the commit of an empty drain, and these blobs must be acked.
            p.commit()
            forgetLooksOfGroup(groupId)
            return buffers.parkedGroupOnly(groupId, null)
        }
        return buffers.parkedGroupOnly(groupId, null, fresh, alsoOnCommit = { p.commit(); forgetLooksOfGroup(groupId) }, onAbandoned = { p.abandon() })
    }

    private fun sendRelayGroupMessage(groupId: String, text: String): GroupSendResult {
        val m = v2 ?: return GroupSendResult(0, 0)
        // Not repeated here (S-M1): a deferred advance (advanceDeferred — nothing was posted)
        // needs the conversation screen's own drain first, which it polls for anyway; any
        // other RETRY_LATER may hide a post whose answer was lost and must not repeat.
        return m.sendDetailed(groupId, text).result
    }

    /** True when the relay accepted the notice. */
    private fun sendRelayGroupScreenshotNotice(groupId: String): Boolean = try {
        if (transport("relay group screenshot notice") == null) false
        else (v2?.sendScreenshotNotice(groupId)?.delivered ?: 0) > 0
    } catch (e: Exception) {
        platformLogWarn(TAG, "relay group screenshot notice failed: ${e::class.simpleName}")
        false
    }

    private fun removeRelayGroupMember(groupId: String, memberId: String): Boolean {
        val m = v2 ?: return false
        // No drain first (S-M1): the removal is written ahead and finished by the manager. By member
        // id, resolved under the group's lock (review b6d61a4: a slot read here could be reused by
        // the time the lock is taken, and the removal would hit the replacement).
        return when (m.removeMemberById(groupId, memberId)) {
            GroupV2OpResult.OK, GroupV2OpResult.PENDING -> true
            else -> false
        }
    }

    private fun transferRelayGroupAdmin(groupId: String, newAdminMemberId: String): GroupAdminTransferOutcome {
        val m = v2 ?: return GroupAdminTransferOutcome.FAILED
        // PENDING (the hand-off is open, the successor has not acknowledged yet) is not done: the
        // hand-off-then-leave path must not leave yet. DRAIN_FIRST (S-M1: no façade drain; the
        // conversation screen's drain makes room) is a failure.
        // By member id, verified under the lock just before sealing (review b6d61a4).
        return adminTransferOutcomeOf(m.transferAdminById(groupId, newAdminMemberId))
    }

    private fun leaveRelayGroup(groupId: String, onLocalDelete: (() -> Unit)?) {
        // The manager records the decision first (status LEAVING) and calls back before
        // any relay round-trip: from that moment the screens hide the group
        // ([isRelayGroupLeaving]) and [onLocalDelete] fires, like a v1 leave whose local
        // delete comes first. The relay half follows in this call, or in a later sweep.
        var surfaced = false
        fun surface() {
            if (surfaced) return
            surfaced = true
            onLocalDelete?.invoke()
        }
        val r = try {
            v2?.leave(groupId) {
                v2LeavingLock.withLock { v2Leaving?.add(groupId) }
                buffers.purgeGroupFromScreens(groupId)
                v2UnreadLock.withLock { v2Unread.remove(groupId) }
                surface()
            }
        } catch (e: Exception) {
            platformLogWarn(TAG, "relay group leave failed: ${e::class.simpleName}"); null
        }
        // OK: the local group is deleted (finding D02: even when the relay cannot be reached;
        // the relay half then waits in its own obligation for a later sweep). PENDING: marked
        // LEAVING but not deleted yet; the next resume deletes it.
        if (r == GroupV2OpResult.OK) {
            v2Presence.forget(groupId)
            // The leave is finished and the record deleted: nothing is left to hide. Kept in
            // the set, the id would hide the group for the rest of the session if this phone
            // is invited to it again (seen on the three-emulator suite, 2026-11-29).
            v2LeavingLock.withLock { v2Leaving?.remove(groupId) }
        }
        // Anything else (an admin who must hand off first, a failed write): nothing was
        // left; the caller still gets its callback so its list refreshes.
        surface()
    }

    private val v2LeavingLock = SyncLock()
    /** Relay groups this phone has decided to leave whose relay half is not finished; null = not read yet this session. */
    private var v2Leaving: MutableSet<String>? = null

    /**
     * True for a relay group the user has left (or, as its sole admin, ended) while the
     * relay half of that is still to be done. The screens leave such a group out of their
     * lists: to the user it is gone. Never takes a group's lock, so it answers at once
     * while a leave is in flight.
     */
    fun isRelayGroupLeaving(groupId: String): Boolean {
        val m = v2 ?: return false
        v2LeavingLock.withLock { v2Leaving?.let { return groupId in it } }
        val read = m.leavingGroupIds()
        return v2LeavingLock.withLock {
            val set = v2Leaving ?: HashSet(read).also { v2Leaving = it }
            groupId in set
        }
    }

    /** True when leaving this relay group needs a hand-off first: this phone is its admin and it has other members. */
    fun relayGroupAdminMustHandOff(groupId: String): Boolean {
        if (!isRelayGroup(groupId)) return false
        val members = relayGroupMembers(groupId)
        return members.size > 1 && members.any { it.isSelf && it.isAdmin }
    }

    private fun addRelayGroupMember(groupId: String, contactId: String): Boolean {
        val m = v2 ?: return false
        if (!canAddToRelayGroup(groupId, contactId)) return false
        return when (m.invite(groupId, contactId)) {
            GroupV2OpResult.OK, GroupV2OpResult.PENDING -> true
            else -> false
        }
    }

    // ---- new public surface for the screens (relay groups) ----

    /**
     * Admin: the contacts invited to relay group [groupId] who have not answered yet (no join
     * received). Vault read, no relay call; empty when none, not admin, or unreadable.
     */
    fun relayGroupOpenInvites(groupId: String): List<String> =
        if (!isRelayGroup(groupId)) emptyList() else try { v2?.openInvites(groupId) } catch (_: Exception) { null } ?: emptyList()

    /**
     * Admin: the contacts invited to relay group [groupId] who are not members yet, oldest invite
     * first: what the member list shows as "invited". Vault read, no relay call; empty when none,
     * not admin, or unreadable.
     */
    fun relayGroupInvited(groupId: String): List<String> =
        if (!isRelayGroup(groupId)) emptyList() else try { v2?.invitedContacts(groupId) } catch (_: Exception) { null } ?: emptyList()

    /**
     * Admin: withdraws the invite of [contactId] to relay group [groupId] (its reserved slot is
     * freed at the relay). True when it is withdrawn or written ahead for the next sweep to finish.
     * Blocking (relay) — background dispatcher only.
     */
    fun withdrawRelayGroupInvite(groupId: String, contactId: String): Boolean {
        val m = v2 ?: return false
        if (!isRelayGroup(groupId)) return false
        return when (try { m.withdrawInvite(groupId, contactId) } catch (_: Exception) { GroupV2OpResult.FAILED }) {
            GroupV2OpResult.OK, GroupV2OpResult.PENDING -> true
            else -> false
        }
    }

    /**
     * Creates a group: a RELAY group (v2) whenever relay groups are wired — nobody chooses a name
     * (contract 6.1); there is no per-contact capability check (owner decision 2026-11-28: a contact
     * on an older app does not see the invite until it updates; its invite stays pending and is
     * re-sent by the sweep). Returns the group id, or null (also without a relay-group manager).
     * A relay create that does not finish in this call (no relay, a lost answer) is
     * abandoned — its write-ahead record removed and its minted inbox deleted — so a
     * null never turns into a group later (GroupV2Manager.createOrAbandon).
     * Blocking (relay + proof of work) — background dispatcher only.
     */
    fun createRelayGroup(name: String, memberContactIds: List<String>): String? {
        val m = v2 ?: return null
        val cleanName = ContactAliasGenerator.sanitizeDisplayName(name).take(MAX_GROUP_NAME_CHARS)
        if (cleanName.isBlank()) return null
        val r = m.createOrAbandon(cleanName, memberContactIds)
        val gid = r.groupId
        if (r.status != GroupV2CreateStatus.CREATED || gid == null) return null
        v2Presence.noteV2(gid)
        return gid
    }

    /**
     * True when a new group with exactly these contacts would be a relay group: relay
     * groups are wired and the selection is a valid member list (non-empty, distinct,
     * within [MAX_GROUP_MEMBERS]). No per-contact capability check (decided 2026-11-28).
     */
    fun relayGroupPossible(memberContactIds: List<String>): Boolean {
        if (v2 == null || memberContactIds.isEmpty() || memberContactIds.size + 1 > MAX_GROUP_MEMBERS) return false
        return memberContactIds.distinct().size == memberContactIds.size
    }

    /**
     * Accepts the relay-group invite card the user tapped: [inviterContactId] is that card's
     * [GroupInvite.inviterContactId] (review K-L1 — a contact who knows a group id can park a
     * second card for it; only the tapped one is accepted, and only it is removed). Refused for
     * a blocked inviter. No name is chosen (contract 6.1). Accepting is also the user's yes to
     * being introduced to the members already in the group (contract 6.4): those introductions
     * are accepted without asking once the members are heard from. Blocking (relay + proof of
     * work) — background dispatcher only.
     */
    fun acceptRelayGroupInvite(groupId: String, inviterContactId: String): Boolean =
        acceptRelayGroupInviteOutcome(groupId, inviterContactId) == GroupInviteAcceptOutcome.JOINED

    /**
     * Like [acceptRelayGroupInvite] but tells the screens what to do when the join did not go
     * through, so a Join tap never ends in a dialog that silently comes back:
     * [GroupInviteAcceptOutcome.READ_FIRST] = messages of the group this phone was removed from
     * still wait in its old inbox (DRAIN_FIRST: S-M1, no façade drain; opening the group's
     * conversation shows them, then the accept goes ahead); [GroupInviteAcceptOutcome.TRY_LATER] =
     * not now (no transport, no answer, or a lease of ours may still hide blobs of the old inbox
     * at the relay, see [GroupV2Manager.acceptInvite]); [GroupInviteAcceptOutcome.FAILED] =
     * refused. The invitation stays in every case but [GroupInviteAcceptOutcome.JOINED].
     */
    fun acceptRelayGroupInviteOutcome(groupId: String, inviterContactId: String): GroupInviteAcceptOutcome {
        val m = v2 ?: return GroupInviteAcceptOutcome.TRY_LATER
        if (inviterContactId in blockedContactsSafe()) return GroupInviteAcceptOutcome.FAILED
        if (v2Presence.state(groupId) == false && (try { vault.getGroup(groupId) } catch (_: Exception) { null }) != null) {
            platformLogWarn(TAG, "relay group invite not accepted: an older group holds that id")
            return GroupInviteAcceptOutcome.FAILED
        }
        val r = m.acceptInvite(groupId, inviterContactId)
        val outcome = inviteAcceptOutcomeOf(r)
        if (outcome != GroupInviteAcceptOutcome.JOINED) platformLogWarn(TAG, "relay group invite not accepted: ${r.name}")
        val ok = outcome == GroupInviteAcceptOutcome.JOINED
        if (ok) {
            v2Presence.noteV2(groupId)
            // A member again: an earlier leave of this group id, finished by a sweep after
            // the leave call returned, must not keep the new membership out of the lists.
            v2LeavingLock.withLock { v2Leaving?.remove(groupId) }
        }
        refreshRelayInvites()
        return outcome
    }

    /** True for a relay group (v2) on this phone. */
    fun isRelayGroup(groupId: String): Boolean = v2Presence.stateUncached(groupId) == true

    /**
     * The roster of a relay group, names drawn now (contract 6.2): slot, member id, admin / self
     * flags, the contact id while this phone has that contact, the alias of an introduction offer
     * for the member, and the name to show (contact → offer alias → "Member N").
     */
    fun relayGroupMembers(groupId: String): List<GroupV2MemberInfo> = v2?.memberNames(groupId) ?: emptyList()

    /** G-01: the members whose removal is still under way (admin only), for the group info screens. */
    fun relayGroupMembersBeingRemoved(groupId: String): List<GroupV2MemberInfo> = v2?.membersBeingRemoved(groupId) ?: emptyList()

    /**
     * Admin of relay group [groupId]: the members to invite again (spec 4 rule 6), each linked to
     * a contact of this phone ([GroupV2MemberInfo.contactId] is never null here). The screens show
     * "Invite again" on these rows; the button calls [addMember] with that contact. Plain view
     * read, no group lock, no relay call; empty when none, not admin, or unreadable.
     */
    fun relayGroupInviteAgain(groupId: String): List<GroupV2MemberInfo> =
        if (!isRelayGroup(groupId)) emptyList() else try { v2?.membersToInviteAgain(groupId) } catch (_: Exception) { null } ?: emptyList()

    /**
     * The outgoing admin of relay group [groupId] while a hand-off is open (build spec 13.6): the
     * successor, else null. Membership is frozen meanwhile. Plain view read, no group lock.
     */
    fun relayGroupHandoffPending(groupId: String): GroupV2MemberInfo? =
        if (!isRelayGroup(groupId)) null else try { v2?.adminHandoffPending(groupId) } catch (_: Exception) { null }

    /**
     * The admin of relay group [groupId] has a hand-off open (13.6): membership is frozen and the
     * cancel applies, also when [relayGroupHandoffPending] has no successor to name. Plain view read.
     */
    fun relayGroupHandoffOpen(groupId: String): Boolean =
        isRelayGroup(groupId) && (try { v2?.adminHandoffOpen(groupId) } catch (_: Exception) { null } ?: false)

    /**
     * The outgoing admin cancels the open hand-off of relay group [groupId] (13.6 step 6). OK =
     * cancelled (the admin controls return); ALREADY = none open; RETRY_LATER = its roster is
     * already written ahead and goes through; NOT_ADMIN / NOT_FOUND. Blocking (takes the group's
     * lock, which a relay call may hold) — background dispatcher only.
     */
    fun cancelRelayGroupAdminHandoff(groupId: String): GroupV2OpResult {
        val m = v2 ?: return GroupV2OpResult.NOT_FOUND
        if (!isRelayGroup(groupId)) return GroupV2OpResult.NOT_FOUND
        return try { m.cancelAdminHandoff(groupId) } catch (e: Exception) {
            platformLogWarn(TAG, "relay group hand-off cancel failed: ${e::class.simpleName}")
            GroupV2OpResult.FAILED
        }
    }

    /** Local status of a relay group (no relay call). */
    fun relayGroupStatus(groupId: String): GroupV2GroupStatus =
        v2?.groupStatus(groupId) ?: GroupV2GroupStatus(GroupV2StatusKind.UNKNOWN, 0, emptyList())

    /**
     * Admin of relay group [groupId]: ask every member linked to a contact for a new member key
     * (contract revision 7, the "renew keys" button). Blocking (pairwise sends, maybe a roster
     * commit). OK = all asked; ALREADY = nobody needed asking (every askable member was renewed
     * within the last day); PENDING = recorded, some sends left to the sweep; NOT_FOUND = nobody
     * can be asked; NOT_ADMIN; RETRY_LATER (also: no transport). The admin's own key is renewed on
     * the same press when it is due (contract 9.3).
     */
    fun renewRelayGroupMemberKeys(groupId: String): GroupV2OpResult {
        val m = v2 ?: return GroupV2OpResult.NOT_FOUND
        if (transport("relay group key renewal") == null) return GroupV2OpResult.RETRY_LATER
        return try { m.renewMemberKeys(groupId) } catch (e: Exception) {
            platformLogWarn(TAG, "relay group key renewal failed: ${e::class.simpleName}")
            GroupV2OpResult.FAILED
        }
    }

    /**
     * Admin of relay group [groupId]: per member, renewed (when) / asked and waiting (since when) /
     * cannot (no contact link) / conflict, plus "the admin's own key is not covered". Null for a
     * phone that is not the admin. Never waits for the group's lock; no relay call.
     */
    fun relayGroupKeyRenewal(groupId: String): GroupV2KeyRenewalStatus? = v2?.keyRenewalStatus(groupId)

    /** What a group screen calls when it opens: state check, roster fetch, admin duties. Blocking (relay). */
    fun refreshRelayGroup(groupId: String): GroupV2GroupStatus {
        if (transport("relay group refresh") == null) return relayGroupStatus(groupId)
        return v2?.refresh(groupId) ?: GroupV2GroupStatus(GroupV2StatusKind.UNKNOWN, 0, emptyList())
    }

    /** True when this phone administers relay group [groupId] and [contactId] can be invited to it now. */
    fun canAddToRelayGroup(groupId: String, contactId: String): Boolean {
        if (v2 == null || !isRelayGroup(groupId)) return false
        val members = relayGroupMembers(groupId)
        if (members.none { it.isSelf && it.isAdmin }) return false
        if (members.any { it.contactId == contactId }) return false
        if (members.size + 1 > MAX_GROUP_MEMBERS) return false
        return contactFullyPaired(vault, contactId)
    }


    /**
     * "Pair again" guard: true while a relay-group invite between this phone and [contactId]
     * is unfinished here ([relayGroupInviteUnfinished]): an open invite this phone sent them,
     * an invite from them parked for an answer, or this phone's own join through them. The
     * contact menu shows a notice instead of the Pair-again confirmation, and
     * [PairAgain.retire] re-checks it. Blocking (store reads); never throws (failure = true).
     */
    fun pairAgainBlockedByGroupInvite(contactId: String): Boolean =
        relayGroupInviteUnfinished(vault, contactId, clockMs())

    /**
     * The contact-delete path: drops every reference to [contactId] from relay-group
     * state (open invites from or to it, the contact links in each group record).
     * Membership itself is untouched — a relay group does not depend on pairings.
     * Blocking (an open invite to that contact is withdrawn at the relay).
     */
    fun forgetContactInRelayGroups(contactId: String) {
        val m = v2 ?: return
        try { m.forgetContact(contactId) } catch (e: Exception) {
            platformLogWarn(TAG, "relay group contact cleanup failed: ${e::class.simpleName}")
        }
        refreshRelayInvites()
    }

    /**
     * Push-wake peek (iOS background wake): the number of blobs queued on the relay-group
     * delivery inboxes that may still be shown, null when nothing answered. Never drains a
     * message a screen has to show (review S-M1).
     *
     * Contract 6.3: contact tags and asks (posted with `X-No-Push`, never shown, never unread)
     * are counted by a peek too, so a wake that found only those would post the "new message"
     * banner for nothing. The step the unread dots use ([GroupV2Manager.absorbSilentNow], the
     * non-waiting form of [GroupV2Manager.absorbSilent]) takes them off a member inbox whose
     * count is above zero: tag / ask / drop-only blobs are applied and acknowledged, everything
     * that would be shown is released at once and still counted. It is skipped (the plain peek
     * is counted, i.e. the banner errs toward showing) when [budgetMs] since the call began is
     * spent or the group's lock is held; an unchanged count in an unchanged in / out-of-the-group
     * state reuses what the last look at THAT inbox left (forgotten when a drain of the group commits).
     *
     * A relay that says how many of the queued blobs were posted with a wake (`"loud"`, RELAY_SPEC
     * 3.5) settles the count without a lease: tags, asks and next keys are the only blobs posted
     * with `X-No-Push`, and the only ones never shown. In the group the count is then the loud
     * count (lowered by a remembered look, never raised) and no lease is taken inside the wake's
     * short budget; the next foreground sweep takes the silent blobs off. Out of the group the
     * look runs as before and the loud count may only lower what it leaves. No `"loud"` (an older
     * relay): exactly the behaviour above.
     */
    fun peekRelayGroupInboxesPending(budgetMs: Long = RELAY_GROUP_WAKE_ABSORB_BUDGET_MS): Int? {
        val started = clockMs()
        val mgr = transport("relay group wake peek") ?: return null
        val m = v2 ?: return null
        val inboxes = try { m.deliveryInboxes() } catch (_: Exception) { null }?.filter { it.groupId != null && it.role != GroupV2InboxRole.CREATING }
            ?: return null
        if (inboxes.isEmpty()) return 0
        var total: Int? = null
        for (ib in inboxes) {
            val peeked = try { mgr.peekInboxRefCounts(ib.inboxId, ib.readCap) } catch (_: Exception) { null } ?: continue
            var n = peeked.pending
            val loud = peeked.loud?.takeIf { it in 0..n }
            val gid = ib.groupId
            // A look that answered in THIS call: it saw the inbox after the peek, so the peek's loud
            // count must not cap it again (a blob that came, or whose lease ran out, in between).
            var looked = false
            if (n > 0 && gid != null && ib.role == GroupV2InboxRole.MEMBER && ib.absorbable) {
                val known = rememberedLook(ib, n)
                if (loud != null && ib.active) {
                    n = if (known != null) minOf(known.showable, loud) else loud
                } else if (known != null) {
                    n = known.showable
                } else if (clockMs() - started < budgetMs) {
                    val left = try { m.absorbSilentNow(gid) } catch (_: Exception) { null }
                    if (left != null && left.inboxId == ib.inboxId) {
                        n = if (loud != null) loudAfterLook(left, peeked.pending, loud) else left.showable
                        looked = true
                        rememberLook(gid, left)
                    }
                }
            }
            // Never more than the blobs posted with a wake: the loud count bounds what may be shown
            // (after a look, [loudAfterLook] already did, counting what came after the peek).
            if (loud != null && !looked) n = minOf(n, loud)
            total = (total ?: 0) + n
        }
        return total
    }

    /**
     * One peek round over the delivery inboxes; an inbox that does not answer keeps its group's last
     * dot. Never waits for a relay group's lock (review 2026-11-30, finding 5): the contact dots of
     * the same sweep are returned only after this, and an operation can hold a group's lock across
     * minutes of relay calls.
     *
     * The dots are set from the peek FIRST, and only then does the absorb step run (a lease and its
     * release: two more round trips, each of which can hang for the transport's timeout). The absorb
     * may only correct a dot: a session that ends inside it, a busy group or a lost answer leaves
     * what the peek said (production report 2026-12-01: a lock clears every dot, the next session's
     * round was cut inside the absorb before anything was set, and the group showed no dot although
     * a message waited). With [absorb] false (the connect-time prime, whose result the platforms
     * publish only when the whole prime has returned) no lease is taken at all; the first sweep of
     * the session does it.
     *
     * Between the two the platforms are told ([onRelayGroupUnreadPeeked]), and a look that answers
     * writes its own group's dot only ([correctRelayGroupUnread]): the round's peek is never written
     * a second time, so a group read while another one is looked at stays read (review of 36a882e).
     */
    private fun refreshRelayGroupUnread(mgr: MessageManager, absorb: Boolean = true) {
        val m = v2 ?: return
        val inboxes = try { m.deliveryInboxes() } catch (_: Exception) { return }
            .filter { it.groupId != null && it.role != GroupV2InboxRole.CREATING }
        val live = inboxes.mapNotNullTo(HashSet()) { it.groupId }
        if (inboxes.isEmpty()) { v2UnreadLock.withLock { v2Unread.clear() }; forgetLooksExcept(emptySet()); return }
        forgetLooksExcept(inboxes.mapTo(HashSet()) { it.inboxId })
        // Before the peek: a group read after this keeps its cleared dot ([ReadStamps]).
        val peekStamp = ReadStamps.current()
        val counts: Map<String, Int?>
        // Delivery inbox id → how many of its pending blobs were posted WITH a wake (RELAY_SPEC
        // 3.5 / 3.6 `"loud"`); no entry = not known (an older relay, a malformed value).
        val louds: Map<String, Int>
        when (val o = mgr.peekInboxesBatch(inboxes.map { MessageManager.PeekRef(it.inboxId, it.readCap) })) {
            is MessageManager.BatchPeekOutcome.Counts -> { counts = o.byInboxId; louds = o.loudByInboxId }
            else -> {
                val c = HashMap<String, Int?>()
                val l = HashMap<String, Int>()
                for (ib in inboxes) {
                    val pc = try { mgr.peekInboxRefCounts(ib.inboxId, ib.readCap) } catch (_: Exception) { null }
                    c[ib.inboxId] = pc?.pending
                    pc?.loud?.let { l[ib.inboxId] = it }
                }
                counts = c; louds = l
            }
        }
        // Delivery inbox id → what it adds to its group's dot; no entry = not known this round.
        val counted = HashMap<String, Int>()
        val toLookAt = ArrayList<GroupV2Inbox>()
        for (ib in inboxes) {
            val gid = ib.groupId ?: continue
            var n = counts[ib.inboxId] ?: continue
            val loud = louds[ib.inboxId]?.takeIf { it in 0..n }
            // Contract 6.3: contact tags and asks are never unread, but a peek counts them. A member
            // inbox whose count moved since the last look gets its tag / ask blobs taken off below
            // (shown messages are never touched).
            if (ib.role == GroupV2InboxRole.MEMBER && ib.absorbable) {
                if (n <= 0) {
                    forgetLook(ib.inboxId)
                    n = heldUpByUnsettledLook(m, ib, n)
                } else {
                    val known = rememberedLook(ib, n)
                    // The look still runs whatever the loud count says: it is what takes tags, asks
                    // and next keys off and applies them (names get linked that way).
                    if (known == null && absorb) toLookAt.add(ib)
                    if (loud != null) {
                        // The relay said how many were posted with a wake: that is the dot, from the
                        // first moment, without a lease (see [loudDot]).
                        n = loudDot(m, ib, loud, known) ?: continue
                    } else if (known != null) n = known.showable
                    else {
                        // Not looked at yet. IN the group every queued blob is a message or a tag /
                        // ask: the plain peek is the dot until the look lowers it (a tag or ask
                        // counted meanwhile is the cost — only on a relay that sends no loud
                        // count). OUT of the group (removed, needs a new
                        // invite) never the plain peek, which would bring back the dot of blobs this
                        // phone can never open and that opening the group cannot clear (dynamic
                        // device run 2026-11-30): unknown, the group keeps its last dot.
                        if (!ib.active) continue
                    }
                }
            } else if (loud != null) {
                // Any other inbox (a heal inbox, a member inbox while joining / leaving): the plain
                // peek as before, lowered to the blobs posted with a wake.
                n = loud
            }
            counted[ib.inboxId] = n
        }
        val unknown = setRelayGroupUnread(live, inboxes, counted, peekStamp)
        if (toLookAt.isEmpty()) return
        publishRelayGroupUnread()
        for (ib in toLookAt) {
            val gid = ib.groupId ?: continue
            // Busy or no answer: what was set above stands.
            val left = try { m.absorbSilentNow(gid) } catch (_: Exception) { null }
            if (left == null || left.inboxId != ib.inboxId) continue
            rememberLook(gid, left)
            // With a loud count the look no longer makes the dot right; it may still lower it (a blob
            // posted with a wake that can only be dropped), never raise it past the loud count plus
            // what arrived after the peek (see [loudAfterLook]).
            val shown = louds[ib.inboxId]?.let { loud ->
                counts[ib.inboxId]?.let { pending -> loudAfterLook(left, pending, loud) }
            } ?: left.showable
            // A look that took everything it was served (tags / asks) says nothing about blobs an
            // earlier, unsettled look still hides: the same floor as a peek of 0.
            counted[ib.inboxId] = heldUpByUnsettledLook(m, ib, shown)
            // A corrected dot goes to the screen now, not when the round has returned: the next
            // group's look may stall for the transport's timeout, and a dot the peek lit for a
            // group that held only silent blobs would stay on screen that long.
            if (correctRelayGroupUnread(gid, inboxes, counted, setFromPeek = gid !in unknown, peekStamp = peekStamp)) publishRelayGroupUnread()
        }
    }

    /** Tells the platform that the relay-group dots changed inside a round ([onRelayGroupUnreadPeeked]). */
    private fun publishRelayGroupUnread() {
        try { onRelayGroupUnreadPeeked?.invoke() } catch (e: Exception) {
            platformLogWarn(TAG, "relay group dots not published: ${e::class.simpleName}")
        }
    }

    /**
     * A look whose lease was never seen settled (a session that ended inside it, a lost release) may
     * be why the relay shows nothing on [ib]: its blobs are hidden from a peek, and from a later
     * look, for the relay's lease time. In the group that is "something may wait", not "nothing
     * waits": a count [n] of 0 becomes 1, until the relay shows the blobs again (the next look that
     * sees them settles it) or the group is opened.
     */
    private fun heldUpByUnsettledLook(m: GroupV2Manager, ib: GroupV2Inbox, n: Int): Int {
        val gid = ib.groupId ?: return n
        return if (n <= 0 && ib.active && m.unsettledLookMayHide(gid, ib.inboxId)) 1 else n
    }

    /**
     * The dot of a member delivery inbox with pending blobs whose loud count [loud] (posted WITHOUT
     * `X-No-Push`, RELAY_SPEC 3.5 / 3.6) the relay gave. Contract 6.3 / 8.2: kinds 4, 5 and 6 are the
     * only group posts sent with `X-No-Push` and the only kinds never shown, so the loud count is an
     * upper bound on what this inbox may still show — a blob posted with a wake that can only be
     * dropped (a forged tag, a replay, a kind this build does not know) is in it; a silent blob
     * never is. A remembered look's [GroupV2Left.showable] is an upper bound too (it counts silent
     * blobs queued behind a shown one, and everything behind a newer roster), so the smaller of the
     * two is used. A blob under a lease is in NEITHER number (the relay hides it from a peek), so
     * the unsettled-look floor applies to the result exactly as to a peek of 0.
     *
     * OUT of the group (removed, needs a new invite) the loud count includes blobs that need a
     * roster this phone can never fetch: it may lower a dot, never bring one back. Without a
     * remembered look, a loud count of 0 is a definite 0 (nothing showable can wait) and any other
     * is unknown (null: the group keeps its last dot), exactly as without a loud count.
     */
    private fun loudDot(m: GroupV2Manager, ib: GroupV2Inbox, loud: Int, known: GroupV2Left?): Int? {
        if (!ib.active) return if (known != null) minOf(known.showable, loud) else if (loud == 0) 0 else null
        return heldUpByUnsettledLook(m, ib, if (known != null) minOf(known.showable, loud) else loud)
    }

    /**
     * After a look answered on an inbox whose peek said [pending] blobs, [loud] of them posted with a
     * wake: what may still be shown. The look's [GroupV2Left.showable] bounds it, and so does the loud
     * count plus the blobs that came after the peek (the look was served `queued + taken`; a blob
     * that arrived in between is counted as loud, the safe side). The look can lower the loud count
     * (a loud blob that could only be dropped) but never raise it with silent blobs it left behind a
     * shown message.
     *
     * Floor (review of 3390d13d): a look that itself OPENED a message that is shown counts one, even
     * when the sums say nothing arrived — the quiet blob the peek counted can have expired while an
     * earlier lease released a message, and the queue is then no longer than it was.
     */
    private fun loudAfterLook(left: GroupV2Left, pending: Int, loud: Int): Int = loudAfterLookCount(left, pending, loud)

    /**
     * Writes the relay-group dots of one round's peek: a group with an inbox missing from [counted]
     * keeps its last dot. Returns those groups (not known this round). A count above 0 for a
     * group read after [peekStamp] is not written (the read's clear stands; [ReadStamps]).
     */
    private fun setRelayGroupUnread(live: Set<String>, inboxes: List<GroupV2Inbox>, counted: Map<String, Int>, peekStamp: Long): Set<String> {
        val per = HashMap<String, Int>()
        val unknown = HashSet<String>()
        for (ib in inboxes) {
            val gid = ib.groupId ?: continue
            val n = counted[ib.inboxId]
            if (n == null) unknown.add(gid) else per[gid] = (per[gid] ?: 0) + n
        }
        v2UnreadLock.withLock {
            v2Unread.keys.retainAll(live)
            for (gid in live) {
                if (gid in unknown) continue
                val n = per[gid] ?: 0
                if (ReadStamps.groupAnswerStillCurrent(gid, n, peekStamp)) v2Unread[gid] = n
            }
        }
        return unknown
    }

    /**
     * A look at an inbox of [groupId] answered: that group's dot, and no other, is written from
     * [counted]. With [setFromPeek] (this round's peek had set the dot) a group that has no entry
     * any more was read, left or scrubbed while the looks ran, and stays as it is; the next round's
     * peek speaks for it. Nothing is written while another inbox of the group is still unknown,
     * nor a count above 0 when the group was read after the round's [peekStamp] (the sum
     * still holds that peek's answers for the group's other inboxes; [ReadStamps]).
     */
    private fun correctRelayGroupUnread(groupId: String, inboxes: List<GroupV2Inbox>, counted: Map<String, Int>, setFromPeek: Boolean, peekStamp: Long): Boolean {
        var sum = 0
        for (ib in inboxes) if (ib.groupId == groupId) sum += counted[ib.inboxId] ?: return false
        return v2UnreadLock.withLock {
            if (!ReadStamps.groupAnswerStillCurrent(groupId, sum, peekStamp)) false
            else if (!setFromPeek || groupId in v2Unread) {
                val changed = v2Unread[groupId] != sum
                v2Unread[groupId] = sum
                changed
            } else false
        }
    }

    /** What the last absorb left on one delivery inbox, and the group it belongs to. */
    private class AbsorbedLook(val groupId: String, val left: GroupV2Left)

    private val v2AbsorbLock = SyncLock()
    /**
     * RAM, keyed by delivery INBOX id (a re-accepted group has a new inbox; review 2026-11-30,
     * finding 9): what the last absorb left. An unchanged queued count in an unchanged in / out-of-
     * the-group state is not leased again; its showable count is used as it is. A drain of the group
     * that commits forgets its entries (finding 10: what it acknowledged is no longer what waits).
     */
    private val v2AbsorbedAt = HashMap<String, AbsorbedLook>()

    private fun rememberedLook(ib: GroupV2Inbox, n: Int): GroupV2Left? = v2AbsorbLock.withLock {
        v2AbsorbedAt[ib.inboxId]?.left?.takeIf { it.queued == n && it.active == ib.active && it.inboxId == ib.inboxId }
    }

    private fun rememberLook(groupId: String, left: GroupV2Left) {
        val ib = left.inboxId ?: return
        v2AbsorbLock.withLock { v2AbsorbedAt[ib] = AbsorbedLook(groupId, left) }
    }

    private fun forgetLook(inboxId: String) { v2AbsorbLock.withLock { v2AbsorbedAt.remove(inboxId) } }

    private fun forgetLooksExcept(inboxIds: Set<String>) { v2AbsorbLock.withLock { v2AbsorbedAt.keys.retainAll(inboxIds) } }

    /** A drain of relay group [groupId] committed: what the last looks at its inboxes left is stale. */
    private fun forgetLooksOfGroup(groupId: String) {
        v2AbsorbLock.withLock { v2AbsorbedAt.values.removeAll { it.groupId == groupId } }
    }

    /** Starts the background relay-group pass unless one ran recently or is running. */
    private fun scheduleRelayGroupSweep() {
        val m = v2 ?: return
        val now = clockMs()
        val admitted = v2SweepLock.withLock {
            val stale = v2SweepInFlight && now - v2SweepStartedMs > RELAY_GROUP_SWEEP_STALE_MS
            if ((v2SweepInFlight && !stale) || (!v2SweepInFlight && v2SweepStartedMs != 0L && now - v2SweepStartedMs in 0 until RELAY_GROUP_SWEEP_MIN_INTERVAL_MS)) false
            else { v2SweepInFlight = true; v2SweepStartedMs = now; true }
        }
        if (!admitted) return
        val work = {
            try { runRelayGroupSweep(m) } finally { v2SweepLock.withLock { v2SweepInFlight = false } }
        }
        try { relayGroupWorkLauncher(work) } catch (e: Exception) {
            v2SweepLock.withLock { v2SweepInFlight = false }
            platformLogWarn(TAG, "relay group sweep not started: ${e::class.simpleName}")
        }
    }

    /** Resume + admin duties + post-move rotation + invite refresh. Never throws. */
    internal fun runRelayGroupSweep(manager: GroupV2Manager? = v2) {
        val m = manager ?: return
        try {
            if (!vault.isOpen || transport("relay group sweep") == null) return
            val before = relayGroupFingerprint()
            m.resumePending()
            m.sweepAll()
            val api = relayApi
            val http = relayHttp
            if (api != null && http != null) GroupV2MoveRotation.runPass(vault, m, api, http, relayBaseUrl)
            refreshRelayInvites()
            if (relayGroupFingerprint() != before) controlNudgeLock.withLock { pendingControlNudge = true }
        } catch (e: Exception) {
            platformLogWarn(TAG, "relay group sweep failed: ${e::class.simpleName}")
        }
    }

    /**
     * At unlock (off the caller's thread): prune expired keys + bring the group rows in
     * step, refresh the invite list, and — when a transport already exists — finish the
     * written-ahead steps. Without a transport the first control sweep resumes them.
     * Never throws.
     */
    internal fun relayGroupsAtUnlock() {
        val m = v2 ?: return
        // Contract 6.1: the "last used nickname" is gone; a value left by an earlier build is deleted.
        try { if (vault.getMeta(LEGACY_RELAY_GROUP_NICK_META) != null) vault.deleteMeta(LEGACY_RELAY_GROUP_NICK_META) } catch (_: Exception) { }
        try { m.unlock() } catch (e: Exception) { platformLogWarn(TAG, "relay group unlock failed: ${e::class.simpleName}") }
        refreshRelayInvites()
        if (vault.isOpen && messageManager() != null) {
            try { m.resumePending() } catch (e: Exception) { platformLogWarn(TAG, "relay group resume failed: ${e::class.simpleName}") }
        }
    }

    /** Ids, versions and member counts of the relay groups — only compared, never logged. */
    private fun relayGroupFingerprint(): String = try {
        vault.getAllGroups().filter { v2Presence.state(it.groupId) == true }.joinToString(";") { g ->
            "${g.groupId}:${g.epoch}:${g.adminMemberId}:${g.name.hashCode()}:${vault.getGroupMembers(g.groupId).size}"
        }
    } catch (_: Exception) { "" }

    // -----------------------------------------------------------------------
    // Helpers
    // -----------------------------------------------------------------------

    // String fields are read with [firstStringFieldAnywhere] (the FIRST match at
    // any depth); this number reader is DEPTH-1 only. Both are linear scans, never
    // a regex: group control bodies come from a MALICIOUS CONTACT (paired member),
    // and Kotlin/Native's recursive regex engine overflows on long values.
    private fun topLevelLong(body: String, key: String): Long? =
        parseTopLevelJson(body)[key]?.text?.toLongOrNull()

}

/** [GroupManager]'s count after a look (see `loudAfterLook` there); top-level so the rule can be tested by itself. */
internal fun loudAfterLookCount(left: GroupV2Left, pending: Int, loud: Int): Int {
    val arrived = (left.queued + left.taken - pending).coerceAtLeast(0)
    val counted = minOf(left.showable, loud + arrived)
    return if (left.opened && left.showable > 0) maxOf(counted, 1) else counted
}


/**
 * What a Join tap on a relay-group invitation came to, as the invite dialogs need it
 * ([GroupManager.acceptRelayGroupInviteOutcome]): joined (or the join is under way); the messages
 * still waiting in the group this phone was removed from must be read first (the screens open
 * that conversation); try again later; failed. Every outcome but [JOINED] keeps the invitation.
 */
enum class GroupInviteAcceptOutcome { JOINED, READ_FIRST, TRY_LATER, FAILED }

/** OK / PENDING / ALREADY joined, DRAIN_FIRST reads first, RETRY_LATER waits, everything else failed. */
internal fun inviteAcceptOutcomeOf(r: GroupV2OpResult): GroupInviteAcceptOutcome = when (r) {
    GroupV2OpResult.OK, GroupV2OpResult.PENDING, GroupV2OpResult.ALREADY -> GroupInviteAcceptOutcome.JOINED
    GroupV2OpResult.DRAIN_FIRST -> GroupInviteAcceptOutcome.READ_FIRST
    GroupV2OpResult.RETRY_LATER -> GroupInviteAcceptOutcome.TRY_LATER
    else -> GroupInviteAcceptOutcome.FAILED
}

/** What an admin hand-over attempt came to, as the group screens need it ([GroupManager.transferAdminOutcome]). */
enum class GroupAdminTransferOutcome { DONE, PENDING, FAILED }

/** OK is done, PENDING is an open hand-over still being driven, everything else failed. */
internal fun adminTransferOutcomeOf(r: GroupV2OpResult): GroupAdminTransferOutcome = when (r) {
    GroupV2OpResult.OK -> GroupAdminTransferOutcome.DONE
    GroupV2OpResult.PENDING -> GroupAdminTransferOutcome.PENDING
    else -> GroupAdminTransferOutcome.FAILED
}
