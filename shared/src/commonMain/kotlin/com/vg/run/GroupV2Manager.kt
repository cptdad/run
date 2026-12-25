package com.vg.run

// ---------------------------------------------------------------------------
// GroupV2Manager — the stateful client of relay groups ("groups v2").
//
// Contract: docs/relay-groups-wire.md (section 4 overrides section 2), plan
// docs/plan-relay-groups-2026-11-27.md. Crypto: GroupV2Crypto / GroupV2Chains /
// GroupV2Wire. Relay: RelayGroupApi. State: GroupV2Store (one vault value per
// group = the commit point of every step).
//
// STABILITY RULES this class keeps (the point of the work):
//   * Every multi-step relay flow is written ahead to the group record BEFORE its
//     first request and is resumable after a kill at any point: create (caps +
//     member key + minted inbox before POST /group), invite (join token before
//     the reservation), accept (member key + member cap + inbox before the join),
//     roster commit (sealed blob before the PUT, identical bytes on every retry,
//     chain starts installed only after the 200 — re-derived by accepting the
//     phone's OWN blob, so no chain start is ever written ahead), hand-off (the
//     new admin rotates the capability before any other admin call), leave,
//     dissolve, admin self-heal. [resumePending] finishes each; it is idempotent.
//   * Sending: the chain advance and an in-flight mark (no bytes: message content
//     is never persisted, sealed or not) are committed together before the post;
//     the sealed blob lives in RAM for that post call only and is never posted
//     again by a later session; a transport failure repeats the same bytes within
//     the call; a 409 fetches
//     + accepts the roster and seals again (≤ 3 rounds); a generic 404 checks the
//     group state and only then marks the group removed.
//   * Receiving: decrypt, then persist, then acknowledge ([GroupV2PendingDrain]);
//     NeedRoster → fetch + accept + retry; still unknown → release, stop.
//   * A rejected roster changes nothing; STALE_VERSION is normal; only a NEWER
//     roster that does not verify puts the group in "needs a new invite".
//   * A relay that reports a version below the held one (a rolled-back relay,
//     contract section 4) is never followed: a member waits for the admin, the
//     admin commits held + 1.
//   * 429 / 507 are retriable and change no group state; 400 / 411 / 413 are our
//     bugs: the call fails, nothing changes, no retry loop.
//   * One lock per group; nothing here holds one group's lock across another
//     group's network call. A scrub (lock) fences every later vault write of an
//     operation that was in flight ([epoch]).
//   * No identifier, capability, key or name in any log line.
//   * Contract revision 5 (section 6): nobody chooses a name. A member's name is
//     drawn when asked for, never stored: the phone's own contact for a linked
//     member key, else the alias of a group introduction offer, else "Member N".
//     Contact tags (kinds 4 and 5) find members who already are contacts; the
//     admin introduces the rest (ReferralManager, through [GroupV2Introductions]
//     and [GroupIntroductionPolicy]).
// ---------------------------------------------------------------------------

/** What the hook-up provides. All calls are blocking and run off the main thread. */
internal interface GroupV2Host {
    /** Mints an ordinary inbox (proof of work) for use as a delivery inbox; null on failure. The write cap is discarded. */
    fun mintDeliveryInbox(): GroupV2MintedInbox?
    /** Sends a group-scoped sealed pairwise control ([kind] = g2inv / g2join / g2dec) to [contactId]. True once the relay accepted it. */
    fun sendControl(contactId: String, groupId: String, kind: String, body: String): Boolean
    /** Wall clock, ms. */
    fun now(): Long
}

internal class GroupV2MintedInbox(val inboxId: String, val readCap: String)

/** Outcome of starting one group introduction (contract 6.4). */
internal enum class GroupV2IntroStart {
    /** Started (or already open for that pair). */
    STARTED,
    /** The admin's 512 open group introductions are taken: this pair gets none. */
    FULL,
    /** Not now (no transport, a party not a contact): try again on a later sweep. */
    RETRY,
    /** Never possible for this pair (a party is not a contact any more): give it up. */
    NEVER,
}

/**
 * The introduction side the relay-group layer asks (implemented over [ReferralManager] in the
 * session wiring). Never called while a group lock is held.
 */
internal interface GroupV2Introductions {
    /**
     * Admin (contract 6.4): introduce [contactA] (member key [pubA]) and [contactB] (member key
     * [pubB]) for group [groupId]; each offer carries `"g"` and the other party's member key.
     */
    fun start(groupId: String, contactA: String, pubA: ByteArray, contactB: String, pubB: ByteArray): GroupV2IntroStart

    /** Contract 6.2 step 2: the cleaned alias of a group introduction offer this phone holds for member [pub] of [groupId]. */
    fun offerAlias(groupId: String, pub: ByteArray): String?
}

/** Test seam: thrown by [GroupV2Manager.checkpoint] to simulate a process kill at a named point. */
internal open class GroupV2KillSignal(val point: String) : RuntimeException("kill at checkpoint")

enum class GroupV2CreateStatus { CREATED, BAD_INPUT, RETRY_LATER, FAILED }

data class GroupV2CreateResult(val status: GroupV2CreateStatus, val groupId: String?)

enum class GroupV2OpResult { OK, PENDING, DRAIN_FIRST, NOT_FOUND, NOT_ADMIN, NOT_MEMBER, ALREADY, FULL, INVITE_OPEN, MUST_HAND_OFF, BAD_INPUT, RETRY_LATER, FAILED }

enum class GroupV2SendStatus { DELIVERED, NOT_MEMBER, WAITING_FOR_ADMIN, RETRY_LATER, FAILED }

/** [advanceDeferred]: RETRY_LATER because a roster advance waits for this phone's inbox to be drained (5.2); drain, then send again. */
data class GroupV2SendOutcome(val result: GroupSendResult, val status: GroupV2SendStatus, val advanceDeferred: Boolean = false)

/**
 * SEND_NOT_DELIVERED: a send whose outcome this phone never learned (the session ended between sealing and the answer; no bytes are kept, so it is never posted again), or an old build's written-ahead post dropped unposted: it may not have been delivered.
 * ADMIN_CHANGED: an accepted roster names a different admin ([GroupV2Event.name] is the new admin's name as this phone shows it).
 */
enum class GroupV2EventKind { SCREENSHOT, LEAVING_NOTICE, MEMBER_JOINED, MEMBER_GONE, SEND_NOT_DELIVERED, ADMIN_CHANGED }

/**
 * [name]: the member's name as this phone shows it (contract 6.2: the contact's name, else an
 * introduction offer's alias, else "Member N"), drawn when the event is handed out; empty for
 * SEND_NOT_DELIVERED. [contactId]: the linked contact when it still exists. [memberId]: the
 * member's stable id ([groupV2MemberId]) when known, else empty.
 */
data class GroupV2Event(
    val groupId: String,
    val kind: GroupV2EventKind,
    val name: String,
    val contactId: String?,
    val timestampMs: Long,
    val memberId: String = "",
    /** The event is about this phone itself (e.g. ADMIN_CHANGED after a hand-off to it); [name] is then [GroupV2Manager.MEMBER_SELF_KEY]'s text. */
    val isSelf: Boolean = false,
)

data class GroupV2DrainResult(
    val messages: List<GroupMessage>,
    val events: List<GroupV2Event>,
    /** True when the drain stopped at a blob whose roster could not be obtained (released, not acknowledged). */
    val stopped: Boolean,
)

data class GroupV2InviteInfo(
    val groupId: String,
    val inviterContactId: String,
    val groupName: String,
    val memberCount: Int,
    val receivedAt: Long,
    /** This phone already holds the group as removed / needing a new invite: accepting replaces that identity, history kept. */
    val replacesExisting: Boolean,
)

enum class GroupV2InboxRole { MEMBER, CREATING, HEALING }

/**
 * [active]: the group's status was ACTIVE when the record was read (member inbox; true for the other roles).
 * [absorbable]: [GroupV2Manager.absorbSilent] can look at this inbox (a member inbox of an ACTIVE,
 * REMOVED or NEEDS_INVITE group); for any other inbox the plain peek is its count.
 */
data class GroupV2Inbox(
    val groupId: String?, val inboxId: String, val readCap: String, val role: GroupV2InboxRole,
    val active: Boolean = true, val absorbable: Boolean = false,
)

/**
 * What [GroupV2Manager.absorbSilent] left on a delivery inbox.
 *  * [queued] — the blobs still queued, all of them (what a peek answers now);
 *  * [showable] — of those, the blobs this identity may still show. Smaller than [queued] only when
 *    this phone is out of the group (removed, needs a new invite) and blobs wait that need a roster
 *    it can no longer fetch: they are never shown, so they are never unread;
 *  * [active] — the group's status was ACTIVE when this was counted;
 *  * [inboxId] — the delivery inbox this was counted on (a re-accepted group has a new one);
 *  * [taken] — how many served blobs this look acknowledged (tags / asks / next keys and blobs that
 *    can only be dropped), so `queued + taken` is what the relay served it. Lets the unread dot tell
 *    a blob that arrived after the peek from one the peek already counted (GroupManager's loud rule);
 *  * [opened] — this look itself opened at least one queued blob as a message that is shown, and left
 *    it queued for the screen. That is certain, whatever the counts of an earlier peek say (a blob
 *    the peek counted may have expired and another been released in between), so it is a floor of
 *    one under the unread count and the wake (review of 3390d13d).
 */
class GroupV2Left(
    val queued: Int, val showable: Int, val active: Boolean, val inboxId: String? = null, val taken: Int = 0,
    val opened: Boolean = false,
)

/**
 * One member as the screens show it (contract 6.2), drawn when asked for:
 *  * [contactId] — the contact this phone links to the member key, only while that contact exists;
 *  * [offerAlias] — the cleaned alias of a group introduction offer this phone holds for the member;
 *  * [name] — the contact's current name, else [offerAlias], else "Member N" (N = [slot] + 1,
 *    [GroupV2Manager.MEMBER_UNNAMED_KEY]); for [isSelf] the text of [GroupV2Manager.MEMBER_SELF_KEY] ("You").
 */
data class GroupV2MemberInfo(
    val slot: Int,
    val name: String,
    val memberId: String,
    val isAdmin: Boolean,
    val isSelf: Boolean,
    val contactId: String?,
    val offerAlias: String? = null,
)

enum class GroupV2StatusKind { OK, JOINING, WAITING_FOR_ADMIN, REMOVED, NEEDS_NEW_INVITE, LEAVING, UNKNOWN }

data class GroupV2GroupStatus(
    val kind: GroupV2StatusKind,
    /** Roster members the relay does not list as active (last state read). */
    val membersNotReceiving: Int,
    /** Admin only: names (drawn like [GroupV2MemberInfo.name]) of members dropped because the relay lost their slot; they need a new invite. */
    val needNewInvite: List<String>,
    /**
     * A format-8 group (Rún 3.0) this phone can no longer open: its admin holds no usable chain
     * for this phone's key, or the newest roster is beyond this phone's chain. The UI shows
     * `group_shut_out_notice` and turns the composer off. Cleared by the next roster this phone
     * opens.
     */
    val shutOut: Boolean = false,
)

/**
 * Contract revision 7, admin view of one member's key renewal:
 *  * NONE — never asked (or the last request lapsed unanswered);
 *  * WAITING — asked, the new key is not in a roster yet ([GroupV2MemberKeyStatus.sinceMs] = when asked);
 *  * RENEWED — a roster carries the member's new key ([GroupV2MemberKeyStatus.sinceMs] = when installed);
 *  * CANNOT — no contact of this phone is linked to the member: there is nobody to ask;
 *  * CONFLICT — the member's contact answered with two different keys (a copy of that phone answers
 *    too): nothing more is committed for it; the way out is remove and invite again.
 */
enum class GroupV2KeyRenewalState { NONE, WAITING, RENEWED, CANNOT, CONFLICT }

data class GroupV2MemberKeyStatus(val slot: Int, val memberId: String, val state: GroupV2KeyRenewalState, val sinceMs: Long)

/**
 * Admin only ([GroupV2Manager.keyRenewalStatus]): one entry per other member. [adminKeyNotCovered]
 * (contract revision 8, 9.3): the admin's own key cannot be renewed just now, because an invite is
 * still open (an invitee could not follow the change); false otherwise — the button and the weekly
 * sweep renew it.
 */
data class GroupV2KeyRenewalStatus(val members: List<GroupV2MemberKeyStatus>, val adminKeyNotCovered: Boolean = false)

/** A screen drain: [result] is shown first, then [commit] persists and acknowledges; [abandon] releases. */
class GroupV2PendingDrain internal constructor(
    val result: GroupV2DrainResult,
    private val onCommit: () -> Boolean,
    private val onAbandon: () -> Unit,
) {
    private val lock = SyncLock()
    private var settled = false

    /** Persist then acknowledge. False when nothing was persisted (the relay re-delivers). Idempotent. */
    fun commit(): Boolean {
        lock.withLock { if (settled) return false; settled = true }
        return onCommit()
    }

    /** Release the lease so the blobs come back at once. Idempotent. */
    fun abandon() {
        lock.withLock { if (settled) return; settled = true }
        onAbandon()
    }
}

/** Group name rule (3.1): 1 to 256 UTF-8 bytes, no control characters. */
fun isValidGroupV2Name(n: String): Boolean {
    if (n.isBlank() || n.any { groupV2ForbiddenChar(it) }) return false
    val b = GroupV2Wire.utf8Exact(n) ?: return false
    return b.size in GroupV2Wire.NAME_MIN_BYTES..GroupV2Wire.NAME_MAX_BYTES
}

/** Display form of a relay- or peer-supplied name: forbidden characters removed. */
fun sanitizeGroupV2Display(s: String): String = s.filterNot { groupV2ForbiddenChar(it) }

/** C0 / C1 controls, line / paragraph separators, and the bidi embedding / override / isolate controls. */
internal fun groupV2ForbiddenChar(c: Char): Boolean {
    val code = c.code
    if (code < 0x20 || code in 0x7F..0x9F) return true
    if (code == 0x2028 || code == 0x2029) return true
    if (code in 0x202A..0x202E || code in 0x2066..0x2069 || code == 0x200E || code == 0x200F || code == 0x061C) return true
    return false
}

/** `memberId` of a v2 member for the ordinary group rows: the first 16 hex characters of SHA-256(public key). */
internal fun groupV2MemberId(pub: ByteArray): String = bytesToHex(sha256(pub)).take(16)

internal class GroupV2Manager(
    private val vault: VaultDatabase,
    private val api: RelayGroupApi,
    private val host: GroupV2Host,
    /** Secure random source (injectable so the contact-gain re-send spacing is testable). */
    private val secureRandom: (Int) -> ByteArray = { generateSecureRandom(it) },
) : GroupIntroductionPolicy {
    companion object {
        private const val TAG = "GroupV2"
        const val KIND_INVITE = "g2inv"
        const val KIND_JOIN = "g2join"
        const val KIND_DECLINE = "g2dec"
        /** Contract revision 7: admin → member, "renew your member key" (`{"v":"1"}`). */
        const val KIND_RENEW_KEY = "g2rk"
        /** Contract revision 7: member → admin, the next member key (`{"v":"1","slot":"n","pk":"…"}`). */
        const val KIND_NEW_KEY = "g2key"
        /** Format 8 (13.6): the outgoing admin hands its successor the members' chain values. */
        const val KIND_HANDOFF_VALUES = "g2hv"
        /** Format 8 (13.6): the successor's answer to a `g2hv`: the nonce and SHA-256 of the values. */
        const val KIND_HANDOFF_ACK = "g2hvack"
        /** Parse limit of a `g2hv` body (its values field alone may be 5 496 characters). */
        const val MAX_HANDOFF_BODY = 8192
        /** Format 8: a hand-off without an answer for this long is cancelled (13.6). */
        const val HANDOFF_LIFE_MS = 7L * 24 * 60 * 60 * 1000
        /** Format 8: handed values a successor holds, at most this long when no hand-off roster comes. */
        const val HANDED_IN_LIFE_MS = 8L * 24 * 60 * 60 * 1000
        /** Contract revision 7: an unanswered key-renewal request lapses after this. */
        const val KEY_REQ_LIFE_MS = 7L * 24 * 60 * 60 * 1000
        /** Contract revision 7: a member makes no new pending key within this of taking one into use. */
        const val KEY_PROMOTION_REST_MS = 24L * 60 * 60 * 1000
        /** Contract revision 7: the kind-6 announcement of the same pending key goes again at most this often. */
        const val KEY_ANNOUNCE_REPEAT_MS = 60L * 60 * 1000
        /** Contract revision 7: the sweep commits at most one key roster per this, and [KEY_ROSTERS_PER_WINDOW] per [KEY_ROSTER_WINDOW_MS]. */
        const val KEY_ROSTER_GAP_MS = 60L * 60 * 1000
        const val KEY_ROSTER_WINDOW_MS = 48L * 60 * 60 * 1000
        const val KEY_ROSTERS_PER_WINDOW = 8
        /** Unconfirmed successions kept per old key (a copy of a phone may announce a second one). */
        private const val MAX_LINKS_PER_OLD = 2
        private const val TRANSPORT_ATTEMPTS = 3
        private const val SEND_ROUNDS = 3
        private const val RECONCILE_ROUNDS = 6
        /** One advance / join walk takes at most this many steps (the relay keeps up to 64 superseded rosters plus the current one). */
        private const val MAX_ADVANCE_STEPS = 160
        /**
         * How long a lease whose settlement this phone has not seen may hide blobs from a peek. The
         * relay's lease is 60 s by default but configurable up to 3 600 s (RELAY_SPEC 3.3) and the
         * answer does not say which, so the longest one plus a minute (review 7baa237).
         */
        const val LEASE_UNKNOWN_MS = 3_660_000L
        /**
         * The window the KEY-EVICTION guard ([blobsMayWait]) gives such a lease: the relay's default
         * lease plus margin. Not the longest lease: that would hold back a send's roster advance for
         * an hour after any lost lease answer once the kept window is full. The destructive re-accept
         * (deleting the old inbox) holds for this window too since 2026-12-24 (it waited
         * [LEASE_UNKNOWN_MS] before), then looks at the old inbox itself. A relay configured above
         * 60 s is the residual of both (docs/vault-relay-internals.md).
         */
        const val LEASE_EVICT_GUARD_MS = 70_000L
        /**
         * How long the note of an unread look that was never seen settled ([noteLookBegun]) keeps a
         * dot on a group whose peek answers 0. Not the relay's longest lease: the note decides a
         * dot and nothing else, and with [LEASE_UNKNOWN_MS] one look cut by a closing app left a dot
         * for 61 minutes on a group that held contact tags only (already acknowledged, so the relay
         * never shows them again): a dot that opens an empty group. Dynamic device run 2026-12-02:
         * three phones of five on one day, each closed a few seconds after joining a group.
         *
         * The note is written BEFORE the request, and the relay starts its lease when it serves it,
         * which over Tor can be the transport's whole timeout later. So: that timeout (60 s on both
         * platforms), the relay's DEFAULT lease (60 s) and a margin. The residual is a relay
         * configured above 60 s: there a message a cut look still hides has no dot from this
         * window's end until that lease lapses and the plain peek counts it again.
         */
        const val LOOK_NOTE_MS = 130_000L
        const val RENEW_MS = 7L * 24 * 60 * 60 * 1000
        const val RESERVATION_MS = 7L * 24 * 60 * 60 * 1000
        private const val MAX_EVENTS = 64
        private const val MAX_LANDED = 64
        private const val MAX_CONTROL_BODY = 4096
        /** Back-off of the sweep's re-check of a REMOVED / NEEDS_INVITE group (S-H1). */
        const val RECHECK_MIN_MS = 60_000L
        const val RECHECK_MAX_MS = 60L * 60 * 1000
        /** Back-off bounds of a g2inv re-send / g2join re-announce (S-H2). */
        const val RESEND_MIN_MS = 15L * 60 * 1000
        const val RESEND_MAX_MS = 24L * 60 * 60 * 1000
        /**
         * `strings_shared.xml` key of the name of a member who is neither a contact nor named by an
         * introduction offer (contract 6.2 step 3): format `Member %1$d`, the argument is slot + 1.
         */
        const val MEMBER_UNNAMED_KEY = "group_member_unnamed"
        /** `strings_shared.xml` key of this phone's own entry in a member list or notice: format `You` (no argument). */
        const val MEMBER_SELF_KEY = "group_member_you"
        /** Contract 6.3: a kind-5 ask is answered with a kind 4 at most once per this interval per group. */
        const val TAGS_ANSWER_MIN_MS = 10L * 60 * 1000
        /** Contract 6.3: a kind-5 ask is repeated at most once per this interval per group (while a member was not heard from). */
        const val ASK_REPEAT_MS = 24L * 60 * 60 * 1000
        /** A tag post that did not go out is tried again after this plus up to ~2 minutes of spread. */
        private const val TAGS_RETRY_MIN_MS = 60_000L
        /**
         * Contract 6.3: after a contact-gain tag re-send in one group, no other group's owed re-send
         * goes out before a gap drawn uniformly from this range (inclusive, secure random), so a
         * member of two of this phone's groups does not see two tag posts at the same instant.
         */
        const val TAG_GAP_MIN_MS = 10L * 60 * 1000
        const val TAG_GAP_MAX_MS = 60L * 60 * 1000
        /** Groups put first in line for the owed-tag re-send by a finished introduction (RAM). */
        private const val MAX_TAGS_FIRST = 64
    }

    /**
     * Who starts the admin's group introductions and supplies the offer aliases (contract 6.2,
     * 6.4). Set once by the session wiring; null = no introductions (names fall back to "Member N").
     */
    @kotlin.concurrent.Volatile
    internal var introductions: GroupV2Introductions? = null

    private val store = GroupV2Store(vault)

    /** Test seam: called at every write-ahead step boundary. */
    internal var checkpoint: (String) -> Unit = {}

    /** Diagnostics seam: the reason of every blob a drain dropped (counts only; never logged with an identifier). */
    internal var onDrop: (GroupV2DropReason) -> Unit = {}

    /** Test seam: a post an older build wrote ahead with its bytes, dropped unposted (counted as not delivered) once the record was rewritten. */
    internal var onPendingPostLost: () -> Unit = {}

    /** Diagnostics seam: fixed phrases only (never an identifier). */
    internal var onDiag: (String) -> Unit = {}

    /** A conversation event before its name is drawn (contract 6.2: at hand-out time, never stored). */
    private class RawEvent(val kind: GroupV2EventKind, val pub: ByteArray?, val slot: Int, val link: String?, val ts: Long, val self: Boolean = false)

    /**
     * Contract revision 7, RAM: a same-slot key replacement ([old] → [new]) whose kind-6 announcement
     * has not been read. Its MEMBER_GONE / MEMBER_JOINED wait until a completed drain did not bring the
     * announcement ([ripe]: it was already held when that drain began), and are dropped if one did.
     */
    private class HeldSwap(val old: ByteArray, val new: ByteArray, val oldSlot: Int, val newSlot: Int, val oldLink: String?, val ts: Long) {
        var ripe = false
    }

    private class Ctx(var st: GroupV2State, var chains: GroupV2ChainState, val gidBytes: ByteArray) {
        private var pairs: GroupV2PairKeyCache? = null
        /** Pair-key caches of retired own keys (contract revision 7), by own public key. */
        private val oldPairs = HashMap<String, GroupV2PairKeyCache>()
        val events = ArrayList<RawEvent>()
        val heldSwaps = ArrayList<HeldSwap>()
        /** Set when this copy was discarded (failed commit, scrub): it must never be written again. */
        var dead = false
        var lastGoneSlot = -1
        /** RAM: a leased retrieve whose answer was lost may hide blobs from peek until this time. */
        var leaseUnknownUntil = 0L
        /**
         * RAM: after the last drain, how many blobs it left because this identity cannot open them
         * (not ACTIVE, newer roster); -1 = unknown. Once that drain is committed, a peek at or below
         * this count means only such blobs wait ([acceptInvite] then replaces the identity).
         */
        var unreadableLeft = -1
        /**
         * RAM, finding D01 (2026-12-01): the highest `current` roster version the relay reported to
         * [advance] since the last reset (-1 = none). A screen drain resets it right after it takes its
         * lease, so a value it then reads comes from a roster read made AFTER every leased blob was
         * posted: the relay takes a post only under its current version (2.8), so a leased blob whose
         * version is above this value was never posted by a member under that version (a forgery).
         */
        var relayCurrentSeen = -1

        fun pairCache(): GroupV2PairKeyCache {
            val p = pairs
            if (p != null && p.isFor(st.ownPub)) return p
            p?.wipe()
            return GroupV2PairKeyCache(gidBytes, st.ownPriv, st.ownPub).also { pairs = it }
        }

        /** The cache for own key [own]: the current one, or a retired one still held (null = not held). */
        fun pairCacheFor(own: ByteArray): GroupV2PairKeyCache? {
            if (own.contentEquals(st.ownPub)) return pairCache()
            val id = encodeBase64Url(own)
            oldPairs[id]?.let { return it }
            val r = st.retired.firstOrNull { it.pub.contentEquals(own) } ?: return null
            return GroupV2PairKeyCache(gidBytes, r.priv, r.pub).also { oldPairs[id] = it }
        }

        /** What [GroupV2Crypto.openMessage] takes: the own key of a blob's version picks the cache. */
        val keysFor: (ByteArray) -> GroupV2PairKeyCache? = { pairCacheFor(it) }

        fun dropPairs() {
            pairs?.wipe(); pairs = null
            val all = oldPairs.values.toList()
            oldPairs.clear()
            for (c in all) c.wipe()
        }

        fun wipe() { dead = true; dropPairs(); chains.wipe(); st.wipe() }
    }

    private val mapLock = SyncLock()
    private val groupLocks = HashMap<String, SyncLock>()
    private val cache = HashMap<String, Ctx>()
    private val createLock = SyncLock()
    private val inviteLock = SyncLock()
    private val fence = SyncLock()
    private var epoch = 0L
    /** Under [mapLock]: group id → (next re-check time, current interval) of a REMOVED / NEEDS_INVITE group (S-H1). */
    private val recheckAt = HashMap<String, Pair<Long, Long>>()
    /**
     * Under [mapLock], RAM: delivery inbox id → (lease token → until when). Every lease this phone
     * took on a delivery inbox and has not seen settled — an absorb's (review 2026-11-30, finding 3)
     * or a screen drain's, live or abandoned with its release unanswered (review b6d61a4, P1) — may
     * hide that inbox's blobs from a peek. Consulted before a re-accept deletes the old inbox and
     * before a version is evicted from the kept window ([blobsMayWait]). An entry lapses with the
     * relay's lease (plus margin, [LEASE_UNKNOWN_MS]); a confirmed settlement removes it.
     */
    private val leasesOut = HashMap<String, HashMap<String, Long>>()

    /**
     * Under [mapLock], RAM: inbox id → (fence key, the value it held before this session wrote it)
     * for the durable fences this session wrote ([noteLeaseOut] with a group).
     */
    private val fencesWritten = HashMap<String, Pair<String, Long?>>()

    /**
     * A lease on [inbox] is out until settled. With [fenceGroup] (a group this phone is OUT of: only
     * there a re-accept may delete the inbox) the fence is also written to the vault
     * ([GroupV2MetaKeys.leaseFenceKey]), so a lock or app exit before the settlement does not forget
     * it: the relay keeps the lease after this phone's RAM is gone (review 7baa237). Best effort.
     */
    private fun noteLeaseOut(inbox: String, token: String, fenceGroup: String? = null) {
        val until = now() + LEASE_UNKNOWN_MS
        mapLock.withLock { leasesOut.getOrPut(inbox) { HashMap() }[token] = until }
        if (fenceGroup == null) return
        val key = GroupV2MetaKeys.leaseFenceKey(fenceGroup, inbox)
        try {
            val prev = vault.getMeta(key)?.toLongOrNull()
            if (prev == null || prev < until) vault.putMeta(key, until.toString())
            mapLock.withLock { if (inbox !in fencesWritten) fencesWritten[inbox] = key to prev }
        } catch (e: Exception) {
            platformLogWarn(TAG, "lease fence not persisted: ${e::class.simpleName}")
        }
    }

    private fun noteLeaseSettled(inbox: String, token: String) {
        val restore = mapLock.withLock {
            val m = leasesOut[inbox] ?: return@withLock null
            m.remove(token)
            val t = now()
            m.values.removeAll { it <= t }
            if (m.isNotEmpty()) return@withLock null
            leasesOut.remove(inbox)
            fencesWritten.remove(inbox)
        } ?: return
        // Every lease of this session on that inbox is settled: put back what an earlier session's
        // fence said (still running) or drop the key.
        val (key, prev) = restore
        try {
            if (prev != null && prev > now()) vault.putMeta(key, prev.toString()) else vault.deleteMeta(key)
        } catch (_: Exception) { }
    }

    /**
     * A durable lease fence on [inbox] of [groupId] still running; unreadable counts as running. The
     * stored end is (time noted + [LEASE_UNKNOWN_MS]); [windowMs] counts from the time noted, as in
     * [leaseMayHide].
     */
    private fun durableFenceRunning(groupId: String, inbox: String, windowMs: Long = LEASE_UNKNOWN_MS): Boolean {
        val v = try { vault.getMeta(GroupV2MetaKeys.leaseFenceKey(groupId, inbox)) } catch (_: Exception) { return true } ?: return false
        val until = v.toLongOrNull() ?: return false
        return now() < until - LEASE_UNKNOWN_MS + windowMs
    }

    /**
     * An unread look is about to lease [inbox] of [groupId], a group this phone is IN. Written to the
     * vault BEFORE the request ([GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX]): the relay starts the lease
     * when it serves the retrieve, and on Android the answer and the release often come after a
     * lock has closed the vault and dropped the transport (phone log 2026-12-01). Null = not
     * written (the vault refused, or the session [ep] has ended): the caller then takes no lease.
     * Fenced like [commit]: nothing is written once the session was scrubbed.
     *
     * The note is per inbox, not per look. Returned: until when an EARLIER look's note on this inbox
     * still ran (0 = none). That look's lease was never seen settled and may hide blobs this look
     * will not be served, so the settlement of this look hands the value back ([noteLookSettled]).
     */
    private fun noteLookBegun(groupId: String, inbox: String, ep: Long): Long? {
        val key = GroupV2MetaKeys.unsettledLookKey(groupId, inbox)
        fence.withLock {
            if (ep != epoch) return null
            return try {
                val t = now()
                val earlier = vault.getMeta(key)?.toLongOrNull()?.takeIf { it > t } ?: 0L
                vault.putMeta(key, (t + LOOK_NOTE_MS).toString())
                earlier
            } catch (e: Exception) {
                platformLogWarn(TAG, "unread look not noted: ${e::class.simpleName}")
                null
            }
        }
    }

    /**
     * A further attempt of the same look's leased retrieve is about to go out: its lease may begin a
     * whole transport timeout from now, so the note's time starts again ([LOOK_NOTE_MS] covers ONE
     * request). Never shortens a note. False = not renewed (the session has ended, or the vault
     * refused): the caller then sends no further attempt, as [noteLookBegun] does for the first.
     */
    private fun noteLookRetried(groupId: String, inbox: String, ep: Long): Boolean {
        val key = GroupV2MetaKeys.unsettledLookKey(groupId, inbox)
        fence.withLock {
            if (ep != epoch) return false
            return try {
                val until = now() + LOOK_NOTE_MS
                if ((vault.getMeta(key)?.toLongOrNull() ?: 0L) < until) vault.putMeta(key, until.toString())
                true
            } catch (e: Exception) {
                platformLogWarn(TAG, "unread look not noted again: ${e::class.simpleName}")
                false
            }
        }
    }

    /**
     * The look's lease is settled (the relay said so), it leased nothing, or the user is looking at
     * the group. In a session that has ended nothing is written: the note stays and runs out, or the
     * next look that settles drops it.
     *
     * [earlier] (from [noteLookBegun]) is passed by a look that left nothing queued: it proved
     * nothing about an earlier look's lease, whose blobs it was not served, so that look's deadline
     * is put back while it runs. A look that left a blob queued passes 0: the peek shows a count
     * again and says so itself. So does a screen drain.
     */
    private fun noteLookSettled(groupId: String, inbox: String, ep: Long, earlier: Long = 0L) {
        val key = GroupV2MetaKeys.unsettledLookKey(groupId, inbox)
        fence.withLock {
            if (ep != epoch) return
            try {
                if (earlier > now()) vault.putMeta(key, earlier.toString())
                else if (vault.getMeta(key) != null) vault.deleteMeta(key)
            } catch (_: Exception) { }
        }
    }

    /**
     * May a lease an unread look took on [inboxId] of [groupId] — in this session or in one that
     * ended before it was settled — still hide blobs from a peek? A read that fails answers false
     * (this decides a dot, nothing else).
     */
    fun unsettledLookMayHide(groupId: String, inboxId: String): Boolean {
        val until = try { vault.getMeta(GroupV2MetaKeys.unsettledLookKey(groupId, inboxId)) } catch (_: Exception) { return false }
            ?.toLongOrNull() ?: return false
        return now() < until
    }

    /** At unlock: durable lease fences and unsettled-look notes whose time has passed are dropped. */
    private fun pruneLeaseFences() {
        val keys = try {
            vault.metaKeys().filter { it.startsWith(GroupV2MetaKeys.LEASE_FENCE_PREFIX) || it.startsWith(GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX) }
        } catch (_: Exception) { return }
        val t = now()
        for (k in keys) {
            val until = try { vault.getMeta(k) } catch (_: Exception) { continue }?.toLongOrNull()
            if (until == null || until <= t) try { vault.deleteMeta(k) } catch (_: Exception) { }
        }
    }

    /** May a lease of ours hide blobs of [inbox] from a peek right now? */
    private fun leaseMayHide(inbox: String, windowMs: Long = LEASE_UNKNOWN_MS): Boolean = mapLock.withLock {
        val m = leasesOut[inbox] ?: return@withLock false
        val t = now()
        m.values.removeAll { it <= t }
        if (m.isEmpty()) { leasesOut.remove(inbox); false }
        // Each value is (time noted + LEASE_UNKNOWN_MS): within [windowMs] of being noted?
        else m.values.any { it - LEASE_UNKNOWN_MS + windowMs > t }
    }
    /**
     * Under [mapLock], RAM, per group id: sends whose outcome this session already reported to the
     * sender but whose in-flight mark could not be lowered (the vault refused the write after the
     * post), so that mark is not shown as "may not have been delivered" (S-M4). Scrubbed with the session.
     */
    private val landedPosts = HashMap<String, Int>()

    private fun lockFor(gid: String): SyncLock = mapLock.withLock { groupLocks.getOrPut(gid) { SyncLock() } }

    private fun now(): Long = host.now()

    private fun newCap(): String = encodeBase64Url(generateSecureRandom(32))

    /** A fresh `ps` (13.6): turned into a chain value at once and wiped, never stored or sent. */
    private fun newWrapSecret(): ByteArray = secureRandom(GroupV2Wire.WRAP_SECRET_BYTES)

    // ------------------------------------------------------------ format 8 (Rún 3.0, spec 13.6 / 14.3)

    /** Debug builds only: the e2e absence override ([GroupV3DebugKnobs.absenceOverrideMs]). */
    private val absenceOverrideMs: Long? get() = GroupV3Absence.overrideFor(isDebugBuild, GroupV3DebugKnobs.absenceOverrideMs)

    /** The `"pc"` field of a format-8 `g2join` / `g2key`: exactly [GroupV3Chain.WIRE_CHARS] characters, or null. */
    private fun chainField(f: Map<String, String>): String? = f[GroupV3Chain.WIRE_FIELD]?.takeIf { it.length == GroupV3Chain.WIRE_CHARS }

    /** Admin: the version this phone seals next (a written-ahead roster's while one exists), the bound of [GroupV3AdminChains.take]. */
    private fun v3NextSeal(ctx: Ctx): Long {
        val st = ctx.st
        st.pendingRoster?.let { return it.version.toLong() }
        val t = st.v3?.table ?: return st.version + 1L
        return when (val s = t.sealVersion(ctx.relayCurrentSeen.takeIf { it >= 0 })) {
            is GroupV3SealVersion.Version -> maxOf(s.version, st.version + 1).toLong()
            else -> st.version + 1L
        }
    }

    /**
     * Admin: the version to seal next — `max(installed + 1, relay + 1, highest chain index held)`;
     * null when the relay's number is more than [GroupV3AdminChains.MAX_RELAY_LEAD] ahead (not
     * followed: nothing is sealed) or no version is left.
     */
    private fun v3SealVersion(ctx: Ctx, relay: Int?): Int? {
        val t = ctx.st.v3?.table ?: return null
        return when (val s = t.sealVersion(relay)) {
            is GroupV3SealVersion.Version -> maxOf(s.version, ctx.st.version + 1)
            GroupV3SealVersion.RelayTooFarAhead -> { onDiag("relay version too far ahead, not followed"); null }
            GroupV3SealVersion.Exhausted -> null
        }
    }

    /** Admin: does this record still need the chain of key [pub] (a member, an answered invite, a next key)? */
    private fun v3Keeps(st: GroupV2State, pub: ByteArray): Boolean =
        st.ownPub.contentEquals(pub) || st.members.any { it.pub.contentEquals(pub) } ||
            st.invites.any { it.pub?.contentEquals(pub) == true } || st.pending?.pub?.contentEquals(pub) == true ||
            st.keyReqs.any { it.doneAt == 0L && !it.conflict && it.newPub?.contentEquals(pub) == true }

    /** Admin: erases the chain of [pub] (a withdrawn, lapsed or declined invite; a dropped next key). */
    private fun v3Forget(st: GroupV2State, pub: ByteArray?) {
        if (pub == null || st.ownPub.contentEquals(pub) || st.members.any { it.pub.contentEquals(pub) }) return
        st.v3?.table?.forget(pub)
    }

    /**
     * Admin, in the install commit of an own roster [version] (after [applyAccepted]): every held
     * chain steps to `version + 1`, and the chains of keys this record no longer needs are erased.
     * False when the table refused (the install must then not be committed).
     */
    private fun v3StepTable(ctx: Ctx, version: Int): Boolean {
        val st = ctx.st
        val t = st.v3?.table ?: return true
        val out = t.afterInstall(ctx.gidBytes, version) { v3Keeps(st, it) } ?: return false
        if (out.tooFar.isNotEmpty()) onDiag("chains beyond the step bound erased n=${out.tooFar.size}")
        return true
    }

    /**
     * Admin: one absence deadline per other member's slot. A slot that is new in this roster starts
     * at `now + 30 days`; one whose key was replaced keeps its deadline (renewal carries it);
     * [freshAll]: every deadline starts now (a new admin's first install, 13.6).
     */
    private fun v3Deadlines(st: GroupV2State, before: List<GroupV2Member>, freshAll: Boolean) {
        val v3 = st.v3 ?: return
        if (!st.isAdmin) { v3.absence.clear(); return }
        val t = now()
        val slots = st.members.filter { it.slot != st.ownSlot }.map { it.slot }.toSet()
        v3.absence.removeAll { it.slot !in slots }
        for (slot in slots) {
            val d = v3.absence.firstOrNull { it.slot == slot }
            // The deadline is carried only for the same key at that slot, or its direct successor
            // (a key renewal): a new member in a reused slot starts its own.
            val prev = before.firstOrNull { it.slot == slot }?.pub
            val cur = st.members.first { it.slot == slot }.pub
            val same = prev != null && (prev.contentEquals(cur) || st.keyLinks.any { it.old.contentEquals(prev) && it.new.contentEquals(cur) })
            when {
                d == null -> v3.absence.add(GroupV3Deadline(slot, GroupV3Absence.fresh(t)))
                freshAll || !same -> { d.until = GroupV3Absence.fresh(t); d.graced = false }
            }
        }
        v3.absence.sortBy { it.slot }
    }

    /**
     * Member or admin, in the install commit of a roster opened with the own chain: [next] (the own
     * chain at `version + 1`) replaces the held value. [promoted]: it was the pending key's chain.
     */
    private fun v3OwnInstalled(st: GroupV2State, next: GroupV3MemberChainValue?, promoted: Boolean) {
        val v3 = st.v3 ?: return
        if (next == null) return
        v3.ownChain?.wipe()
        v3.ownChain = next
        if (promoted) { v3.pendingChain?.wipe(); v3.pendingChain = null }
        v3.shutOut = false
    }

    /** Any phone after an install: the admin role was left (the table goes) or taken (13.6 step 5). */
    private fun v3RoleChange(ctx: Ctx, wasAdmin: Boolean, version: Int, before: List<GroupV2Member>) {
        val st = ctx.st
        val v3 = st.v3 ?: return
        if (wasAdmin && !st.isAdmin) {
            // Erased only now: after the install of the acknowledged hand-off roster.
            v3.table?.wipe(); v3.table = null
            v3.handoff = null
            v3.absence.clear()
            v3.renewDue = false
        } else if (!wasAdmin && st.isAdmin) {
            val hv = v3.handedIn
            val t = (if (hv != null) GroupV3AdminChains.fromHandoff(ctx.gidBytes, hv.values, version) else null)
                ?: GroupV3AdminChains.emptyAt(version)
            if (t != null) {
                v3.ownChain?.let { own -> t.take(ctx.gidBytes, st.ownPub, own.encodeWire(), version + 1L) }
                // A renewal this member had already started (its next key announced to the group) is
                // carried on as the admin's own-key renewal, which seals with that key: its chain must be
                // in the table, or no roster could be sealed at all.
                val p = st.pending
                val pc = v3.pendingChain
                if (p != null && pc != null && pc.isFor(p.pub)) t.take(ctx.gidBytes, p.pub, pc.encodeWire(), version + 1L)
            }
            v3.table?.wipe()
            v3.table = t
            hv?.values?.wipe(); v3.handedIn = null
            // 13.6: after the first install as admin every other member's key is due for renewal.
            v3.renewDue = true
            v3Deadlines(st, before, freshAll = true)
            onDiag(if (hv != null) "admin chains taken over" else "admin chains taken over without values")
        } else if (!st.isAdmin) {
            // A successor whose hand-off did not come: values no committed hand-off names are erased.
            val hv = v3.handedIn
            if (hv != null && version >= hv.values.index) { hv.values.wipe(); v3.handedIn = null }
        }
    }

    /**
     * Successor: handed values are erased [HANDED_IN_LIFE_MS] after they came, whatever the
     * group's status. A status of "removed" or "needs a new invite" does NOT erase them earlier:
     * it can be a relay that did not know its groups for a while, the status comes back, and the
     * hand-off roster the outgoing admin still sends must find them. A clock behind their receipt
     * lowers the receipt to now instead of erasing them, for the same reason (that side lapses
     * after [HANDOFF_LIFE_MS], less than this life). True when [st] changed (the caller commits).
     */
    private fun v3AgeHandedIn(st: GroupV2State): Boolean {
        val v3 = st.v3 ?: return false
        val h = v3.handedIn ?: return false
        val t = now()
        if (t < h.receivedAt) { h.receivedAt = t; return true }
        if (t - h.receivedAt < HANDED_IN_LIFE_MS) return false
        h.values.wipe(); v3.handedIn = null
        return true
    }

    private fun currentEpoch(): Long = fence.withLock { epoch }

    private fun alive(ep: Long): Boolean = currentEpoch() == ep

    // ------------------------------------------------------------ cache / commit

    private fun loadCtx(gid: String): Ctx? {
        mapLock.withLock { cache[gid] }?.let { return it }
        val st = when (val r = store.readGroup(gid)) {
            is GroupV2Read.Present -> r.state
            GroupV2Read.Corrupt -> { platformLogWarn(TAG, "group record does not decode — left untouched"); return null }
            else -> return null
        }
        // Only format 8 decodes: a group of an older format reads as Corrupt above and is never
        // operated on (no send, no accept, no admin step, no relay call); the first unlock removes it.
        val chains = GroupV2ChainState.deserialize(st.chains) ?: run { st.wipe(); return null }
        val gidBytes = GroupV2Wire.groupIdBytes(gid) ?: run { st.wipe(); chains.wipe(); return null }
        val ctx = Ctx(st, chains, gidBytes)
        mapLock.withLock { cache[gid] = ctx }
        return ctx
    }

    private fun evict(gid: String) {
        val c = mapLock.withLock { views.remove(gid); viewGen++; cache.remove(gid) }
        c?.wipe()
    }

    /**
     * What the screens read: the members and the status of a group as of its last
     * commit (or the end of the last operation on it). No key material. Kept apart from
     * the group's lock ON PURPOSE: an operation holds that lock across its relay calls,
     * and over Tor one call can take a minute and is repeated; a member list or a status
     * line that waited for the lock stayed empty for as long.
     */
    /** One member (or lost member) of a [View]: no name, only what draws one (contract 6.2). */
    private class ViewMember(val slot: Int, val pub: ByteArray, val isAdmin: Boolean, val isSelf: Boolean, val link: String?)

    private class View(
        val groupId: String,
        val name: String,
        val status: GroupV2Status,
        val statusKind: GroupV2StatusKind,
        /** Format 8: [GroupV2GroupStatus.shutOut]. */
        val shutOut: Boolean = false,
        /** Format 8: the e2e debug string ([groupV3DebugState]). */
        val v3State: String? = null,
        val notReceiving: Int,
        val members: List<ViewMember>,
        val lost: List<ViewMember>,
        /** G-01: members of the record whose removal is still under way (admin only, never the own member). */
        val removing: List<ViewMember> = emptyList(),
        val ownPub: ByteArray,
        val adminPin: ByteArray,
        /** The contact linked to [adminPin]: the only contact a group introduction is taken from (6.4). */
        val adminLink: String?,
        val firstMembers: List<ByteArray>,
        val heard: List<ByteArray>,
        /** Every link of the record (members, departed, lost). */
        val links: List<GroupV2ContactLink>,
        /** Admin: the contacts invited and in no roster yet, oldest invite first ([invitedContacts]). */
        val invited: List<String>,
        /** Contract revision 7: confirmed key successions (old → new), for the offer-alias lineage. */
        val lineage: List<GroupV2KeyLink> = emptyList(),
        /** Contract revision 7, admin: the key-renewal requests (copies). */
        val keyReqs: List<GroupV2KeyReq> = emptyList(),
        val isAdmin: Boolean = false,
        /** Format 8, outgoing admin: the successor of the open hand-off (13.6), null without one. */
        val handoffTo: ViewMember? = null,
        /** Format 8, admin: a hand-off is open (membership frozen), whether or not its successor is still listed. */
        val handoffOpen: Boolean = false,
    )

    /** Under [mapLock]. [viewGen] moves on every change, so a slow read never publishes over a newer view. */
    private val views = HashMap<String, View>()
    private var viewGen = 0L

    private fun viewFrom(st: GroupV2State): View = View(
        groupId = st.groupId,
        name = sanitizeGroupV2Display(st.name),
        status = st.status,
        statusKind = statusKindOf(st),
        shutOut = st.v3?.shutOut == true,
        v3State = groupV3DebugState(st),
        notReceiving = st.notReceiving,
        // A member whose removal is under way (S-M3) is already gone for the screens.
        members = rosterMembers(st).map { m ->
            ViewMember(m.slot, m.pub.copyOf(), m.slot == st.adminSlot, m.pub.contentEquals(st.ownPub), contactFor(st, m.pub))
        },
        lost = st.lost.map { ViewMember(it.slot, it.pub.copyOf(), false, false, contactFor(st, it.pub)) },
        removing = st.members.filter { isRemoving(st, it.pub) && !it.pub.contentEquals(st.ownPub) }.map { m ->
            ViewMember(m.slot, m.pub.copyOf(), m.slot == st.adminSlot, false, contactFor(st, m.pub))
        },
        ownPub = st.ownPub.copyOf(),
        adminPin = st.adminPin.copyOf(),
        adminLink = contactFor(st, st.adminPin),
        firstMembers = st.firstMembers.map { it.copyOf() },
        heard = st.heard.map { it.copyOf() },
        links = st.contacts.map { GroupV2ContactLink(it.pub.copyOf(), it.contactId) },
        invited = if (!st.isAdmin) emptyList()
            else st.invites.filter { it.stage <= GroupV2InviteRec.STAGE_REPORTED }.sortedBy { it.createdAt }.map { it.contactId },
        lineage = confirmedLinks(st),
        keyReqs = if (!st.isAdmin) emptyList() else st.keyReqs.map {
            GroupV2KeyReq(it.pub.copyOf(), it.contactId, it.askedAt, it.lastSentAt, it.newPub?.copyOf(), it.doneAt, it.conflict)
        },
        isAdmin = st.isAdmin,
        handoffOpen = st.isAdmin && st.v3?.handoff != null,
        handoffTo = st.v3?.handoff?.takeIf { st.isAdmin }?.let { h ->
            st.members.firstOrNull { it.pub.contentEquals(h.toPub) }?.let { m ->
                ViewMember(m.slot, m.pub.copyOf(), false, false, contactFor(st, m.pub))
            }
        },
    )

    private fun confirmedLinks(st: GroupV2State): List<GroupV2KeyLink> =
        st.keyLinks.filter { it.confirmed }.map { GroupV2KeyLink(it.old.copyOf(), it.new.copyOf(), true) }

    // ---------------------------------------------------------------- names (6.2)

    /** The alias of an existing contact; null when the contact is gone (a deleted contact counts as no link) or unreadable. */
    private fun existingAlias(contactId: String?): String? {
        if (contactId == null) return null
        return try { vault.getContact(contactId)?.alias } catch (_: Exception) { null }
    }

    private fun offerAliasOf(gid: String, pub: ByteArray): String? = try {
        introductions?.offerAlias(gid, pub)?.let { sanitizeGroupV2Display(it) }?.takeIf { it.isNotBlank() }
    } catch (_: Exception) { null }

    /**
     * Contract revision 7: [offerAliasOf] for [pub], else for the keys it succeeded (confirmed
     * successions, newest first, at most 8 steps back): an offer names the key the
     * member had when the admin introduced it.
     */
    private fun offerAliasWithLineage(gid: String, pub: ByteArray, lineage: List<GroupV2KeyLink>): String? {
        offerAliasOf(gid, pub)?.let { return it }
        var cur = pub
        for (step in 0 until 8) {
            val prev = lineage.lastOrNull { it.new.contentEquals(cur) }?.old ?: return null
            offerAliasOf(gid, prev)?.let { return it }
            cur = prev
        }
        return null
    }

    /** Contract revision 7: the newest key that confirmed successions lead to from [pub] ([pub] itself when none). */
    private fun latestKey(pub: ByteArray, lineage: List<GroupV2KeyLink>): ByteArray {
        var cur = pub
        for (step in 0 until 8) cur = lineage.lastOrNull { it.old.contentEquals(cur) }?.new ?: return cur
        return cur
    }

    /** "Member N", N = slot + 1 ([MEMBER_UNNAMED_KEY]). */
    private fun unnamed(slot: Int): String = platformString(MEMBER_UNNAMED_KEY, slot.coerceAtLeast(0) + 1)

    /** A drawn name: the name shown, the linked contact while it exists, the offer alias if any. */
    private class Drawn(val name: String, val contactId: String?, val offerAlias: String?)

    /**
     * Contract 6.2, drawn now: the linked contact's current name (while it exists), else the alias
     * of a group introduction offer for [pub], else "Member N".
     */
    private fun drawName(gid: String, pub: ByteArray?, slot: Int, link: String?, lineage: List<GroupV2KeyLink> = emptyList()): Drawn {
        val alias = existingAlias(link)?.let { sanitizeGroupV2Display(it) }?.takeIf { it.isNotBlank() }
        val offer = if (pub != null) offerAliasWithLineage(gid, pub, lineage) else null
        return Drawn(alias ?: offer ?: unnamed(slot), if (alias != null) link else null, offer)
    }

    private fun publishView(st: GroupV2State) {
        val v = try { viewFrom(st) } catch (_: Exception) { return }
        mapLock.withLock { views[st.groupId] = v; viewGen++ }
    }

    /** Never takes a group's lock. A group with no view yet is read from its committed record. */
    private fun viewOf(gid: String): View? {
        if (!GroupV2Store.isGroupId(gid)) return null
        var gen = 0L
        mapLock.withLock { gen = viewGen; views[gid] }?.let { return it }
        return guard<View?>(null) {
            val s = (store.readGroup(gid) as? GroupV2Read.Present)?.state ?: return@guard null
            val v = try { viewFrom(s) } finally { s.wipe() }
            mapLock.withLock { if (viewGen == gen) { views[gid] = v; viewGen++ } }
            v
        }
    }

    /** The commit point: ONE putMeta of the whole group record. False = nothing durable; the RAM copy is discarded. */
    private fun commit(ctx: Ctx, ep: Long): Boolean {
        fence.withLock {
            if (ep != epoch || ctx.dead) return false
            val old = ctx.st.chains
            ctx.st.chains = ctx.chains.serialize()
            old.secureWipe()
            return try {
                store.putGroup(ctx.st)
                publishView(ctx.st)
                true
            } catch (e: Throwable) {
                platformLogWarn(TAG, "group record not persisted: ${e::class.simpleName}")
                evict(ctx.st.groupId)
                false
            }
        }
    }

    private inline fun <T> guard(fallback: T, block: () -> T): T = try {
        block()
    } catch (k: GroupV2KillSignal) {
        throw k
    } catch (e: Exception) {
        platformLogWarn(TAG, "group operation failed: ${e::class.simpleName}")
        fallback
    }

    private inline fun <T> withGroup(gid: String, fallback: T, block: (Ctx, Long) -> T): T {
        if (!GroupV2Store.isGroupId(gid)) return fallback
        return guard(fallback) {
            val lock = lockFor(gid)
            lock.withLock {
                val ep = currentEpoch()
                val ctx = loadCtx(gid) ?: return@withLock fallback
                try { block(ctx, ep) } finally { if (!ctx.dead) publishView(ctx.st) }
            }
        }
    }

    /** [withGroup] that never waits: [fallback] when another operation holds the group's lock. */
    private inline fun <T> withGroupIfFree(gid: String, fallback: T, block: (Ctx, Long) -> T): T {
        if (!GroupV2Store.isGroupId(gid)) return fallback
        return guard(fallback) {
            val lock = lockFor(gid)
            if (!lock.tryLock()) return@guard fallback
            try {
                val ep = currentEpoch()
                val ctx = loadCtx(gid) ?: return@guard fallback
                try { block(ctx, ep) } finally { if (!ctx.dead) publishView(ctx.st) }
            } finally {
                lock.unlock()
            }
        }
    }

    /**
     * Repeats a relay call that got no answer. With [ep] (K-03: the posts, which carry sealed
     * message bytes) no attempt, the first included, starts once the session that sealed them has
     * ended (lock / wipe). One already on the wire cannot be recalled.
     */
    private inline fun <T> retrying(ep: Long? = null, block: () -> RelayGroupResult<T>): RelayGroupResult<T> {
        var r: RelayGroupResult<T> = RelayGroupResult.Transport
        var n = 0
        while (r is RelayGroupResult.Transport && n < TRANSPORT_ATTEMPTS && (ep == null || alive(ep))) { r = block(); n++ }
        return r
    }

    private fun memberAuth(st: GroupV2State) = GroupAuth.Member(st.ownSlot, st.memberCap)

    private fun pushEvent(ctx: Ctx, kind: GroupV2EventKind, pub: ByteArray, slot: Int, ts: Long) {
        if (ctx.events.size >= MAX_EVENTS) ctx.events.removeAt(0)
        // The link is captured now (a departed member's link may be pruned later); the NAME is drawn at hand-out.
        ctx.events.add(RawEvent(kind, pub.copyOf(), slot, contactFor(ctx.st, pub), ts, pub.contentEquals(ctx.st.ownPub)))
    }

    /** Draws the names of [raw] events now (contract 6.2). */
    private fun handOut(gid: String, raw: List<RawEvent>, lineage: List<GroupV2KeyLink> = emptyList()): List<GroupV2Event> = raw.map { e ->
        if (e.kind == GroupV2EventKind.SEND_NOT_DELIVERED || e.pub == null) GroupV2Event(gid, e.kind, "", null, e.ts)
        else if (e.self) GroupV2Event(gid, e.kind, platformString(MEMBER_SELF_KEY), null, e.ts, groupV2MemberId(e.pub), isSelf = true)
        else {
            val d = drawName(gid, e.pub, e.slot, e.link, lineage)
            GroupV2Event(gid, e.kind, d.name, d.contactId, e.ts, groupV2MemberId(e.pub))
        }
    }

    /** Drops departed members whose key no held version lists any more (or that are members again). True when it changed. */
    private fun pruneDeparted(ctx: Ctx): Boolean {
        val st = ctx.st
        val a = st.departed.removeAll { d -> st.members.any { it.pub.contentEquals(d.pub) } || !ctx.chains.holdsPub(d.pub) }
        val b = pruneKeyState(ctx)
        return pruneMemberState(st) || a || b
    }

    /**
     * Contract revision 7: a retired own key is erased once no held version lists it (its blobs are
     * all past the kept window); an unconfirmed succession goes with its old key; a confirmed one
     * once neither key can be named; a request once its member is gone (admin), all of them on a
     * phone that is not the admin. True when it changed.
     */
    private fun pruneKeyState(ctx: Ctx): Boolean {
        val st = ctx.st
        var changed = false
        val gone = st.retired.filter { !ctx.chains.holdsPub(it.pub) }
        if (gone.isNotEmpty()) {
            // The caches hold the private key by reference: dropped before it is wiped.
            ctx.dropPairs()
            st.retired.removeAll { r -> gone.any { it === r } }
            for (r in gone) r.priv.secureWipe()
            changed = true
        }
        fun named(p: ByteArray) = st.members.any { it.pub.contentEquals(p) } || st.departed.any { it.pub.contentEquals(p) } ||
            st.lost.any { it.pub.contentEquals(p) }
        if (st.keyLinks.removeAll { l ->
                if (l.confirmed) !named(l.new) && !named(l.old)
                else !named(l.old) && !ctx.chains.holdsPub(l.old)
            }) changed = true
        if (!st.isAdmin) {
            if (st.keyReqs.isNotEmpty() || st.keyRosterAt.isNotEmpty()) { st.keyReqs.clear(); st.keyRosterAt.clear(); changed = true }
        } else {
            val t = now()
            // A time ahead of the clock (it was set back) is brought back to now.
            for (q in st.keyReqs) {
                if (q.askedAt > t) { q.askedAt = t; changed = true }
                if (q.lastSentAt > t) { q.lastSentAt = t; changed = true }
            }
            // Only an UNANSWERED request lapses: a received, usable key stays until a roster carries it
            // (or its member is gone, removed, or a hand-off cleared the requests).
            if (st.keyReqs.removeAll { q ->
                    st.members.none { it.pub.contentEquals(q.currentPub) } ||
                        (q.doneAt == 0L && !q.conflict && q.newPub == null && t - q.askedAt >= KEY_REQ_LIFE_MS)
                }) changed = true
            if (st.keyRosterAt.removeAll { t - it >= KEY_ROSTER_WINDOW_MS || it > t + KEY_ROSTER_WINDOW_MS }) changed = true
        }
        return changed
    }

    /** Contract revision 7: [a] and [b] are keys of one member (confirmed successions lead both to the same key). */
    private fun sameLineage(st: GroupV2State, a: ByteArray, b: ByteArray): Boolean {
        if (st.keyLinks.none { it.confirmed }) return false
        return latestKey(a, st.keyLinks.filter { it.confirmed }).contentEquals(latestKey(b, st.keyLinks.filter { it.confirmed }))
    }

    /**
     * Keeps the per-member state bounded to the keys that can still be named: links of members,
     * departed and lost members (and, before the first roster, the admin's); heard flags of members
     * and departed members. True when it changed.
     */
    private fun pruneMemberState(st: GroupV2State): Boolean {
        if (st.version == 0) return false
        fun named(p: ByteArray) = st.members.any { it.pub.contentEquals(p) } || st.departed.any { it.pub.contentEquals(p) } ||
            st.lost.any { it.pub.contentEquals(p) } || st.invites.any { it.pub?.contentEquals(p) == true }
        val a = st.contacts.removeAll { !named(it.pub) }
        val b = st.heard.removeAll { h -> st.members.none { it.pub.contentEquals(h) } && st.departed.none { it.pub.contentEquals(h) } }
        return a || b
    }

    private fun contactFor(st: GroupV2State, pub: ByteArray): String? = st.contacts.firstOrNull { it.pub.contentEquals(pub) }?.contactId

    /**
     * Links member key [pub] to [contactId] (contract 6.2), proven by a contact tag (6.3) — the only
     * way a member key is linked besides the admin's invite: it replaces any other link of [pub] and
     * drops [contactId]'s link to any other key in this group (one person, one member key). Never
     * links the own key. True when it changed.
     */
    private fun linkContact(st: GroupV2State, pub: ByteArray, contactId: String): Boolean {
        if (pub.contentEquals(st.ownPub) || !GroupV2Store.isStorableId(contactId)) return false
        val existing = st.contacts.firstOrNull { it.pub.contentEquals(pub) }
        if (existing != null && existing.contactId == contactId) return false
        // Contract revision 7: a renewed member's old and new keys are one person; neither link is dropped for the other.
        st.contacts.removeAll { it.contactId == contactId && !sameLineage(st, it.pub, pub) }
        st.contacts.removeAll { it.pub.contentEquals(pub) }
        if (st.contacts.size >= GroupV2Store.MAX_CONTACT_LINKS) pruneMemberState(st)
        if (st.contacts.size >= GroupV2Store.MAX_CONTACT_LINKS) return false
        st.contacts.add(GroupV2ContactLink(pub.copyOf(), contactId))
        return true
    }

    // ================================================================ unlock / lock

    /** After unlock: prune expired keys of every chain (3.1 step 6), persist, and bring the ordinary group rows in step. */
    fun unlock() {
        guard(Unit) { store.loadInvites(now()) }
        guard(Unit) { pruneLeaseFences() }
        for (gid in store.groupIds()) {
            withGroup(gid, Unit) { ctx, ep ->
                // Codex review a205c5d (P1): a leave or dissolve the user confirmed (marked, killed before
                // the local delete) is deleted here, before any transport exists; the relay half waits
                // in its obligation for the next resume.
                when (ctx.st.status) {
                    GroupV2Status.LEAVING -> { finishLeave(ctx, ep, relayNow = false); return@withGroup }
                    GroupV2Status.DISSOLVING -> { finishDissolve(ctx, ep, relayNow = false); return@withGroup }
                    else -> Unit
                }
                // Message content is never persisted: a record an older build wrote with the sealed
                // bytes of a send in flight is rewritten without them now, whatever the group's status.
                settleSendMarks(ctx, ep)
                if (ctx.dead) return@withGroup
                val pruned = ctx.chains.prune(now())
                val handed = v3AgeHandedIn(ctx.st)
                if (pruneDeparted(ctx) || pruned || handed) commit(ctx, ep)
                syncRows(ctx.st)
            }
        }
        guard(Unit) { dropOverdueLeaves() }
    }

    /** On lock / wipe: fence later writes of in-flight operations, wipe every pair-key cache and chain in RAM. */
    fun scrubInMemory() {
        fence.withLock { epoch++ }
        val all = mapLock.withLock { views.clear(); viewGen++; recheckAt.clear(); landedPosts.clear(); tagsFirst.clear(); lastTagsServed = null; leasesOut.clear(); fencesWritten.clear(); cache.values.toList().also { cache.clear() } }
        for (c in all) c.wipe()
    }

    // ================================================================ create

    /** Creates a relay group named [name] and invites [contactIds]. No name is chosen for anyone (contract 6.1). */
    fun create(name: String, contactIds: List<String>): GroupV2CreateResult =
        createInternal(name, contactIds, abandonUnfinished = false)

    /**
     * Like [create], but a create that does not finish IN THIS CALL is abandoned instead of
     * being finished by a later sweep (a user who saw "failed" and tried again must not get
     * two groups). Written ahead: an abandon marker `grp_v2a:<opId>` exists from before the
     * op is chosen until the call ends; whatever is left of it at the next [resumePending]
     * / [sweepAll] is abandoned, not finished (the write-ahead record goes, the minted inbox
     * is deleted at the relay, repeat-safe). A group the relay created but whose answer was
     * lost stays an orphan at version 0 and expires on the relay by itself.
     */
    fun createOrAbandon(name: String, contactIds: List<String>): GroupV2CreateResult =
        createInternal(name, contactIds, abandonUnfinished = true)

    private fun createInternal(name: String, contactIds: List<String>, abandonUnfinished: Boolean): GroupV2CreateResult = guard(GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)) {
        val cids = contactIds.distinct()
        if (!isValidGroupV2Name(name)) return@guard GroupV2CreateResult(GroupV2CreateStatus.BAD_INPUT, null)
        if (cids.size > GroupV2Wire.MAX_MEMBERS - 1 || cids.any { !GroupV2Store.isStorableId(it) }) return@guard GroupV2CreateResult(GroupV2CreateStatus.BAD_INPUT, null)
        createLock.withLock {
            val ep = currentEpoch()
            if (store.loadCreates().size >= GroupV2Store.MAX_CREATE_OPS) return@guard GroupV2CreateResult(GroupV2CreateStatus.RETRY_LATER, null)
            val kp = x25519GenerateKeypair()
            val op = GroupV2CreateOp(
                bytesToHex(generateSecureRandom(8)), name, cids, kp.privateKey, kp.publicKey,
                newCap(), newCap(), null, null, now(),
            )
            if (!alive(ep)) return@guard GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)
            if (abandonUnfinished) {
                try { vault.putMeta(GroupV2MetaKeys.abandonKey(op.opId), "") } catch (e: Throwable) {
                    return@guard GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)
                }
            }
            try { store.putCreate(op) } catch (e: Throwable) {
                if (abandonUnfinished) try { vault.deleteMeta(GroupV2MetaKeys.abandonKey(op.opId)) } catch (_: Throwable) { }
                return@guard GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)
            }
            checkpoint("create.chosen")
            val r = finishCreate(op, ep)
            if (abandonUnfinished) {
                if (r.status == GroupV2CreateStatus.CREATED) {
                    try { vault.deleteMeta(GroupV2MetaKeys.abandonKey(op.opId)) } catch (_: Throwable) { }
                } else {
                    abandonLocked(op.opId)
                }
            }
            r
        }
    }

    /**
     * Finishes the abandon of create [opId] (caller holds [createLock]). Steps, each
     * repeat-safe: the marker takes the op's minted inbox → the op record goes → the inbox
     * is deleted at the relay → the marker goes. An op whose inbox already belongs to a
     * recorded group did complete (a kill between the record and the op's removal): it is
     * only tidied, nothing is deleted.
     */
    private fun abandonLocked(opId: String) {
        val key = GroupV2MetaKeys.abandonKey(opId)
        val op = store.loadCreates().firstOrNull { it.opId == opId }
        try {
            if (op != null) {
                val ib = op.inboxId; val rc = op.readCap
                if (ib != null && inboxOfRecordedGroup(ib)) {
                    store.removeCreate(opId)
                    try { vault.deleteMeta(key) } catch (_: Throwable) { }
                    return
                }
                try { vault.putMeta(key, if (ib != null && rc != null) "$ib|$rc" else "") } catch (_: Throwable) { }
                checkpoint("abandon.marked")
                store.removeCreate(opId)
                checkpoint("abandon.removed")
            }
        } finally {
            op?.ownPriv?.secureWipe()
        }
        val v = try { vault.getMeta(key) } catch (_: Throwable) { return } ?: return
        if (v.isNotEmpty()) {
            val ib = v.substringBefore('|'); val rc = v.substringAfter('|', "")
            if (isValidInboxId(ib) && GroupV2Wire.isCapability(rc)) {
                when (retrying { api.deleteInbox(ib, rc) }) {
                    is RelayGroupResult.Ok, RelayGroupResult.Rejected, is RelayGroupResult.BadRequest -> Unit
                    // No answer: the marker stays; the next resume deletes it.
                    else -> return
                }
            }
        }
        checkpoint("abandon.inbox")
        try { vault.deleteMeta(key) } catch (_: Throwable) { }
    }

    private fun inboxOfRecordedGroup(inboxId: String): Boolean = store.groupIds().any { gid ->
        val s = (store.readGroup(gid) as? GroupV2Read.Present)?.state ?: return@any false
        try { s.inboxId == inboxId } finally { s.wipe() }
    }

    private fun abandonMarkerOpIds(): List<String> = try {
        vault.metaKeys().filter { it.startsWith(GroupV2MetaKeys.ABANDON_PREFIX) }.map { it.removePrefix(GroupV2MetaKeys.ABANDON_PREFIX) }
    } catch (_: Exception) { emptyList() }

    private fun finishCreate(op: GroupV2CreateOp, ep: Long): GroupV2CreateResult {
        if (op.inboxId == null) {
            val m = host.mintDeliveryInbox() ?: return GroupV2CreateResult(GroupV2CreateStatus.RETRY_LATER, null)
            if (!isValidInboxId(m.inboxId) || !GroupV2Wire.isCapability(m.readCap)) return GroupV2CreateResult(GroupV2CreateStatus.RETRY_LATER, null)
            op.inboxId = m.inboxId; op.readCap = m.readCap
            if (!alive(ep)) return GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)
            try { store.putCreate(op) } catch (e: Throwable) { return GroupV2CreateResult(GroupV2CreateStatus.FAILED, null) }
            checkpoint("create.minted")
        }
        val gid = when (val r = retrying { api.createGroup(op.inboxId!!, op.readCap!!, op.adminCap, op.memberCap) }) {
            is RelayGroupResult.Ok -> r.value.groupId
            RelayGroupResult.Rejected -> {
                // The inbox is gone (expired / lost): mint another next time.
                op.inboxId = null; op.readCap = null
                try { store.putCreate(op) } catch (_: Throwable) { }
                return GroupV2CreateResult(GroupV2CreateStatus.RETRY_LATER, null)
            }
            is RelayGroupResult.Conflict -> {
                // Bound to something else: this op can never complete. Free the inbox, drop the op.
                api.deleteInbox(op.inboxId!!, op.readCap!!)
                store.removeCreate(op.opId)
                return GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)
            }
            is RelayGroupResult.BadRequest -> { store.removeCreate(op.opId); return GroupV2CreateResult(GroupV2CreateStatus.FAILED, null) }
            else -> return GroupV2CreateResult(GroupV2CreateStatus.RETRY_LATER, null)
        }
        checkpoint("create.posted")
        lockFor(gid).withLock {
            val existing = store.readGroup(gid)
            // K-L2: an unreadable or undecodable record is never written over (the op stays; repeat-safe).
            if (existing is GroupV2Read.Unreadable || existing is GroupV2Read.Corrupt) return GroupV2CreateResult(GroupV2CreateStatus.RETRY_LATER, null)
            if (existing !is GroupV2Read.Present) {
                val gidBytes = GroupV2Wire.groupIdBytes(gid)!!
                val self = GroupV2Member(0, op.ownPub)
                // Rún 3.0: a new group is a format-8 group. The creator's own chain starts from a
                // fresh `ps` that is turned into chain values at once (and wiped): one copy is the
                // own chain, the other the admin table's entry for the own key. Nothing stores `ps`.
                val ps = newWrapSecret()
                val own = GroupV3MemberChainValue.fromPs(gidBytes, op.ownPub, ps.copyOf())
                val table = GroupV3AdminChains.empty()
                if (own == null || !table.startOwn(gidBytes, op.ownPub, ps)) {
                    own?.wipe(); table.wipe(); ps.secureWipe()
                    return GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)
                }
                val v3 = GroupV3Record(ownChain = own, table = table)
                val blob = when (val r = GroupV2Crypto.sealRosterV3(gidBytes, 1, op.ownPriv, op.ownPub, 0, 0, op.name, listOf(self), null, emptyList(), now(), table)) {
                    is GroupV3RosterSeal.Sealed -> { r.roster.wipe(); r.roster.blob }
                    else -> null
                }
                if (blob == null) { v3.wipe(); return GroupV2CreateResult(GroupV2CreateStatus.FAILED, null) }
                val empty = GroupV2ChainState.empty(0)!!
                val st = GroupV2State(
                    gid, GroupV2Status.ACTIVE, 0, op.ownPriv.copyOf(), op.ownPub.copyOf(), op.memberCap, op.inboxId, op.readCap,
                    0, op.ownPub.copyOf(), op.adminCap, null, null, op.name, 0, emptyList(), emptyList(), null, now(), 0L,
                    null, GroupV2State.JOIN_ANNOUNCED,
                    op.contactIds.map { GroupV2InviteRec(it, newCap(), -1, GroupV2InviteRec.STAGE_RESERVING, null, now()) }.toMutableList(),
                    GroupV2PendingRoster(1, listOf(0), blob, GroupV2PendingRoster.PURPOSE_CHANGE),
                    ArrayList(), ArrayList(), null, 0, false, empty.serialize(),
                )
                // Contract 6.3: the creator is a member of its first roster (sent once others are there).
                st.tagsDueAt = now(); st.askDue = true
                st.firstMembers = mutableListOf(op.ownPub.copyOf())
                st.v3 = v3
                val ctx = Ctx(st, empty, gidBytes)
                if (!alive(ep)) return GroupV2CreateResult(GroupV2CreateStatus.FAILED, null)
                mapLock.withLock { cache[gid]?.wipe(); cache[gid] = ctx }
                if (!commit(ctx, ep)) return GroupV2CreateResult(GroupV2CreateStatus.RETRY_LATER, null)
            } else existing.state.wipe()
            checkpoint("create.recorded")
            store.removeCreate(op.opId)
            op.ownPriv.secureWipe()
            val ctx = loadCtx(gid) ?: return GroupV2CreateResult(GroupV2CreateStatus.CREATED, gid)
            syncRows(ctx.st)
            resumeGroupLocked(ctx, ep)
            syncRows(ctx.st)
        }
        return GroupV2CreateResult(GroupV2CreateStatus.CREATED, gid)
    }

    private fun resumeCreates() {
        guard(Unit) {
            createLock.withLock {
                val ep = currentEpoch()
                // Abandoned creates first: they must never be finished.
                for (opId in abandonMarkerOpIds()) abandonLocked(opId)
                val abandoned = abandonMarkerOpIds().toSet()
                for (op in store.loadCreates()) {
                    if (op.opId in abandoned) { op.ownPriv.secureWipe(); continue }
                    finishCreate(op, ep)
                }
            }
        }
    }

    // ================================================================ invite (admin)

    fun invite(groupId: String, contactId: String): GroupV2OpResult = withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep ->
        val st = ctx.st
        if (!GroupV2Store.isStorableId(contactId)) return@withGroup GroupV2OpResult.BAD_INPUT
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return@withGroup GroupV2OpResult.NOT_ADMIN
        if (st.pendingRoster?.purpose == GroupV2PendingRoster.PURPOSE_HANDOFF) return@withGroup GroupV2OpResult.NOT_ADMIN
        // Format 8 (13.6): the membership is frozen while a hand-off is open.
        if (st.v3?.handoff != null) return@withGroup GroupV2OpResult.RETRY_LATER
        // Contract revision 8 (9.3): no invite while the own-key roster is on its way (the relay may
        // hold it already: its answer was lost). An invite sent now would name the key that roster
        // replaces, and its hand-off record has no tag for a phone that was not a member.
        if (st.pendingRoster?.purpose == GroupV2PendingRoster.PURPOSE_OWN_KEY) {
            settleLocked(ctx, ep)
            if (ctx.dead || !ctx.st.isAdmin || ctx.st.status != GroupV2Status.ACTIVE || ctx.st.pendingRoster != null) return@withGroup GroupV2OpResult.RETRY_LATER
        }
        val existing = st.invites.firstOrNull { it.contactId == contactId }
        if (existing == null) {
            val memberLink = st.contacts.firstOrNull { l -> l.contactId == contactId && st.members.any { it.pub.contentEquals(l.pub) } }
            if (memberLink != null) return@withGroup GroupV2OpResult.ALREADY
            if (st.members.size + st.invites.size >= GroupV2Wire.MAX_MEMBERS) return@withGroup GroupV2OpResult.FULL
            // A member the relay lost comes back through this invite: drop its "needs a new invite" mark.
            val stale = st.contacts.filter { it.contactId == contactId }
            for (l in stale) st.lost.removeAll { it.pub.contentEquals(l.pub) }
            st.contacts.removeAll { it.contactId == contactId }
            st.invites.add(GroupV2InviteRec(contactId, newCap(), -1, GroupV2InviteRec.STAGE_RESERVING, null, now()))
            if (!commit(ctx, ep)) return@withGroup GroupV2OpResult.RETRY_LATER
            checkpoint("invite.chosen")
        } else if (existing.stage == GroupV2InviteRec.STAGE_SENT) {
            // S-H2: the admin adds the same contact again while the invite is unanswered — the
            // g2inv may have been lost. Send it again now (same slot and join token; the invitee
            // takes a repeat without prompting twice).
            existing.stage = GroupV2InviteRec.STAGE_RESERVED
            if (!commit(ctx, ep)) return@withGroup GroupV2OpResult.RETRY_LATER
        }
        settleLocked(ctx, ep)
        processInvites(ctx, ep)
        val inv = ctx.st.invites.firstOrNull { it.contactId == contactId } ?: return@withGroup GroupV2OpResult.FULL
        if (inv.stage >= GroupV2InviteRec.STAGE_SENT) GroupV2OpResult.OK else GroupV2OpResult.PENDING
    }

    private fun inviteBody(st: GroupV2State, inv: GroupV2InviteRec): String =
        "{\"v\":\"3\",\"name\":" + jsonEscapeString(st.name) + ",\"slot\":\"" + inv.slot + "\",\"jt\":\"" + inv.joinToken +
            "\",\"as\":\"" + st.ownSlot + "\",\"apk\":\"" + encodeBase64Url(st.ownPub) + "\",\"n\":\"" + st.members.size.coerceAtLeast(1) + "\"}"

    /** Drives every admin-side invite one step further. Stops at the first transient failure. */
    private fun processInvites(ctx: Ctx, ep: Long) {
        val st = ctx.st
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return
        for (inv in st.invites.toList()) {
            if (!alive(ep)) return
            if (inv.stage < GroupV2InviteRec.STAGE_REPORTED && now() - inv.createdAt >= RESERVATION_MS && inv.stage != GroupV2InviteRec.STAGE_WITHDRAWING) {
                v3Forget(st, inv.pub)
                inv.stage = if (inv.slot >= 0) GroupV2InviteRec.STAGE_WITHDRAWING else -1
                if (inv.stage < 0) { st.invites.remove(inv); if (!commit(ctx, ep)) return; continue }
                if (!commit(ctx, ep)) return
            }
            when (inv.stage) {
                GroupV2InviteRec.STAGE_RESERVING -> {
                    val cap = usableAdminCap(ctx, ep) ?: return
                    when (val r = retrying { api.reserveSlot(st.groupId, cap, inv.joinToken) }) {
                        is RelayGroupResult.Ok -> {
                            inv.slot = r.value.slot; inv.stage = GroupV2InviteRec.STAGE_RESERVED
                            if (!commit(ctx, ep)) return
                            checkpoint("invite.reserved")
                        }
                        is RelayGroupResult.Conflict -> { st.invites.remove(inv); if (!commit(ctx, ep)) return }  // group full
                        is RelayGroupResult.BadRequest -> { st.invites.remove(inv); if (!commit(ctx, ep)) return }
                        else -> return
                    }
                    sendInvite(ctx, ep, inv)
                }
                GroupV2InviteRec.STAGE_RESERVED -> sendInvite(ctx, ep, inv)
                GroupV2InviteRec.STAGE_WITHDRAWING -> {
                    val cap = usableAdminCap(ctx, ep) ?: return
                    when (retrying { api.withdrawSlot(st.groupId, cap, inv.slot) }) {
                        is RelayGroupResult.Ok, is RelayGroupResult.Conflict, is RelayGroupResult.BadRequest -> {
                            st.invites.remove(inv); if (!commit(ctx, ep)) return
                        }
                        else -> return
                    }
                }
                else -> Unit
            }
        }
    }

    private fun sendInvite(ctx: Ctx, ep: Long, inv: GroupV2InviteRec) {
        if (inv.stage != GroupV2InviteRec.STAGE_RESERVED || !alive(ep)) return
        val ok = try { host.sendControl(inv.contactId, ctx.st.groupId, KIND_INVITE, inviteBody(ctx.st, inv)) } catch (e: Exception) { false }
        if (!ok) return
        inv.stage = GroupV2InviteRec.STAGE_SENT
        inv.lastSentAt = now()
        commit(ctx, ep)
        checkpoint("invite.sent")
    }

    /**
     * S-H2 back-off of a repeat (g2inv re-send, g2join re-announce): due when the time since the
     * last send is at least the age of the last send (measured from [since]), clamped to
     * [RESEND_MIN_MS]..[RESEND_MAX_MS] — 15 min, 15 min, 30 min, 1 h, … then once a day.
     */
    private fun repeatDue(since: Long, last: Long): Boolean {
        val t = now()
        if (t < last) return false
        val gap = (last - since).coerceIn(RESEND_MIN_MS, RESEND_MAX_MS)
        return t - last >= gap
    }

    /** Admin: withdraw an open invite (2.4). OK = gone at the relay too; PENDING = written ahead, the sweep finishes it. */
    fun withdrawInvite(groupId: String, contactId: String): GroupV2OpResult = withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep ->
        if (!ctx.st.isAdmin) return@withGroup GroupV2OpResult.NOT_ADMIN
        val inv = ctx.st.invites.firstOrNull { it.contactId == contactId } ?: return@withGroup GroupV2OpResult.NOT_FOUND
        markWithdrawn(ctx.st, inv)
        if (!commit(ctx, ep)) return@withGroup GroupV2OpResult.RETRY_LATER
        processInvites(ctx, ep)
        if (ctx.st.invites.none { it.contactId == contactId }) GroupV2OpResult.OK else GroupV2OpResult.PENDING
    }

    /** Written-ahead withdrawal of one invite (the record must still decode: a WITHDRAWING invite has no pub, K-L3). */
    private fun markWithdrawn(st: GroupV2State, inv: GroupV2InviteRec) {
        // Format 8: an answered invite's chain goes with it.
        val p = inv.pub
        if (inv.stage == GroupV2InviteRec.STAGE_RESERVING || inv.slot < 0) { st.invites.remove(inv); v3Forget(st, p); return }
        v3Forget(st, p)
        inv.stage = GroupV2InviteRec.STAGE_WITHDRAWING
        inv.pub = null
    }

    // ================================================================ control kinds

    /** Routes one received pairwise control. True when [kind] is a v2 kind (handled or dropped); false = not ours. */
    fun onControl(contactId: String, groupId: String, kind: String, bodyJson: String): Boolean {
        if (kind != KIND_INVITE && kind != KIND_JOIN && kind != KIND_DECLINE && kind != KIND_RENEW_KEY && kind != KIND_NEW_KEY &&
            kind != KIND_HANDOFF_VALUES && kind != KIND_HANDOFF_ACK) return false
        if (!GroupV2Store.isGroupId(groupId) || !GroupV2Store.isStorableId(contactId)) return true
        val m = GroupV2Json.parseObject(bodyJson, if (kind == KIND_HANDOFF_VALUES) MAX_HANDOFF_BODY else MAX_CONTROL_BODY) ?: return true
        if (m.values.any { it !is String }) return true
        @Suppress("UNCHECKED_CAST")
        val f = m as Map<String, String>
        val v = f["v"]
        // Format-8 kinds carry v "3"; an invite with 2.0's v "1" is read only to be refused
        // ([onInvite]); `g2dec` and `g2rk` keep their v "1" body.
        val known = when (kind) {
            KIND_INVITE -> v == "1" || v == "3"
            KIND_JOIN, KIND_NEW_KEY, KIND_HANDOFF_VALUES, KIND_HANDOFF_ACK -> v == "3"
            else -> v == "1"
        }
        if (!known) return true
        guard(Unit) {
            when (kind) {
                KIND_INVITE -> onInvite(contactId, groupId, f, v == "3")
                KIND_JOIN -> onJoin(contactId, groupId, f)
                KIND_DECLINE -> onDecline(contactId, groupId, f)
                KIND_RENEW_KEY -> onRenewKey(contactId, groupId)
                KIND_NEW_KEY -> onNewKey(contactId, groupId, f)
                KIND_HANDOFF_VALUES -> onHandoffValues(contactId, groupId, f)
                KIND_HANDOFF_ACK -> onHandoffAck(contactId, groupId, f)
            }
        }
        return true
    }

    private fun decSlot(s: String?): Int {
        if (s == null || s.isEmpty() || s.length > 2 || s.any { it !in '0'..'9' } || (s.length == 2 && s[0] == '0')) return -1
        val n = s.toInt()
        return if (GroupV2Wire.isSlot(n)) n else -1
    }

    private fun onInvite(contactId: String, groupId: String, f: Map<String, String>, v3: Boolean) {
        val name = f["name"] ?: return
        if (!isValidGroupV2Name(name)) return
        val slot = decSlot(f["slot"]); if (slot < 0) return
        val jt = f["jt"] ?: return
        if (!GroupV2Wire.isCapability(jt)) return
        val asl = decSlot(f["as"]); if (asl < 0) return
        val apk = f["apk"]?.let { GroupV2Wire.decodeBase64UrlStrict(it, GroupV2Wire.PUB_BYTES) } ?: return
        val nStr = f["n"] ?: return
        if (nStr.isEmpty() || nStr.length > 2 || nStr.any { it !in '0'..'9' } || nStr[0] == '0') return
        val n = nStr.toInt(); if (n !in 1..GroupV2Wire.MAX_MEMBERS) return
        // Rún 3.0: an older-format group (a 2.0 admin) is never joined (spec 4.11). The invite is
        // declined at once (best effort, so the admin's reservation is freed) and not kept.
        if (!v3) {
            onDiag("older-format invite declined")
            try { host.sendControl(contactId, groupId, KIND_DECLINE, "{\"v\":\"1\",\"slot\":\"$slot\"}") } catch (_: Exception) { }
            return
        }
        // A group this phone is leaving ignores a fresh invite for it. A group it believes
        // it is still IN keeps the invite but does not show it ([pendingInvites] hides it):
        // the admin may have removed this phone and added it again while it was offline,
        // and the invite can then arrive before the relay has told this phone of the
        // removal. Dropped here, it was lost and the user saw only "no longer in this
        // group". It shows once the phone knows it is out, and lapses with its join token.
        when (val r = store.readGroup(groupId)) {
            is GroupV2Read.Present -> {
                val s = r.state.status
                // S-H2: the admin re-sends an invite until the slot is joined; a repeat of the one
                // this phone already accepted (same join token) is not a new invite.
                val accepted = s == GroupV2Status.JOINING && r.state.joinToken == jt
                r.state.wipe()
                if (s == GroupV2Status.LEAVING || s == GroupV2Status.DISSOLVING || accepted) return
            }
            else -> Unit
        }
        inviteLock.withLock {
            // S-H2: a repeat of an invite the user declined does not prompt again; the decline
            // (which may be what was lost) goes once more, best effort.
            val tomb = store.declined(groupId, contactId)
            if (tomb != null && tomb.first == jt) {
                try { host.sendControl(contactId, groupId, KIND_DECLINE, "{\"v\":\"1\",\"slot\":\"${tomb.second}\"}") } catch (_: Exception) { }
                return
            }
            // A repeat of a parked invite keeps its first arrival time (its 7-day lapse).
            val first = store.parked(groupId, contactId)?.takeIf { it.joinToken == jt }?.receivedAt
            store.putInvite(GroupV2ReceivedInvite(groupId, contactId, name, slot, jt, asl, apk, n, first ?: now()))
            store.loadInvites(now())
        }
    }

    /**
     * True when a g2inv from [contactId] for [groupId] would only repeat what this phone already
     * has: a parked invite, a declined one, or the group held as joining / a member. The façade
     * lets such a repeat past its per-contact invite rate limit without charging it (S-H2).
     */
    fun isRepeatInvite(contactId: String, groupId: String): Boolean = guard(false) {
        if (!GroupV2Store.isGroupId(groupId) || !GroupV2Store.isStorableId(contactId)) return@guard false
        if (inviteLock.withLock { store.parked(groupId, contactId) != null || store.declined(groupId, contactId) != null }) return@guard true
        when (val r = store.readGroup(groupId)) {
            is GroupV2Read.Present -> {
                val s = r.state.status
                val inviter = r.state.inviterContactId
                r.state.wipe()
                inviter == contactId && (s == GroupV2Status.JOINING || s == GroupV2Status.ACTIVE)
            }
            else -> false
        }
    }

    private fun onJoin(contactId: String, groupId: String, f: Map<String, String>) {
        val slot = decSlot(f["slot"]); if (slot < 0) return
        val pk = f["pk"]?.let { GroupV2Wire.decodeBase64UrlStrict(it, GroupV2Wire.PUB_BYTES) } ?: return
        // Format 8: the chain value (index, value) of the member key, never a `ps`.
        val pc = chainField(f) ?: return
        if (f.containsKey("ps")) return
        withGroup(groupId, Unit) { ctx, ep ->
            val st = ctx.st
            if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return@withGroup
            // Format 8 (13.6): the membership is frozen while a hand-off is open (the invitee repeats).
            if (st.v3?.handoff != null) return@withGroup
            // Only from the contact the slot was reserved for, and only while pending.
            val inv = st.invites.firstOrNull { it.contactId == contactId && it.slot == slot } ?: return@withGroup
            when (inv.stage) {
                GroupV2InviteRec.STAGE_RESERVED, GroupV2InviteRec.STAGE_SENT -> Unit
                GroupV2InviteRec.STAGE_REPORTED -> if (inv.pub?.contentEquals(pk) != true) return@withGroup
                else -> return@withGroup
            }
            if (inv.stage != GroupV2InviteRec.STAGE_REPORTED) {
                if (st.members.any { it.pub.contentEquals(pk) } || st.ownPub.contentEquals(pk)) return@withGroup
                if (st.invites.any { it !== inv && it.pub?.contentEquals(pk) == true }) return@withGroup
                // Contract revision 7: nor a member's received next key, nor a key a held version lists.
                if (st.keyReqs.any { it.newPub?.contentEquals(pk) == true } || ctx.chains.holdsPub(pk)) return@withGroup
                // Contract revision 8: nor this admin's own next key (announced to the group in a kind 6).
                if (st.pending?.pub?.contentEquals(pk) == true) return@withGroup
                if (GroupV2Crypto.derivePairKeys(ctx.gidBytes, st.ownPriv, st.ownPub, pk)?.also { it.wipe() } == null) return@withGroup
                if (!v3TakeJoin(ctx, pk, pc)) return@withGroup
                inv.pub = pk; inv.stage = GroupV2InviteRec.STAGE_REPORTED
                if (!commit(ctx, ep)) return@withGroup
                checkpoint("join.reported")
            } else if (st.v3?.table?.holds(pk) != true) {
                // A repeat whose chain this table does not hold (its first copy came while it could
                // not be taken): taken now, or the member is shut out at the seal.
                if (v3TakeJoin(ctx, pk, pc) && !commit(ctx, ep)) return@withGroup
            }
            settleLocked(ctx, ep)
            adminRefreshLocked(ctx, ep)
        }
    }

    /** Admin, format 8: records the reported chain of [pk]. False when it cannot be used (the join is not taken). */
    private fun v3TakeJoin(ctx: Ctx, pk: ByteArray, pc: String): Boolean {
        val t = ctx.st.v3?.table ?: return false
        return when (val o = t.take(ctx.gidBytes, pk, pc, v3NextSeal(ctx))) {
            GroupV3TakeOutcome.TAKEN, GroupV3TakeOutcome.ALREADY_HELD -> true
            else -> { onDiag("chain report refused ${o.name}"); false }
        }
    }

    private fun onDecline(contactId: String, groupId: String, f: Map<String, String>) {
        val slot = decSlot(f["slot"]); if (slot < 0) return
        withGroup(groupId, Unit) { ctx, ep ->
            val st = ctx.st
            if (!st.isAdmin) return@withGroup
            val inv = st.invites.firstOrNull { it.contactId == contactId && it.slot == slot } ?: return@withGroup
            if (inv.stage >= GroupV2InviteRec.STAGE_REPORTED) return@withGroup
            inv.stage = GroupV2InviteRec.STAGE_WITHDRAWING
            if (!commit(ctx, ep)) return@withGroup
            processInvites(ctx, ep)
        }
    }

    // ================================================================ member-key renewal (contract revision 7)

    /**
     * Member: the admin asks for a new member key (`g2rk`). Taken only from the contact linked to the
     * pinned admin key, in an ACTIVE group this phone does not administer. Order (section 8): the
     * pending key is committed, then its kind-6 announcement is posted under the CURRENT key, and only
     * once the relay took that post does the `g2key` go to the admin. The pending key is never
     * replaced or expired; a repeat request gets the same key again. Within
     * [KEY_PROMOTION_REST_MS] of taking a renewed key into use no new one is made (no answer).
     */
    private fun onRenewKey(contactId: String, groupId: String) {
        withGroup(groupId, Unit) { ctx, ep ->
            val st = ctx.st
            if (st.status != GroupV2Status.ACTIVE || st.version == 0 || st.isAdmin || st.adminSlot == st.ownSlot) return@withGroup
            if (contactFor(st, st.adminPin) != contactId) return@withGroup
            answerRenewLocked(ctx, ep, contactId)
        }
    }

    private fun answerRenewLocked(ctx: Ctx, ep: Long, adminContact: String) {
        if (ctx.st.pending == null) {
            val t = now()
            // A promotion time ahead of the clock (the clock was set back) rests 24 hours from NOW at
            // most: it is brought back to now, durably, so it can never hold renewal off for good.
            if (ctx.st.promotedAt > t) { ctx.st.promotedAt = t; commit(ctx, ep) }
            val last = ctx.st.promotedAt
            if (last != 0L && t - last < KEY_PROMOTION_REST_MS) { onDiag("key renewal resting"); return }
            val v3 = ctx.st.v3 ?: return
            val kp = x25519GenerateKeypair()
            // Format 8: the next key's chain starts from a fresh `ps`, turned into a chain value at once.
            val c = GroupV3MemberChainValue.fromPs(ctx.gidBytes, kp.publicKey, newWrapSecret()) ?: return
            v3.pendingChain?.wipe()
            v3.pendingChain = c
            ctx.st.pending = GroupV2NextKey(kp.privateKey, kp.publicKey)
            if (!commit(ctx, ep)) return
            checkpoint("rekey.pending")
        }
        val p = ctx.st.pending ?: return
        val t = now()
        if (p.announcedAt == 0L || t < p.announcedAt || t - p.announcedAt >= KEY_ANNOUNCE_REPEAT_MS) {
            if (!postSilentLocked(ctx, ep, GroupV2Wire.KIND_NEXT_KEY, p.pub.copyOf())) { onDiag("key announcement not posted"); return }
            if (ctx.dead) return
            // A 409 inside the post may have advanced to a roster that already names the key.
            val q = ctx.st.pending ?: return
            q.announcedAt = t
            if (!commit(ctx, ep)) return
            checkpoint("rekey.announced")
        }
        val q = ctx.st.pending ?: return
        if (q.announcedAt == 0L) return
        val st = ctx.st
        // Proof of possession (8.1): only the holder of the new private key can make it, so no other
        // member can claim this key (read from the kind 6) for its own slot first.
        val proof = GroupV2Crypto.keyProof(ctx.gidBytes, q.priv, q.pub, st.adminPin, st.ownSlot, st.ownPub, q.pub) ?: return
        val pc = st.v3?.pendingChain?.takeIf { it.isFor(q.pub) } ?: return
        val body = "{\"v\":\"3\",\"slot\":\"${st.ownSlot}\",\"pk\":\"${encodeBase64Url(q.pub)}\",\"pop\":\"${encodeBase64Url(proof)}\"" +
            ",\"${GroupV3Chain.WIRE_FIELD}\":\"${pc.encodeWire()}\"}"
        val sent = try { host.sendControl(adminContact, ctx.st.groupId, KIND_NEW_KEY, body) } catch (_: Exception) { false }
        checkpoint("rekey.answered")
        onDiag(if (sent) "key answer sent" else "key answer not sent")
    }

    /**
     * Admin: a member's answer (`g2key`). Taken only from the contact the request was made to, for
     * the member key the named slot holds (or, once installed, its new key), within the request's
     * life. A second, different key for the same request marks a conflict and nothing more is
     * committed for that member (a copy of that phone answered too). An unusable key is ignored.
     */
    private fun onNewKey(contactId: String, groupId: String, f: Map<String, String>) {
        val slot = decSlot(f["slot"]); if (slot < 0) return
        val pk = f["pk"]?.let { GroupV2Wire.decodeBase64UrlStrict(it, GroupV2Wire.PUB_BYTES) } ?: return
        val pop = f["pop"]?.let { GroupV2Wire.decodeBase64UrlStrict(it, 32) } ?: return
        val pc = chainField(f) ?: return
        if (f.containsKey("ps")) return
        withGroup(groupId, Unit) { ctx, ep ->
            val st = ctx.st
            if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return@withGroup
            val m = st.members.firstOrNull { it.slot == slot } ?: return@withGroup
            if (m.pub.contentEquals(st.ownPub)) return@withGroup
            val q = st.keyReqs.firstOrNull { it.contactId == contactId && it.currentPub.contentEquals(m.pub) } ?: return@withGroup
            if (pk.contentEquals(st.ownPub) || pk.contentEquals(q.pub)) return@withGroup
            // Proof of possession FIRST (8.1): an answer without a valid one is no answer — no
            // conflict, no reserved key, nothing recorded. Bound to the key the request was made for.
            // Contract revision 8 (9.3): the member made it against the admin key it had pinned when it
            // answered, which may be one this admin has just replaced — so the retired own keys count too.
            fun proves(priv: ByteArray, pub: ByteArray): Boolean {
                val want = GroupV2Crypto.keyProof(ctx.gidBytes, priv, pub, pk, slot, q.pub, pk) ?: return false
                return try { constantTimeEquals(want, pop) } finally { want.secureWipe() }
            }
            var proven = proves(st.ownPriv, st.ownPub)
            for (r in st.retired) if (!proven && proves(r.priv, r.pub)) proven = true
            if (!proven) { onDiag("key answer without proof"); return@withGroup }
            val t = now()
            // Format 8 (13.6): a key answer with a valid proof is a sign of life of its member.
            st.v3?.let { r ->
                r.absence.firstOrNull { it.slot == slot }?.let { d -> val f = GroupV3Absence.fresh(t); if (f > d.until) { d.until = f; d.graced = false } }
                if (!commit(ctx, ep)) return@withGroup
            }
            // Format 8: frozen while a hand-off is open (the member answers again on its back-off).
            if (st.v3?.handoff != null) return@withGroup
            if (q.conflict || (t >= q.askedAt && t - q.askedAt >= KEY_REQ_LIFE_MS)) return@withGroup
            val known = q.newPub
            if (known != null) {
                if (known.contentEquals(pk)) return@withGroup
                q.conflict = true
                commit(ctx, ep)
                onDiag("key answer conflict")
                return@withGroup
            }
            if (contactFor(st, m.pub) != contactId || !keyUsable(ctx, pk, q)) { onDiag("key answer refused"); return@withGroup }
            if (!v3TakeJoin(ctx, pk, pc)) { commit(ctx, ep); return@withGroup }
            q.newPub = pk.copyOf()
            if (!commit(ctx, ep)) return@withGroup
            checkpoint("rekey.received")
        }
    }

    /** Admin: [pk] may become a member key now — distinct from every key this group record or a held version names. */
    private fun keyUsable(ctx: Ctx, pk: ByteArray, q: GroupV2KeyReq): Boolean {
        val st = ctx.st
        if (pk.size != GroupV2Wire.PUB_BYTES || pk.contentEquals(st.ownPub) || st.pending?.pub?.contentEquals(pk) == true) return false
        if (st.members.any { it.pub.contentEquals(pk) } || st.departed.any { it.pub.contentEquals(pk) } || st.lost.any { it.pub.contentEquals(pk) }) return false
        if (st.invites.any { it.pub?.contentEquals(pk) == true } || st.removals.any { it.contentEquals(pk) }) return false
        if (st.keyReqs.any { it !== q && (it.pub.contentEquals(pk) || it.newPub?.contentEquals(pk) == true) }) return false
        if (ctx.chains.holdsPub(pk)) return false
        return GroupV2Crypto.derivePairKeys(ctx.gidBytes, st.ownPriv, st.ownPub, pk)?.also { it.wipe() } != null
    }

    /**
     * Admin: renew the member keys of [groupId] (the button). Every other member whose key is linked
     * to an existing contact is asked (`g2rk`) now; a member with a conflict is not asked again. Keys
     * already received go into a roster at once (no hourly limit on this path).
     *  * OK — every member that can be asked was asked;
     *  * ALREADY — members can be asked, but none needed it now: each was renewed less than a day
     *    ago, so nothing was sent. Says nothing about a member that cannot be asked;
     *  * PENDING — the requests are recorded, some could not be sent yet (the sweep sends them),
     *    or a key that has been received is not in a roster yet (the refresh could not commit it);
     *  * NOT_FOUND — no member can be asked (none is linked to a contact; see [keyRenewalStatus]);
     *  * NOT_ADMIN — this phone does not administer an active group with that id.
     */
    fun renewMemberKeys(groupId: String): GroupV2OpResult = withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep ->
        val st = ctx.st
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return@withGroup GroupV2OpResult.NOT_ADMIN
        settleLocked(ctx, ep)
        if (ctx.dead || !ctx.st.isAdmin || ctx.st.status != GroupV2Status.ACTIVE) return@withGroup GroupV2OpResult.RETRY_LATER
        val asked = askKeysLocked(ctx, ep, everyone = true) ?: return@withGroup GroupV2OpResult.RETRY_LATER
        if (!settleOwnKeyClock(ctx, ep)) return@withGroup GroupV2OpResult.RETRY_LATER
        if (ctx.st.keyReqs.any { it.newPub != null && it.doneAt == 0L && !it.conflict } || ownKeyDue(ctx.st, button = true)) {
            adminRefreshLocked(ctx, ep, keyNow = true)
        }
        when {
            asked.first == 0 -> GroupV2OpResult.NOT_FOUND
            // Nothing to send. A received key that the refresh above did not get into a roster
            // is still outstanding: that is "pending", not "already renewed".
            asked.second == 0 ->
                if (ctx.st.keyReqs.any { it.newPub != null && it.doneAt == 0L && !it.conflict }) GroupV2OpResult.PENDING
                else GroupV2OpResult.ALREADY
            asked.third < asked.second -> GroupV2OpResult.PENDING
            else -> GroupV2OpResult.OK
        }
    }

    /**
     * Admin: key-request duties, for every askable member (linked to an existing contact, not being
     * removed, no conflict). An open request (not yet carried out) is kept: [everyone] (the button)
     * sends it again now, the sweep on the S-H2 back-off, and only while unanswered. Otherwise a new
     * request is made — by the button always, by the sweep when the member's last request or renewal
     * is at least [RENEW_MS] old (a member never asked: measured from the record's creation). Stateless:
     * nothing but the stored requests decides, so an interrupted sweep asks at the next one.
     * Returns (askable members, requests to send, sent now); null = not recorded.
     */
    private fun askKeysLocked(ctx: Ctx, ep: Long, everyone: Boolean): Triple<Int, Int, Int>? {
        val st = ctx.st
        val gid = st.groupId
        val t = now()
        var changed = pruneKeyState(ctx)
        val toSend = ArrayList<GroupV2KeyReq>()
        var askable = 0
        for (m in rosterMembers(st)) {
            if (m.pub.contentEquals(st.ownPub)) continue
            val link = contactFor(st, m.pub)?.takeIf { existingAlias(it) != null } ?: continue
            val q = st.keyReqs.firstOrNull { it.currentPub.contentEquals(m.pub) }
            if (q != null && q.conflict) continue
            askable++
            if (q != null && q.doneAt == 0L && q.contactId == link) {
                if (q.newPub == null && (everyone || repeatDue(q.askedAt, q.lastSentAt))) toSend.add(q)
                continue
            }
            if (!everyone) {
                val since = if (q != null) maxOf(q.askedAt, q.doneAt) else st.createdAt
                if (t < since || t - since < RENEW_MS) continue
            } else if (q != null && q.doneAt != 0L && t >= q.doneAt && t - q.doneAt < KEY_PROMOTION_REST_MS) {
                // The button leaves a member alone whose key was renewed less than a day ago: its
                // phone would not answer before that day is over (8.3), and it would only show as waiting.
                continue
            }
            if (q != null) st.keyReqs.remove(q)
            if (st.keyReqs.size >= GroupV2Store.MAX_KEY_REQS) continue
            val n = GroupV2KeyReq(m.pub.copyOf(), link, t, 0L, null, 0L, false)
            st.keyReqs.add(n)
            toSend.add(n)
            changed = true
        }
        if (changed) {
            if (!commit(ctx, ep)) return null
            checkpoint("rekey.asked")
        }
        var sent = 0
        for (q in toSend) {
            if (ctx.dead || !alive(ep)) break
            val ok = try { host.sendControl(q.contactId, gid, KIND_RENEW_KEY, "{\"v\":\"1\"}") } catch (_: Exception) { false }
            if (ok) { q.lastSentAt = now(); sent++ }
        }
        if (sent > 0 && !ctx.dead) commit(ctx, ep)
        if (toSend.isNotEmpty()) onDiag(if (sent == toSend.size) "key requests sent" else "key requests not all sent")
        return Triple(askable, toSend.size, sent)
    }

    /**
     * Contract revision 8 (9.3), admin: is the own member key to be replaced now? By the sweep when it
     * is [RENEW_MS] old, by the button ([button]) when it is [KEY_PROMOTION_REST_MS] old — counted from
     * when it was taken into use, or from the record's creation. Never while an invite is open (the
     * invitee pinned the key the invite named and could not follow the change, 3.1), while the own
     * slot is being healed, or alone in the group.
     */
    private fun ownKeyDue(st: GroupV2State, button: Boolean): Boolean {
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE || st.version == 0 || st.adminSlot != st.ownSlot) return false
        if (st.v3?.handoff != null) return false
        if (st.invites.isNotEmpty() || st.heal != null || st.adminCapNew != null) return false
        if (st.pendingRoster != null && st.pendingRoster?.purpose != GroupV2PendingRoster.PURPOSE_OWN_KEY) return false
        if (rosterMembers(st).none { !it.pub.contentEquals(st.ownPub) }) return false
        // A renewal that was STARTED (the next key exists; an admin holds no other pending key) is
        // carried through whatever the age: the thresholds say when one starts, and a button press
        // that was cut short must not leave the old key in use until the weekly sweep.
        if (st.pending != null) return true
        val t = now()
        // A creation time ahead of the clock says nothing ([settleOwnKeyClock] put a start in its place).
        val since = if (st.createdAt > t) st.promotedAt else maxOf(st.promotedAt, st.createdAt)
        return t >= since && t - since >= (if (button) KEY_PROMOTION_REST_MS else RENEW_MS)
    }

    /**
     * Admin: a time the own key's age is counted from, found ahead of the clock (it was set back), is
     * replaced by now, durably — before [ownKeyDue] is asked, which could otherwise say "not yet" for
     * as long as the clock stays behind it. (The creation time is not rewritten; the time the key was
     * taken into use stands in for it.)
     */
    private fun settleOwnKeyClock(ctx: Ctx, ep: Long): Boolean {
        val st = ctx.st
        val t = now()
        if (!st.isAdmin || (st.promotedAt <= t && !(st.createdAt > t && st.promotedAt == 0L))) return true
        st.promotedAt = t
        return commit(ctx, ep)
    }

    /**
     * Contract revision 8 (9.3), admin: makes the own next key (committed first, never replaced) and
     * announces it with a kind 6 under the CURRENT key, like a member (8.3) — phones that read it
     * carry the admin's name and link over to the new key. Announced again when the last
     * announcement is [KEY_ANNOUNCE_REPEAT_MS] old. The roster follows in the same refresh.
     */
    private fun prepareOwnKeyLocked(ctx: Ctx, ep: Long) {
        val t = now()
        // A time ahead of the clock (it was set back) is brought back to now, durably.
        if (ctx.st.promotedAt > t) { ctx.st.promotedAt = t; if (!commit(ctx, ep)) return }
        if (ctx.st.pending == null) {
            val v3 = ctx.st.v3 ?: return
            val table = v3.table ?: return
            val kp = x25519GenerateKeypair()
            // Format 8: the admin's next key gets a chain (its own copy and the table's), from a `ps` wiped at once.
            val ps = newWrapSecret()
            val c = GroupV3MemberChainValue.fromPs(ctx.gidBytes, kp.publicKey, ps.copyOf())
            if (c == null || !table.startOwn(ctx.gidBytes, kp.publicKey, ps)) { c?.wipe(); ps.secureWipe(); return }
            v3.pendingChain?.wipe()
            v3.pendingChain = c
            ctx.st.pending = GroupV2NextKey(kp.privateKey, kp.publicKey)
            if (!commit(ctx, ep)) return
            checkpoint("rekey.own.pending")
        }
        val p = ctx.st.pending ?: return
        if (p.announcedAt != 0L && t >= p.announcedAt && t - p.announcedAt < KEY_ANNOUNCE_REPEAT_MS) return
        if (!postSilentLocked(ctx, ep, GroupV2Wire.KIND_NEXT_KEY, p.pub.copyOf())) { onDiag("own key announcement not posted"); return }
        if (ctx.dead) return
        val q = ctx.st.pending ?: return
        q.announcedAt = t
        if (!commit(ctx, ep)) return
        checkpoint("rekey.own.announced")
    }

    /** Admin: may the sweep commit an automatic key roster now (one per hour, eight per 48 hours)? */
    private fun keyRosterAllowed(st: GroupV2State): Boolean {
        val t = now()
        val recent = st.keyRosterAt.filter { t - it in 0 until KEY_ROSTER_WINDOW_MS }
        if (recent.size >= KEY_ROSTERS_PER_WINDOW) return false
        val last = st.keyRosterAt.maxOrNull() ?: return true
        return t < last || t - last >= KEY_ROSTER_GAP_MS
    }

    /**
     * Admin: puts every received, usable, uncontested next key into [keep] at its member's slot
     * (removal wins: a member being removed is not in [keep]), and records each succession ahead of
     * the seal (it goes into the same written-ahead commit as the roster). A request whose key is no
     * longer usable is dropped. True when [keep] changed.
     */
    private fun applyKeySubs(ctx: Ctx, keep: MutableList<GroupV2Member>, immediate: Boolean): Boolean {
        val st = ctx.st
        if (!immediate && !keyRosterAllowed(st)) return false
        var any = false
        for (q in st.keyReqs.toList()) {
            val np = q.newPub ?: continue
            if (q.doneAt != 0L || q.conflict) continue
            val i = keep.indexOfFirst { it.pub.contentEquals(q.pub) }
            if (i < 0 || keep[i].slot == st.ownSlot) continue
            if (contactFor(st, q.pub) != q.contactId || !keyUsable(ctx, np, q) || keep.any { it.pub.contentEquals(np) }) {
                st.keyReqs.remove(q)
                v3Forget(st, np)
                onDiag("key answer dropped")
                continue
            }
            keep[i] = GroupV2Member(keep[i].slot, np.copyOf())
            if (st.keyLinks.none { it.old.contentEquals(q.pub) && it.new.contentEquals(np) }) {
                if (st.keyLinks.size >= GroupV2Store.MAX_KEY_LINKS) st.keyLinks.removeAt(0)
                st.keyLinks.add(GroupV2KeyLink(q.pub.copyOf(), np.copyOf(), false))
            }
            any = true
        }
        return any
    }

    /**
     * Contract revision 7: member key [old] announced [new] (kind 6, authenticated under [old]). When
     * this phone already holds a roster that DIRECTLY replaced [old] by [new] at [slot]
     * ([directSuccession]), this is the second of the two and the succession takes effect now.
     * True when the record changed.
     */
    private fun recordKeyLink(ctx: Ctx, old: ByteArray, new: ByteArray, slot: Int): Boolean {
        val st = ctx.st
        var changed = false
        var link = st.keyLinks.firstOrNull { it.old.contentEquals(old) && it.new.contentEquals(new) }
        if (link == null) {
            val same = st.keyLinks.filter { !it.confirmed && it.old.contentEquals(old) }
            if (same.size >= MAX_LINKS_PER_OLD) st.keyLinks.remove(same.first())
            if (st.keyLinks.size >= GroupV2Store.MAX_KEY_LINKS) {
                val drop = st.keyLinks.firstOrNull { !it.confirmed } ?: st.keyLinks.first()
                st.keyLinks.remove(drop)
            }
            link = GroupV2KeyLink(old.copyOf(), new.copyOf(), false)
            st.keyLinks.add(link)
            changed = true
        }
        if (!link.confirmed && directSuccession(ctx.chains, old, new, slot)) {
            confirmSwap(ctx, link, now())
            ctx.heldSwaps.removeAll { it.old.contentEquals(old) && it.new.contentEquals(new) }
            onDiag("key succession confirmed")
            changed = true
        }
        return changed
    }

    /**
     * Contract revision 7 (8.6): this phone holds a roster version n + 1 with [new] at [slot] and the
     * version n right before it with [old] at [slot]. Both must still be held.
     */
    private fun directSuccession(chains: GroupV2ChainState, old: ByteArray, new: ByteArray, slot: Int): Boolean =
        chains.heldVersions().any { v ->
            v > 1 && chains.memberPub(v, slot)?.contentEquals(new) == true && chains.memberPub(v - 1, slot)?.contentEquals(old) == true
        }

    /**
     * Contract revision 7: [link] took effect — [link.new] carries what [link.old] had: the contact
     * link (the old key keeps its own for its queued messages), the tag flag, the first-roster mark,
     * an owed introduction, the offer-alias lineage ([GroupV2KeyLink.confirmed]). On the admin, the
     * request it answered is done. True when a request was done by it.
     */
    private fun confirmSwap(ctx: Ctx, link: GroupV2KeyLink, t: Long): Boolean {
        val st = ctx.st
        val x = link.old
        val y = link.new
        link.confirmed = true
        st.keyLinks.removeAll { it !== link && !it.confirmed && it.old.contentEquals(x) }
        contactFor(st, x)?.let { c ->
            if (contactFor(st, y) == null && st.contacts.size < GroupV2Store.MAX_CONTACT_LINKS) st.contacts.add(GroupV2ContactLink(y.copyOf(), c))
        }
        if (st.heard.any { it.contentEquals(x) } && st.heard.none { it.contentEquals(y) } && st.heard.size < GroupV2Store.MAX_HEARD) st.heard.add(y.copyOf())
        if (st.firstMembers.any { it.contentEquals(x) } && st.firstMembers.none { it.contentEquals(y) } && st.firstMembers.size < GroupV2Store.MAX_FIRST_MEMBERS) {
            st.firstMembers.add(y.copyOf())
        }
        if (st.introsDue.any { it.contentEquals(x) } && st.introsDue.none { it.contentEquals(y) } && st.introsDue.size < GroupV2Store.MAX_INTROS_DUE) {
            st.introsDue.add(y.copyOf())
        }
        val q = st.keyReqs.firstOrNull { it.doneAt == 0L && it.pub.contentEquals(x) && it.newPub?.contentEquals(y) == true } ?: return false
        q.doneAt = t
        return true
    }

    /**
     * Admin, for the group screen: the key-renewal state of every other member (contract revision 7).
     * Null for a phone that is not the admin (a member sees nothing of it). Never waits for the
     * group's lock (read from the published view).
     */
    fun keyRenewalStatus(groupId: String): GroupV2KeyRenewalStatus? {
        val v = viewOf(groupId) ?: return null
        if (!v.isAdmin || v.status != GroupV2Status.ACTIVE) return null
        val t = now()
        val out = v.members.filter { !it.isSelf }.map { m ->
            val id = groupV2MemberId(m.pub)
            val q = v.keyReqs.firstOrNull { it.currentPub.contentEquals(m.pub) }
            when {
                q != null && q.conflict -> GroupV2MemberKeyStatus(m.slot, id, GroupV2KeyRenewalState.CONFLICT, q.askedAt)
                existingAlias(m.link) == null -> GroupV2MemberKeyStatus(m.slot, id, GroupV2KeyRenewalState.CANNOT, 0L)
                q == null -> GroupV2MemberKeyStatus(m.slot, id, GroupV2KeyRenewalState.NONE, 0L)
                q.doneAt != 0L -> GroupV2MemberKeyStatus(m.slot, id, GroupV2KeyRenewalState.RENEWED, q.doneAt)
                q.newPub == null && t - q.askedAt >= KEY_REQ_LIFE_MS -> GroupV2MemberKeyStatus(m.slot, id, GroupV2KeyRenewalState.NONE, 0L)
                else -> GroupV2MemberKeyStatus(m.slot, id, GroupV2KeyRenewalState.WAITING, q.askedAt)
            }
        }
        return GroupV2KeyRenewalStatus(out, adminKeyNotCovered = v.invited.isNotEmpty())
    }

    /**
     * Releases the held notices of same-slot replacements whose announcement a completed drain did
     * not bring ([HeldSwap.ripe]) as MEMBER_GONE + MEMBER_JOINED, drawn now.
     */
    private fun releaseHeldSwaps(ctx: Ctx): List<GroupV2Event> {
        val st = ctx.st
        val ripe = ctx.heldSwaps.filter { it.ripe }
        if (ripe.isEmpty()) return emptyList()
        ctx.heldSwaps.removeAll { h -> ripe.any { it === h } }
        val raw = ArrayList<RawEvent>()
        for (h in ripe) {
            raw.add(RawEvent(GroupV2EventKind.MEMBER_GONE, h.old.copyOf(), h.oldSlot, h.oldLink, h.ts))
            raw.add(RawEvent(GroupV2EventKind.MEMBER_JOINED, h.new.copyOf(), h.newSlot, contactFor(st, h.new), h.ts))
        }
        onDiag("held member notices released")
        return handOut(st.groupId, raw, st.keyLinks.filter { it.confirmed })
    }

    // ================================================================ invitee: consent, accept, decline

    /**
     * The parked invites. Only format-8 invites decode; one of an older format (parked by 2.0) is
     * deleted when read ([GroupV2Store.loadInvites]) and removed at the first unlock anyway.
     */
    private fun liveInvites(): List<GroupV2ReceivedInvite> = inviteLock.withLock { store.loadInvites(now()) }

    fun pendingInvites(): List<GroupV2InviteInfo> = guard(emptyList()) {
        val invs = liveInvites()
        invs.mapNotNull { i ->
            val replaces = when (val r = store.readGroup(i.groupId)) {
                is GroupV2Read.Present -> {
                    val s = r.state.status; r.state.wipe()
                    // Held as a member: the invite waits unseen until this phone knows it is out (see onInvite).
                    if (s != GroupV2Status.REMOVED && s != GroupV2Status.NEEDS_INVITE) return@mapNotNull null
                    true
                }
                else -> false
            }
            GroupV2InviteInfo(i.groupId, i.inviterContactId, sanitizeGroupV2Display(i.name), i.memberCount, i.receivedAt, replaces)
        }
    }

    /**
     * Accepts the invite [inviterContactId] sent for [groupId] — the card the user tapped
     * (review K-L1). Null = the only parked invite for that group; with more than one the
     * accept is ambiguous and refused (BAD_INPUT), nothing changes. Only the accepted invite
     * is removed: if it turns out not to work (a forged one is refused by the relay) the
     * others are still there to accept.
     */
    fun acceptInvite(groupId: String, inviterContactId: String? = null): GroupV2OpResult {
        if (!GroupV2Store.isGroupId(groupId)) return GroupV2OpResult.NOT_FOUND
        if (inviterContactId != null && !GroupV2Store.isStorableId(inviterContactId)) return GroupV2OpResult.BAD_INPUT
        return guard(GroupV2OpResult.FAILED) {
            // Codex reviews a205c5d / c6370c0 / 6377031: a leave of this group whose relay half is still
            // owed holds the only way to free the old slot; a new identity (and a later leave of it) must
            // not replace it. The relay half is tried HERE, before the invite and the epoch are taken (a
            // network wait must not leave either stale); under the lock below it is only re-checked.
            // Run whenever a value is there: one past its lifetime gets its last attempt here and is
            // deleted whatever the answer (its inboxes queued when it did not get through), an
            // undecodable one is deleted.
            lockFor(groupId).withLock {
                if (finishLeaveObligation(groupId)) platformLog(TAG, "leave obligations ended without the relay half: 1 (own inboxes queued for the relay delete)")
            }
            val candidates = liveInvites().filter { it.groupId == groupId }
            // Contract 6.3: contact tags and asks left in a removed identity's inbox are never shown,
            // so they must not make the accept wait for a screen drain (DRAIN_FIRST below).
            if (candidates.isNotEmpty() && store.hasGroup(groupId)) absorbSilent(groupId)
            val inv = if (inviterContactId != null) {
                candidates.firstOrNull { it.inviterContactId == inviterContactId } ?: return@guard GroupV2OpResult.NOT_FOUND
            } else when (candidates.size) {
                0 -> return@guard GroupV2OpResult.NOT_FOUND
                1 -> candidates.single()
                else -> return@guard GroupV2OpResult.BAD_INPUT
            }
            lockFor(groupId).withLock {
                val ep = currentEpoch()
                // Re-checked under the lock every leave and identity write takes (local only, no wait).
                if (hasLeaveObligation(groupId)) return@guard GroupV2OpResult.RETRY_LATER
                when (val r = store.readGroup(groupId)) {
                    GroupV2Read.Unreadable -> return@guard GroupV2OpResult.RETRY_LATER
                    // K-L2: a record that reads but does not decode is positive evidence of a row we
                    // cannot interpret — it may hold a member key and an admin capability. Never
                    // written over; the bytes stay for a later build (or the user's delete) to deal with.
                    GroupV2Read.Corrupt -> {
                        platformLogWarn(TAG, "group record does not decode — accept refused, record left untouched")
                        return@guard GroupV2OpResult.FAILED
                    }
                    is GroupV2Read.Present -> {
                        val s = r.state.status
                        val oldInbox = r.state.inboxId
                        val oldRc = r.state.readCap
                        r.state.wipe()
                        if (s != GroupV2Status.REMOVED && s != GroupV2Status.NEEDS_INVITE) {
                            store.removeInvite(groupId, inv.inviterContactId)
                            return@guard GroupV2OpResult.ALREADY
                        }
                        // The old identity's inbox may still hold blobs only its keys open: read them first.
                        val cached = mapLock.withLock { cache[groupId] }
                        // A lease of ours whose answer or settlement was lost may hide blobs from the
                        // peek below until the relay's lease runs out. Opening the group cannot show them
                        // sooner (the relay hides them from every read), so these three are RETRY_LATER,
                        // never DRAIN_FIRST: DRAIN_FIRST tells the screens to open the conversation, which
                        // would not let the accept go ahead (device run 2026-12-23: one lost lease answer
                        // of the removed group's look made Join do nothing for an hour).
                        // The hold is LEASE_EVICT_GUARD_MS (the relay's default 60 s lease plus margin,
                        // what both relays run), not LEASE_UNKNOWN_MS: these marks are RAM (the fence
                        // aside), so the long bound ended at any lock or restart anyway while it kept a
                        // re-invited person out for an hour. Residual: a relay configured with a longer
                        // lease could still hide unread blobs after the hold; they would go with the old
                        // inbox below (docs/vault-relay-internals.md). The ORDER matters: after the hold
                        // the peek below still runs, and the expired lease's blobs are visible again, so
                        // unread ones still answer DRAIN_FIRST (read first) instead of being deleted.
                        if (cached != null && now() < cached.leaseUnknownUntil - LEASE_UNKNOWN_MS + LEASE_EVICT_GUARD_MS) {
                            platformLogWarn(TAG, "re-accept waits: a lease answer of the old inbox was lost")
                            return@guard GroupV2OpResult.RETRY_LATER
                        }
                        // An absorb (just above, or a wake's) whose acknowledgement / release went
                        // unanswered: its lease may hide blobs from the peek below (finding 3).
                        if (oldInbox != null && leaseMayHide(oldInbox, LEASE_EVICT_GUARD_MS)) {
                            platformLogWarn(TAG, "re-accept waits: a lease of the old inbox is not settled")
                            return@guard GroupV2OpResult.RETRY_LATER
                        }
                        // A lease from an earlier session (RAM gone with the lock) may still hide blobs.
                        if (oldInbox != null && durableFenceRunning(groupId, oldInbox, LEASE_EVICT_GUARD_MS)) {
                            platformLogWarn(TAG, "re-accept waits: a lease of the old inbox from an earlier session")
                            return@guard GroupV2OpResult.RETRY_LATER
                        }
                        if (oldInbox != null && oldRc != null) {
                            when (val pk = api.peek(oldInbox, oldRc)) {
                                // Blobs the old identity can still open must be shown first (a screen
                                // drain); blobs it can never open (left by that drain) do not block.
                                is RelayGroupResult.Ok -> if (pk.value != 0 && pk.value > (cached?.unreadableLeft ?: -1)) return@guard GroupV2OpResult.DRAIN_FIRST
                                RelayGroupResult.Rejected -> Unit
                                else -> return@guard GroupV2OpResult.RETRY_LATER
                            }
                            // Unbound since the removal and empty: delete it; queued when the relay did not
                            // confirm (the new identity below no longer names it).
                            if (!deleteOwnInboxesOrQueue(listOf(oldInbox to oldRc))) return@guard GroupV2OpResult.RETRY_LATER
                            try { vault.deleteMeta(GroupV2MetaKeys.leaseFenceKey(groupId, oldInbox)) } catch (_: Exception) { }
                        }
                    }
                    GroupV2Read.Absent -> Unit
                }
                // A new identity for this group id (replaces a removed one; the group row and its history stay).
                evict(groupId)
                val gidBytes = GroupV2Wire.groupIdBytes(groupId)!!
                val kp = x25519GenerateKeypair()
                val empty = GroupV2ChainState.empty(inv.slot)!!
                val st = GroupV2State(
                    groupId, GroupV2Status.JOINING, inv.slot, kp.privateKey, kp.publicKey, newCap(), null, null,
                    inv.adminSlot, inv.adminPub.copyOf(), null, null, null, inv.name, 0, emptyList(), emptyList(),
                    inv.inviterContactId, now(), 0L, inv.joinToken, GroupV2State.JOIN_NONE, ArrayList(), null,
                    ArrayList(), mutableListOf(GroupV2ContactLink(inv.adminPub.copyOf(), inv.inviterContactId)), null, 0, false,
                    empty.serialize(),
                )
                // Format 8: the member key's chain starts from a fresh `ps`, turned into the chain value
                // at once and wiped (13.6: nothing stores `ps`). The g2join carries (index, value).
                val chain = GroupV3MemberChainValue.fromPs(gidBytes, kp.publicKey, newWrapSecret())
                if (chain == null) { st.wipe(); return@guard GroupV2OpResult.FAILED }
                st.v3 = GroupV3Record(ownChain = chain)
                val ctx = Ctx(st, empty, gidBytes)
                mapLock.withLock { cache[groupId] = ctx }
                if (!commit(ctx, ep)) return@guard GroupV2OpResult.RETRY_LATER
                checkpoint("accept.chosen")
                inviteLock.withLock { store.removeInvite(groupId, inv.inviterContactId) }
                syncRows(ctx.st)
                continueJoin(ctx, ep)
                val c = loadCtx(groupId) ?: return@guard GroupV2OpResult.RETRY_LATER
                syncRows(c.st)
                when {
                    c.st.status == GroupV2Status.NEEDS_INVITE -> GroupV2OpResult.NOT_FOUND
                    c.st.joinStage >= GroupV2State.JOIN_ANNOUNCED || c.st.status == GroupV2Status.ACTIVE -> GroupV2OpResult.OK
                    else -> GroupV2OpResult.PENDING
                }
            }
        }
    }

    /**
     * Declines the invite [inviterContactId] sent for [groupId] — the card the user tapped (review
     * b6d61a4: declining one card must not decline another inviter's, which may be the valid one).
     * Null = the only parked invite for that group; with more than one the decline is ambiguous and
     * refused (BAD_INPUT), nothing changes — exactly like [acceptInvite].
     */
    fun declineInvite(groupId: String, inviterContactId: String? = null): GroupV2OpResult = guard(GroupV2OpResult.FAILED) {
        val all = inviteLock.withLock { store.loadInvites(now()) }.filter { it.groupId == groupId }
        val invs = if (inviterContactId != null) all.filter { it.inviterContactId == inviterContactId }
        else if (all.size > 1) return@guard GroupV2OpResult.BAD_INPUT else all
        if (invs.isEmpty()) return@guard GroupV2OpResult.NOT_FOUND
        for (i in invs) {
            // Best effort: a decline that does not leave lapses with the reservation (7 days).
            try { host.sendControl(i.inviterContactId, groupId, KIND_DECLINE, "{\"v\":\"1\",\"slot\":\"${i.slot}\"}") } catch (_: Exception) { }
            // The parked invite becomes a tombstone: a re-sent copy re-sends the decline, never prompts.
            inviteLock.withLock { store.putDeclined(groupId, i.inviterContactId, i.joinToken, i.slot, now()) }
        }
        GroupV2OpResult.OK
    }

    /**
     * A never-joined record (NEEDS_INVITE, version 0) still owning its minted inbox: delete it
     * (repeat-safe), but only once the reservation cannot exist any more (7 days after the
     * accept). Earlier, a refused join may only mean a relay that did not know its groups for a
     * while (S-H1); [recheckGoneLocked] repeats the join instead.
     */
    private fun deleteOrphanJoinInbox(ctx: Ctx, ep: Long) {
        val st = ctx.st
        if (st.status != GroupV2Status.NEEDS_INVITE || st.version != 0 || st.joinStage != GroupV2State.JOIN_NONE) return
        if (now() - st.createdAt < RESERVATION_MS) return
        val ib = st.inboxId ?: return
        val rc = st.readCap ?: return
        when (retrying { api.deleteInbox(ib, rc) }) {
            is RelayGroupResult.Ok, RelayGroupResult.Rejected, is RelayGroupResult.BadRequest -> {
                st.inboxId = null; st.readCap = null
                commit(ctx, ep)
            }
            else -> Unit
        }
    }

    /** Invitee: mint → join → announce (g2join) → wait for the admin's roster. Each step committed before the next. */
    private fun continueJoin(ctx: Ctx, ep: Long) {
        val st = ctx.st
        if (st.status != GroupV2Status.JOINING) return
        if (st.inboxId == null) {
            val m = host.mintDeliveryInbox() ?: return
            if (!isValidInboxId(m.inboxId) || !GroupV2Wire.isCapability(m.readCap)) return
            st.inboxId = m.inboxId; st.readCap = m.readCap
            if (!commit(ctx, ep)) return
            checkpoint("accept.minted")
        }
        if (st.joinStage == GroupV2State.JOIN_NONE) {
            val jt = st.joinToken ?: return
            when (val r = retrying { api.join(st.groupId, st.ownSlot, jt, st.inboxId!!, st.readCap!!, st.memberCap) }) {
                is RelayGroupResult.Ok -> {
                    st.joinStage = GroupV2State.JOIN_JOINED
                    st.everJoined = true
                    if (!commit(ctx, ep)) return
                    checkpoint("accept.joined")
                }
                RelayGroupResult.Rejected -> {
                    // The reservation is gone or the token is wrong. Distinguish a lost inbox from a lost reservation.
                    when (api.peek(st.inboxId!!, st.readCap!!)) {
                        RelayGroupResult.Rejected -> { st.inboxId = null; st.readCap = null; commit(ctx, ep) }
                        is RelayGroupResult.Ok -> {
                            if (st.everJoined) {
                                // The relay accepted this identity's join before, and the own inbox still
                                // answers: the slot was freed AFTER the join (removed before the first
                                // roster reached this phone, or the joined slot withdrawn). That is a
                                // removal, like the post-roster gone check (contract 2.1: a freed slot
                                // leaves the inbox alive). A status, not an act (S-H1): recheckGoneLocked
                                // repeats the join while the reservation could exist; the inbox is
                                // deleted by the user's delete or a new invite's accept, as for any REMOVED group.
                                st.status = GroupV2Status.REMOVED
                                if (commit(ctx, ep)) { checkpoint("accept.removed"); syncRows(st) }
                            } else {
                                // The reservation lapsed before we could join — or the relay does not know
                                // its groups just now (S-H1): the join is repeated by recheckGoneLocked
                                // while the reservation can still exist. The record (NEEDS_INVITE, version
                                // 0, inbox still listed) IS the write-ahead obligation to delete the minted
                                // inbox once it cannot; resumePending repeats that until the relay confirms.
                                st.status = GroupV2Status.NEEDS_INVITE
                                if (commit(ctx, ep)) { checkpoint("accept.lapsed"); deleteOrphanJoinInbox(ctx, ep) }
                            }
                        }
                        else -> Unit
                    }
                    return
                }
                is RelayGroupResult.Conflict -> { st.inboxId = null; st.readCap = null; commit(ctx, ep); return }
                is RelayGroupResult.BadRequest -> { st.status = GroupV2Status.NEEDS_INVITE; commit(ctx, ep); return }
                else -> return
            }
        }
        if (st.joinStage == GroupV2State.JOIN_JOINED && !announceJoin(ctx, ep)) return
        if (st.joinStage == GroupV2State.JOIN_ANNOUNCED) memberRefreshLocked(ctx, ep)
    }

    /** Sends the g2join to the inviter (the admin); ANNOUNCED once the transport took it. Repeat-safe at the admin. */
    private fun announceJoin(ctx: Ctx, ep: Long): Boolean {
        val st = ctx.st
        val inviter = st.inviterContactId ?: return false
        // Format 8: the CURRENT value of the own chain (a repeat sends whatever it is now).
        val c = st.v3?.ownChain?.takeIf { it.isFor(st.ownPub) } ?: return false
        val body = "{\"v\":\"3\",\"slot\":\"${st.ownSlot}\",\"pk\":\"${encodeBase64Url(st.ownPub)}\",\"${GroupV3Chain.WIRE_FIELD}\":\"${c.encodeWire()}\"}"
        val ok = try { host.sendControl(inviter, st.groupId, KIND_JOIN, body) } catch (_: Exception) { false }
        if (!ok) return false
        st.joinStage = GroupV2State.JOIN_ANNOUNCED
        st.lastAnnounceAt = now()
        if (!commit(ctx, ep)) return false
        checkpoint("accept.announced")
        return true
    }

    // ================================================================ roster machinery

    /** DEFERRED: the commit would evict a kept version while blobs may still wait in the own inbox (drain first). */
    private enum class Commit { COMMITTED, CONFLICT_NEWER, SLOT_GONE, RETRY, FAILED, DEFERRED }

    /** Seals roster held + 1 (at least [minVersion]), writes it ahead, then PUTs it. */
    private fun commitRoster(
        ctx: Ctx, ep: Long, members: List<GroupV2Member>, adminSlot: Int, capToWrap: String?,
        handoffs: List<GroupV2HandoffRecord>, purpose: Int, authorSlot: Int, minVersion: Int,
        mayDefer: Boolean = true,
        /** Contract revision 8 (9.3): the admin's pending own key seals this roster ([GroupV2PendingRoster.PURPOSE_OWN_KEY]). */
        author: GroupV2NextKey? = null,
    ): Commit {
        val st = ctx.st
        if (st.pendingRoster != null) return Commit.RETRY
        // Installing one more version evicts the oldest kept one once the window is full: never
        // while its blobs may be unread. A removal and a self-heal are not deferred.
        if (mayDefer && ctx.chains.heldVersions().size >= GroupV2ChainState.MAX_PREVIOUS_VERSIONS + 1 && blobsMayWait(ctx)) {
            onDiag("commit deferred")
            return Commit.DEFERRED
        }
        return commitRosterV3(ctx, ep, members, adminSlot, capToWrap, handoffs, purpose, authorSlot, minVersion, author)
    }

    /**
     * Format 8 (13.6 / 14.3): seals the roster at `max(installed + 1, relay + 1, highest chain index
     * held)` (a relay more than [GroupV3AdminChains.MAX_RELAY_LEAD] ahead is not followed: nothing is
     * sealed), every wrap under the member's chain. A member the table holds no usable chain for is
     * left out (owner decision: shut out) and the roster is sealed again without it; an answered
     * invite of such a key ends here. The chains are NOT stepped (the install commit does). The
     * written-ahead roster holds the blob only — never a `ps` or a chain value.
     */
    private fun commitRosterV3(
        ctx: Ctx, ep: Long, members: List<GroupV2Member>, adminSlot: Int, capToWrap: String?,
        handoffs: List<GroupV2HandoffRecord>, purpose: Int, authorSlot: Int, minVersion: Int, author: GroupV2NextKey?,
    ): Commit {
        val st = ctx.st
        val v3 = st.v3 ?: return Commit.FAILED
        val table = v3.table ?: return Commit.FAILED
        // 13.6: the membership is frozen while a hand-off is open; only the hand-off roster is sealed.
        if (v3.handoff != null && purpose != GroupV2PendingRoster.PURPOSE_HANDOFF) return Commit.RETRY
        val version = v3SealVersion(ctx, if (minVersion > 0) minVersion - 1 else null) ?: return Commit.FAILED
        if (!GroupV2Wire.isVersion(version)) return Commit.FAILED
        val aPriv = author?.priv ?: st.ownPriv
        val aPub = author?.pub ?: st.ownPub
        var list = members.sortedBy { it.slot }
        for (attempt in 0..GroupV2Wire.MAX_MEMBERS) {
            when (val r = GroupV2Crypto.sealRosterV3(ctx.gidBytes, version, aPriv, aPub, authorSlot, adminSlot, st.name, list, capToWrap, handoffs, now(), table)) {
                is GroupV3RosterSeal.Sealed -> {
                    r.roster.wipe()
                    st.pendingRoster = GroupV2PendingRoster(version, list.map { it.slot }, r.roster.blob, purpose)
                    if (!commit(ctx, ep)) return Commit.FAILED
                    checkpoint("roster.sealed")
                    return finishPendingRoster(ctx, ep)
                }
                is GroupV3RosterSeal.ShutOut -> {
                    val out = r.members
                    if (out.any { it.slot == authorSlot || it.slot == adminSlot || it.pub.contentEquals(aPub) }) {
                        onDiag("own chain missing, nothing sealed")
                        return Commit.FAILED
                    }
                    list = list.filter { m -> out.none { it.slot == m.slot } }
                    for (o in out) {
                        st.invites.removeAll { it.pub?.contentEquals(o.pub) == true }
                        st.keyReqs.removeAll { it.newPub?.contentEquals(o.pub) == true }
                        // Spec 4 rule 6: shown to the admin as "invite again" (the same mark as a
                        // member the relay lost; a new invite to its contact clears it). Committed
                        // with the written-ahead roster below. Never a member the admin is removing
                        // on purpose (no caller lists one; this keeps it so).
                        if (!isRemoving(st, o.pub)) addLost(st, GroupV2Member(o.slot, o.pub))
                    }
                    onDiag("members without a usable chain left out n=${out.size}")
                }
                GroupV3RosterSeal.Failed -> return Commit.FAILED
            }
        }
        return Commit.FAILED
    }

    /** PUTs the written-ahead roster (identical bytes on every retry) and installs it after the 200. */
    private fun finishPendingRoster(ctx: Ctx, ep: Long): Commit {
        val st = ctx.st
        val pr = st.pendingRoster ?: return Commit.COMMITTED
        // Format 8: a hand-off roster is PUT only while its hand-off has not lapsed; a lapsed one is
        // dropped with it and never uploaded later.
        if (pr.purpose == GroupV2PendingRoster.PURPOSE_HANDOFF && v3HandoffLapseLocked(ctx, ep)) return Commit.RETRY
        val cap = usableAdminCap(ctx, ep) ?: return Commit.RETRY
        val r = retrying { api.putRoster(st.groupId, cap, pr.version, pr.slots, pr.blob) }
        checkpoint("roster.put")
        return when (r) {
            is RelayGroupResult.Ok -> installOwnRoster(ctx, ep, pr)
            is RelayGroupResult.Conflict -> {
                st.pendingRoster = null
                // Format 8: a slot of the frozen member list is gone (a member left during the open
                // hand-off). The hand-off roster can never be sealed from that list, and nothing else
                // runs while the hand-off is open: it is cancelled in the same commit, as the user's
                // cancel does (admin stays admin, every other member's key due for renewal); the
                // normal refresh then settles the membership and the user can hand over again.
                val handoffGone = r.slot != null && pr.purpose == GroupV2PendingRoster.PURPOSE_HANDOFF && st.v3?.handoff != null
                if (handoffGone) st.v3?.let { it.handoff = null; it.renewDue = true }
                if (!commit(ctx, ep)) return Commit.FAILED
                if (handoffGone) { onDiag("hand-off cancelled, a member slot is gone"); checkpoint("handoff.cancelled") }
                val v = r.version
                val s = r.slot
                when {
                    s != null -> { ctx.lastGoneSlot = s; Commit.SLOT_GONE }
                    v != null && v >= pr.version -> { fetchAndAccept(ctx, ep, null); Commit.CONFLICT_NEWER }
                    else -> Commit.RETRY
                }
            }
            RelayGroupResult.Rejected -> {
                // 5.3: a relay rolled back past our rotation: recover the capability, then repeat the PUT.
                if (recoverWithKept(ctx, ep)) return finishPendingRoster(ctx, ep)
                when (checkGone(ctx, ep)) {
                    Gone.HEAL -> {
                        st.pendingRoster = null
                        if (!commit(ctx, ep)) return Commit.FAILED
                        healLocked(ctx, ep)
                    }
                    // Still a member but the admin capability is refused: a successor rotated it
                    // (this phone handed off and died before installing). Follow the relay's roster.
                    Gone.NOT_GONE -> {
                        st.pendingRoster = null
                        if (!commit(ctx, ep)) return Commit.FAILED
                        fetchAndAccept(ctx, ep, null, forceMember = true)
                    }
                    // GONE / no answer: the written-ahead roster stays (S-H1: the 404 may be a relay
                    // that does not know its groups just now); it is PUT again, identical bytes,
                    // once the group is back in the running.
                    else -> Unit
                }
                Commit.RETRY
            }
            is RelayGroupResult.BadRequest -> { st.pendingRoster = null; commit(ctx, ep); Commit.FAILED }
            else -> Commit.RETRY
        }
    }

    private fun installOwnRoster(ctx: Ctx, ep: Long, pr: GroupV2PendingRoster): Commit {
        val st = ctx.st
        val heal = if (pr.purpose == GroupV2PendingRoster.PURPOSE_HEAL) st.heal else null
        val ownSlot = heal?.slot ?: st.ownSlot
        // Contract revision 8 (9.3): the own-key roster was sealed with the pending key, which is
        // therefore its author and, to this phone, its pin.
        val next = if (pr.purpose == GroupV2PendingRoster.PURPOSE_OWN_KEY) st.pending else null
        val v3 = st.v3
        val res = when {
            v3 == null -> GroupV2RosterResult.Rejected(GroupV2RosterReject.BAD_INPUT)
            next != null -> v3.pendingChain?.let { GroupV2Crypto.acceptRosterV3(ctx.gidBytes, pr.blob, next.priv, next.pub, ownSlot, next.pub, st.version, it) }
                ?: GroupV2RosterResult.Rejected(GroupV2RosterReject.BAD_INPUT)
            pr.purpose == GroupV2PendingRoster.PURPOSE_OWN_KEY -> GroupV2RosterResult.Rejected(GroupV2RosterReject.BAD_INPUT)
            else -> v3.ownChain?.let { GroupV2Crypto.acceptRosterV3(ctx.gidBytes, pr.blob, st.ownPriv, st.ownPub, ownSlot, st.ownPub, st.version, it) }
                ?: GroupV2RosterResult.Rejected(GroupV2RosterReject.BAD_INPUT)
        }
        if (res !is GroupV2RosterResult.Accepted) {
            st.pendingRoster = null
            commit(ctx, ep)
            return Commit.RETRY
        }
        val acc = res.roster
        val chainNext = acc.chainNext?.copy()
        val before = st.members
        val wasAdmin = st.isAdmin
        // The own key is swapped BEFORE the install and committed WITH it (as on a member, 8.4).
        val swap = if (next != null) OwnKeySwap(ctx, next) else null
        try {
            if (!applyAccepted(ctx, acc, ownSlot, null, ownCommit = true, promotedFrom = swap?.oldPub)) {
                swap?.undo()
                chainNext?.wipe()
                st.pendingRoster = null; commit(ctx, ep); return Commit.RETRY
            }
        } finally {
            acc.wipe()
        }
        swap?.settle()
        // Format 8, the install commit (one write with the roster): the own chain at version + 1,
        // the admin table stepped past this version (or erased: the hand-off roster).
        v3OwnInstalled(st, chainNext, promoted = next != null)
        if (st.isAdmin && !v3StepTable(ctx, acc.version)) { onDiag("chain table refused the install"); evict(st.groupId); return Commit.FAILED }
        if (st.isAdmin) v3Deadlines(st, before, freshAll = false)
        v3RoleChange(ctx, wasAdmin, acc.version, before)
        st.pendingRoster = null
        if (heal != null) {
            st.ownSlot = heal.slot; st.memberCap = heal.memberCap; st.inboxId = heal.inboxId; st.readCap = heal.readCap
            st.heal = null
        }
        if (!commit(ctx, ep)) return Commit.FAILED
        if (swap != null) { onDiag("own key renewed"); checkpoint("rekey.own") }
        checkpoint("roster.installed")
        syncRows(st)
        return Commit.COMMITTED
    }

    /**
     * Contract revision 7 (8.4) / 8 (9.3): the pending key [p] becomes the own member key — the key
     * it replaces is kept as a retired one (blobs of the kept versions still open), the time is
     * recorded, the contact tags are owed again. Made BEFORE the roster's install, in RAM; [undo]
     * puts everything back when the install is refused, [settle] finishes it once it went through.
     */
    private inner class OwnKeySwap(private val ctx: Ctx, private val p: GroupV2NextKey) {
        private val st = ctx.st
        private val oldPriv = st.ownPriv
        val oldPub: ByteArray = st.ownPub
        private val oldPromotedAt = st.promotedAt
        private val oldTagsOwed = st.tagsOwed
        private val retiredEntry = GroupV2NextKey(oldPriv, oldPub)

        init {
            st.ownPriv = p.priv
            st.ownPub = p.pub
            st.pending = null
            st.retired.add(retiredEntry)
            st.promotedAt = now()
            // Contract 6.3: the new key's tags are owed (spaced like a contact gain), not posted at once.
            st.tagsOwed = true
            ctx.dropPairs()
        }

        /** Nothing was installed: the keys go back as they were (RAM only, nothing was written). */
        fun undo() {
            st.retired.removeAll { it === retiredEntry }
            st.ownPriv = oldPriv
            st.ownPub = oldPub
            st.pending = p
            st.promotedAt = oldPromotedAt
            st.tagsOwed = oldTagsOwed
            ctx.dropPairs()
        }

        /** Installed: bounded retired keys — the oldest goes first (its blobs then drop as BAD_TAG). */
        fun settle() {
            while (st.retired.size > GroupV2Store.MAX_RETIRED) { ctx.dropPairs(); st.retired.removeAt(0).priv.secureWipe() }
        }
    }

    /**
     * Installs an accepted roster into the group state and chain state ([alsoInto]: a drain's
     * working copy). [ownSlot] may differ from the chain state's own slot (self-heal): a fresh
     * chain state is started for it under the same member key. [ownCommit]: a roster this phone
     * committed as admin — a member it makes active for the first time is owed its introductions (6.4).
     */
    private fun applyAccepted(
        ctx: Ctx, acc: GroupV2AcceptedRoster, ownSlot: Int, alsoInto: GroupV2ChainState?, ownCommit: Boolean = false,
        /** Contract revision 7: this roster took this phone's pending key into use; this was the own key before. */
        promotedFrom: ByteArray? = null,
    ): Boolean {
        val st = ctx.st
        val t = now()
        if (ctx.chains.ownSlot != ownSlot) {
            val fresh = GroupV2ChainState.empty(ownSlot) ?: return false
            if (!acc.installInto(fresh, t)) { fresh.wipe(); return false }
            ctx.chains.wipe()
            ctx.chains = fresh
        } else {
            if (!acc.installInto(ctx.chains, t)) return false
        }
        if (alsoInto != null && alsoInto.ownSlot == ownSlot) acc.installInto(alsoInto, t)
        val before = st.members
        val prevVersion = st.version
        val adminBefore = st.adminPin.copyOf()
        val adminSlotBefore = st.adminSlot
        st.version = acc.version
        st.members = acc.members.map { GroupV2Member(it.slot, it.pub.copyOf()) }
        st.name = acc.name
        st.adminSlot = acc.adminSlot
        st.adminPin = acc.adminPub.copyOf()
        st.handoffs = acc.handoffs
        st.lastRosterAt = t
        st.relayBehind = false
        if (st.status == GroupV2Status.JOINING) {
            st.status = GroupV2Status.ACTIVE
            st.joinToken = null
            st.joinStage = GroupV2State.JOIN_ANNOUNCED
            // Contract 6.3: first membership — send the tags and ask for everyone's. Contract 6.4:
            // the members of this first roster are the ones whose introductions are auto-accepted.
            st.tagsDueAt = t
            st.askDue = true
            st.firstMembers = st.members.filter { !it.pub.contentEquals(st.ownPub) }.map { it.pub.copyOf() }.toMutableList()
        }
        if (acc.adminSlot == ownSlot) {
            val carried = acc.adminCapability
            if (carried != null && st.adminCap == null) {
                // Hand-off to this phone: rotate before any other admin call (2.10). The handed value
                // becomes the kept one (5.3) once the rotation is confirmed.
                st.adminCap = carried
                st.adminCapNew = newCap()
                st.adminCapKept = null
            }
        } else {
            st.adminCap = null
            st.adminCapNew = null
            st.adminCapKept = null
            st.invites.clear()
            st.removals.clear()
            // Contract revision 7: a hand-off clears the key requests (the successor asks anew).
            st.keyReqs.clear()
            st.keyRosterAt.clear()
        }
        // S-M3: an intent is done once an installed roster no longer lists the member.
        st.removals.removeAll { r -> st.members.none { it.pub.contentEquals(r) } }
        // Contract revision 7: same-slot key replacements of OTHER members. Announced ones (a kind 6
        // read, or the admin's own key roster) carry the member over: no notices, no introductions.
        // Unannounced ones on a member's phone hold their notices until a completed drain shows
        // whether the announcement is still queued ([HeldSwap]).
        // Only a DIRECT replacement is one (8.6): this roster's version follows the held one by one
        // (or the admin sealed it itself). A slot emptied in one version and filled in a later one
        // is a leave and a join.
        val direct = ownCommit || acc.version == prevVersion + 1
        // Contract revision 8 (9.3): the admin replaced its OWN key — the same slot, and a hand-off
        // record of this very version from the key that was pinned to the one that is now (the trust
        // walk verified its tag). That is a succession by itself: the new key carries the old one's
        // link and name, with or without the kind 6, and nobody "became" admin.
        // Not bound to the next version (unlike a member's replacement below): the records are the
        // admin's own statement, key by key, and the trust walk followed them from the pinned key —
        // so a phone that comes back across a gap (an evicted version) still knows its admin.
        val adminRenewed = before.isNotEmpty() && acc.adminSlot == adminSlotBefore && !adminBefore.contentEquals(st.adminPin) && run {
            var k = adminBefore
            var reached = false
            for (i in 0 until GroupV2Wire.MAX_HANDOFFS) {
                val r = acc.handoffs.firstOrNull { it.fromSlot == it.toSlot && it.toSlot == acc.adminSlot && it.fromPub.contentEquals(k) } ?: break
                k = r.toPub
                if (k.contentEquals(st.adminPin)) { reached = true; break }
            }
            reached
        }
        // (Not on the admin's own phone, where the key that was replaced is its own.)
        if (adminRenewed && promotedFrom?.contentEquals(adminBefore) != true &&
            st.keyLinks.none { it.old.contentEquals(adminBefore) && it.new.contentEquals(st.adminPin) }) {
            if (st.keyLinks.size >= GroupV2Store.MAX_KEY_LINKS) st.keyLinks.removeAt(0)
            st.keyLinks.add(GroupV2KeyLink(adminBefore.copyOf(), st.adminPin.copyOf(), false))
        }
        val swaps = if (before.isEmpty()) emptyList() else before.mapNotNull { b ->
            if (!direct && !(adminRenewed && b.pub.contentEquals(adminBefore))) return@mapNotNull null
            if (b.pub.contentEquals(st.ownPub) || (promotedFrom != null && b.pub.contentEquals(promotedFrom))) return@mapNotNull null
            if (st.members.any { it.pub.contentEquals(b.pub) }) return@mapNotNull null
            val m = st.members.firstOrNull { it.slot == b.slot } ?: return@mapNotNull null
            if (m.pub.contentEquals(st.ownPub) || before.any { it.pub.contentEquals(m.pub) }) return@mapNotNull null
            b to m
        }
        val carried = ArrayList<GroupV2Member>()
        val held = ArrayList<GroupV2Member>()
        var keyRoster = false
        for ((b, m) in swaps) {
            val link = st.keyLinks.firstOrNull { it.old.contentEquals(b.pub) && it.new.contentEquals(m.pub) }
            if (link != null) {
                if (confirmSwap(ctx, link, t)) keyRoster = true
                carried.add(b); carried.add(m)
            } else if (!ownCommit) {
                ctx.heldSwaps.add(HeldSwap(b.pub.copyOf(), m.pub.copyOf(), b.slot, m.slot, contactFor(st, b.pub), t))
                held.add(b); held.add(m)
            }
        }
        if (ownCommit && keyRoster) {
            st.keyRosterAt.add(t)
            while (st.keyRosterAt.size > GroupV2Store.MAX_KEY_ROSTER_AT) st.keyRosterAt.removeAt(0)
        }
        fun swapped(p: ByteArray) = carried.any { it.pub.contentEquals(p) } || held.any { it.pub.contentEquals(p) }
        // Invites that are now members become contact links (the admin ↔ invitee link, 6.2).
        val added = st.members.filter { m ->
            !m.pub.contentEquals(st.ownPub) && before.none { b -> b.pub.contentEquals(m.pub) } && carried.none { it.pub.contentEquals(m.pub) }
        }
        val it = st.invites.iterator()
        while (it.hasNext()) {
            val inv = it.next()
            val p = inv.pub ?: continue
            if (st.members.any { m -> m.pub.contentEquals(p) }) {
                st.contacts.removeAll { l -> l.pub.contentEquals(p) }
                if (st.contacts.size < GroupV2Store.MAX_CONTACT_LINKS) st.contacts.add(GroupV2ContactLink(p.copyOf(), inv.contactId))
                it.remove()
            }
        }
        // Contract 6.4: a roster this admin committed made these members active for the first time:
        // their introductions to every other member that is a contact are owed (started by the sweep).
        if (ownCommit && acc.adminSlot == ownSlot && before.isNotEmpty()) {
            for (m in added) if (st.introsDue.none { d -> d.contentEquals(m.pub) } && st.introsDue.size < GroupV2Store.MAX_INTROS_DUE) {
                st.introsDue.add(m.pub.copyOf())
            }
        }
        st.introsDue.removeAll { d -> st.members.none { m -> m.pub.contentEquals(d) } }
        st.lost.removeAll { l -> st.members.any { m -> m.pub.contentEquals(l.pub) } }
        // A member this roster dropped is kept (key, slot; its link stays) while a kept version still
        // lists it, so its queued messages and notices are named as before after the advance.
        for (b in before) if (st.members.none { m -> m.pub.contentEquals(b.pub) } && st.departed.none { it.pub.contentEquals(b.pub) }) {
            // The own key a promotion replaced is not a departed member (it is kept as a retired key).
            if (promotedFrom != null && b.pub.contentEquals(promotedFrom)) continue
            if (st.departed.size >= GroupV2Store.MAX_DEPARTED) st.departed.removeAt(0)
            st.departed.add(GroupV2Lost(b.pub.copyOf(), b.slot))
        }
        // Events for the conversation (RAM only; names drawn when handed out). Pushed before the
        // prune so a departed member's link is captured.
        if (before.isNotEmpty()) {
            for (m in added) if (!swapped(m.pub)) pushEvent(ctx, GroupV2EventKind.MEMBER_JOINED, m.pub, m.slot, t)
            for (b in before) if (st.members.none { m -> m.pub.contentEquals(b.pub) } && !swapped(b.pub) &&
                !(promotedFrom != null && b.pub.contentEquals(promotedFrom))) pushEvent(ctx, GroupV2EventKind.MEMBER_GONE, b.pub, b.slot, t)
            if (!adminBefore.contentEquals(st.adminPin) && !adminRenewed) {
                st.members.firstOrNull { it.pub.contentEquals(st.adminPin) }?.let { a ->
                    pushEvent(ctx, GroupV2EventKind.ADMIN_CHANGED, a.pub, a.slot, t)
                }
            }
        }
        pruneDeparted(ctx)
        ctx.dropPairs()
        return true
    }

    private enum class Fetch { ACCEPTED, STALE, BEHIND, UNVERIFIABLE, GONE, RETRY, DEFERRED }

    private enum class Step { ACCEPTED, REJECTED, FAILED }

    private fun readAuth(st: GroupV2State, forceMember: Boolean): GroupAuth =
        if (forceMember) memberAuth(st) else st.adminCap?.takeIf { st.adminCapNew == null }?.let { GroupAuth.Admin(it) } ?: memberAuth(st)

    /** Accepts ONE roster blob against the held state and commits it with one putMeta. */
    private fun acceptStep(ctx: Ctx, ep: Long, blob: ByteArray, alsoInto: GroupV2ChainState?): Step {
        val st = ctx.st
        val wasAdmin = st.isAdmin
        val v3 = st.v3 ?: return Step.FAILED
        // Format 8: the own wrap opens only with the own chain (a copy is stepped; nothing is stored here).
        fun open(priv: ByteArray, pub: ByteArray, pin: ByteArray, chain: GroupV3MemberChainValue?): GroupV2RosterResult =
            if (chain == null) GroupV2RosterResult.Rejected(GroupV2RosterReject.WRAP_OPEN_FAILED)
            else GroupV2Crypto.acceptRosterV3(ctx.gidBytes, blob, priv, pub, st.ownSlot, pin, st.version, chain)
        var res = open(st.ownPriv, st.ownPub, st.adminPin, v3.ownChain)
        // Contract revision 7: a roster that names this phone's pending key at its slot is opened with
        // that key — only after the current key failed on exactly that (no wrap it opens, or another
        // key at the own slot). A roster naming a retired or a foreign key stays rejected.
        val p = st.pending
        var promoted = false
        if (res is GroupV2RosterResult.Rejected && p != null &&
            (res.reason == GroupV2RosterReject.WRAP_OPEN_FAILED || res.reason == GroupV2RosterReject.OWN_MEMBER_MISSING)) {
            var r2 = open(p.priv, p.pub, st.adminPin, v3.pendingChain)
            // Contract revision 8 (9.3): the admin's own-key roster, met again from the relay (the PUT's
            // answer was lost). This phone sealed it with the pending key: that key is its author and pin.
            if (r2 !is GroupV2RosterResult.Accepted && wasAdmin) {
                r2 = open(p.priv, p.pub, p.pub, v3.pendingChain)
            }
            if (r2 is GroupV2RosterResult.Accepted) { res = r2; promoted = true }
        }
        if (res !is GroupV2RosterResult.Accepted) {
            val reason = (res as GroupV2RosterResult.Rejected).reason
            onDiag("step rejected $reason")
            // Format 8: a roster this phone's chain cannot open (beyond the step bound, or no wrap its
            // chain opens) shows the shut-out state — composer off — until a roster opens again. Such a
            // roster can never be verified (its body opens only through that wrap), so the state is
            // held in RAM only and never written: a relay serving garbage cannot make it outlast the
            // session. Not while joining (the join walk passes the wraps of earlier holders of the
            // slot). Already past: installed before, no error.
            if (st.status == GroupV2Status.ACTIVE &&
                (reason == GroupV2RosterReject.CHAIN_TOO_FAR || reason == GroupV2RosterReject.WRAP_OPEN_FAILED)) {
                v3.shutOut = true
            }
            return Step.REJECTED
        }
        val acc = res.roster
        val chainNext = acc.chainNext?.copy()
        val before = st.members
        // The swap is made BEFORE the install (so the own key is not seen as a member who left and
        // one who joined) and committed WITH it: one putMeta, no state in between.
        val swap = if (promoted && p != null) OwnKeySwap(ctx, p) else null
        // Contract revision 8 (9.3): the admin's own-key roster, met from the relay before the PUT's
        // answer (a drain or a send got there first). It is this phone's own commit, and the
        // written-ahead copy goes in the SAME commit as the swap: it was sealed with the pending
        // key, and a record that holds the one without the other cannot be finished (review
        // 2026-12-04: such a record was refused at the next start, and the admin lost the group).
        val ownKeyRoster = swap != null && wasAdmin && st.pendingRoster?.purpose == GroupV2PendingRoster.PURPOSE_OWN_KEY
        val ok = try { applyAccepted(ctx, acc, st.ownSlot, alsoInto, ownCommit = ownKeyRoster, promotedFrom = swap?.oldPub) } finally { acc.wipe() }
        if (!ok) {
            chainNext?.wipe()
            swap?.undo()
            onDiag("step install refused held=${st.version} chains=${ctx.chains.currentVersion} v=${acc.version}")
            return Step.FAILED
        }
        swap?.settle()
        if (ownKeyRoster) st.pendingRoster = null
        // Format 8, the install commit: the own chain's next value, and — on an admin that sealed
        // this roster (its answer was lost) — the table stepped past it. All in the commit below.
        v3OwnInstalled(st, chainNext, promoted)
        if (wasAdmin && st.isAdmin) {
            if (!v3StepTable(ctx, st.version)) { onDiag("chain table refused the install"); evict(st.groupId); return Step.FAILED }
            v3Deadlines(st, before, freshAll = false)
        }
        v3RoleChange(ctx, wasAdmin, st.version, before)
        if (!commit(ctx, ep)) { onDiag("step commit failed"); return Step.FAILED }
        if (ownKeyRoster) { onDiag("own key renewed"); checkpoint("rekey.own") }
        else if (promoted) { onDiag("member key renewed"); checkpoint("rekey.promoted") }
        checkpoint("fetch.installed")
        syncRows(ctx.st)
        return Step.ACCEPTED
    }

    /** May blobs still be waiting in the own inbox? Peek > 0, an unknown peek, or a lease answer recently lost. */
    private fun blobsMayWait(ctx: Ctx): Boolean {
        // Key eviction: the relay's default lease plus margin (see LEASE_EVICT_GUARD_MS).
        if (now() < ctx.leaseUnknownUntil - LEASE_UNKNOWN_MS + LEASE_EVICT_GUARD_MS) return true
        val ib = ctx.st.inboxId ?: return false
        // A lease of ours (a screen drain not settled yet) hides its blobs from the peek below.
        if (leaseMayHide(ib, LEASE_EVICT_GUARD_MS)) return true
        val rc = ctx.st.readCap ?: return false
        return when (val r = api.peek(ib, rc)) {
            is RelayGroupResult.Ok -> r.value != 0
            RelayGroupResult.Rejected -> false   // no inbox, nothing can wait
            else -> true
        }
    }

    private fun markUnverifiable(ctx: Ctx, ep: Long): Fetch {
        platformLogWarn(TAG, "newest roster does not verify — group needs a new invite")
        ctx.st.status = GroupV2Status.NEEDS_INVITE
        commit(ctx, ep)
        syncRows(ctx.st)
        return Fetch.UNVERIFIABLE
    }

    /**
     * Contract 5.2: advance ONE VERSION AT A TIME from the held version towards [target] (null =
     * the relay's current version), installing every intermediate roster so queued blobs of every
     * version in between open. Each accepted step is its own commit, so a kill resumes from the
     * last committed version. Runs under the group lock.
     *
     * [guardQueued]: a state-driven advance (refresh, a 409) that would push a held version out of
     * the kept window (current + [GroupV2ChainState.MAX_PREVIOUS_VERSIONS]) would erase keys whose
     * queued blobs may not be read yet, so it is DEFERRED while the own inbox holds blobs (peek > 0
     * or unknown); a drain then advances blob by blob. The caller should drain and try again.
     */
    private fun advance(ctx: Ctx, ep: Long, target: Int?, alsoInto: GroupV2ChainState?, guardQueued: Boolean, forceMember: Boolean = false): Fetch {
        if (ctx.st.status == GroupV2Status.JOINING) return joinWalk(ctx, ep, alsoInto)
        var accepted = false
        var skipped = false
        var checkedQueue = false
        fun done(f: Fetch, why: String): Fetch {
            onDiag("advance $why")
            if (ctx.st.adminCapNew != null && !ctx.dead) finishRotation(ctx, ep)
            return if (accepted && (f == Fetch.STALE || f == Fetch.RETRY)) Fetch.ACCEPTED else f
        }
        for (i in 0 until MAX_ADVANCE_STEPS) {
            if (!alive(ep) || ctx.dead) return done(Fetch.RETRY, "dead")
            val st = ctx.st
            if (st.status != GroupV2Status.ACTIVE) return done(Fetch.UNVERIFIABLE, "inactive")
            val h = st.version
            if (target != null && h >= target) return done(Fetch.STALE, "reached")
            val auth = readAuth(st, forceMember)
            // Always ask for h + 1: the relay serves the lowest version >= h + 1 it holds; a higher
            // served version means the ones in between are gone or never existed (a skipping commit).
            val rr = when (val r = retrying { api.getRoster(st.groupId, auth, h + 1) }) {
                is RelayGroupResult.Ok -> r.value
                RelayGroupResult.Rejected -> return done(if (accepted) Fetch.ACCEPTED else Fetch.GONE, "rejected")
                else -> return done(Fetch.RETRY, "transport")
            }
            if (rr.current < h) {
                // The relay is behind this phone (section 4): never followed.
                if (!st.isAdmin && !st.relayBehind) { st.relayBehind = true; commit(ctx, ep) }
                return done(Fetch.BEHIND, "behind")
            }
            if (rr.current > ctx.relayCurrentSeen) ctx.relayCurrentSeen = rr.current
            // Codex review a205c5d (P1): a target the relay has never reached (a forged blob's version)
            // cannot be met. Installing up to the relay's version for it would only push kept versions,
            // whose blobs may wait right behind it, out of the window.
            if (target != null && rr.current < target) return done(Fetch.STALE, "target above relay")
            val blob = rr.roster ?: return done(Fetch.STALE, "nothing newer")
            val t = minOf(target ?: rr.current, rr.current)
            // Would this advance evict a held version (window full)? Then not while blobs wait.
            val evicts = ctx.chains.heldVersions().size + 1 > GroupV2ChainState.MAX_PREVIOUS_VERSIONS + 1 && t > h
            if (guardQueued && !checkedQueue && evicts) {
                checkedQueue = true
                if (blobsMayWait(ctx)) return done(Fetch.DEFERRED, "deferred")
            }
            when (acceptStep(ctx, ep, blob, alsoInto)) {
                Step.ACCEPTED -> { accepted = true; continue }
                Step.FAILED -> return done(Fetch.RETRY, "step failed")
                Step.REJECTED -> {
                    // Skipped once: try the newest roster directly. Only a rejected newest roster is fatal.
                    if (skipped) return done(markUnverifiable(ctx, ep), "newest rejected")
                    skipped = true
                    val newest = when (val r = retrying { api.getRoster(st.groupId, auth, null) }) {
                        is RelayGroupResult.Ok -> r.value
                        RelayGroupResult.Rejected -> return done(Fetch.GONE, "rejected")
                        else -> return done(Fetch.RETRY, "transport")
                    }
                    if (newest.current >= ctx.st.version && newest.current > ctx.relayCurrentSeen) ctx.relayCurrentSeen = newest.current
                    val nb = newest.roster ?: return done(Fetch.RETRY, "no newest")
                    if (newest.version <= ctx.st.version) return done(Fetch.STALE, "newest not newer")
                    when (acceptStep(ctx, ep, nb, alsoInto)) {
                        Step.ACCEPTED -> { accepted = true; continue }
                        Step.FAILED -> return done(Fetch.RETRY, "step failed")
                        Step.REJECTED -> return done(markUnverifiable(ctx, ep), "newest rejected")
                    }
                }
            }
        }
        return done(Fetch.RETRY, "too many steps")
    }

    /**
     * 5.2 (amended), a joining member (held 0): ask for version 1; when the served version v cannot
     * be accepted (no wrap for it, or the wrap of an earlier holder of its slot) ask for v + 1, until
     * the roster is empty (not added yet). The first accepted one is installed, then it advances.
     */
    private fun joinWalk(ctx: Ctx, ep: Long, alsoInto: GroupV2ChainState?): Fetch {
        val st = ctx.st
        val auth = memberAuth(st)
        var n = 1
        for (i in 0 until MAX_ADVANCE_STEPS) {
            if (!alive(ep) || ctx.dead) return Fetch.RETRY
            val rr = when (val r = retrying { api.getRoster(st.groupId, auth, n) }) {
                is RelayGroupResult.Ok -> r.value
                RelayGroupResult.Rejected -> return Fetch.GONE
                else -> return Fetch.RETRY
            }
            val blob = rr.roster ?: return Fetch.STALE   // not added yet
            when (acceptStep(ctx, ep, blob, alsoInto)) {
                Step.REJECTED -> { if (rr.version >= GroupV2Wire.MAX_VERSION) return Fetch.STALE; n = rr.version + 1 }
                Step.FAILED -> return Fetch.RETRY
                Step.ACCEPTED -> {
                    advance(ctx, ep, null, alsoInto, guardQueued = alsoInto == null)
                    return Fetch.ACCEPTED
                }
            }
        }
        return Fetch.RETRY
    }

    /** The old call shape: advance to the relay's newest version. */
    private fun fetchAndAccept(ctx: Ctx, ep: Long, alsoInto: GroupV2ChainState?, forceMember: Boolean = false): Fetch =
        advance(ctx, ep, null, alsoInto, guardQueued = alsoInto == null, forceMember = forceMember)

    /** The admin capability, after finishing a pending rotation (2.10 before any other admin call). Null = not usable now. */
    private fun usableAdminCap(ctx: Ctx, ep: Long): String? {
        val st = ctx.st
        if (st.adminCapNew != null && !finishRotation(ctx, ep)) return null
        return st.adminCap
    }

    private fun finishRotation(ctx: Ctx, ep: Long): Boolean {
        val st = ctx.st
        val old = st.adminCap ?: return false
        val new = st.adminCapNew ?: return true
        val r = retrying { api.rotateAdminCapability(st.groupId, old, new) }
        checkpoint("rotate.put")
        val adopted = when (r) {
            is RelayGroupResult.Ok -> true
            RelayGroupResult.Rejected -> {
                // The rotation may have landed with its answer lost: the new value then works.
                api.getState(st.groupId, GroupAuth.Admin(new)) is RelayGroupResult.Ok
            }
            else -> false
        }
        if (!adopted) return false
        // 5.3: keep the value this phone was handed (the first rotation's old value) next to the new one.
        if (st.adminCapKept == null) st.adminCapKept = old
        st.adminCap = new
        st.adminCapNew = null
        return commit(ctx, ep)
    }

    /**
     * 5.3: the generic 404 to the current admin capability. If the kept (handed) value is accepted
     * the relay rolled back past the rotation: rotate again to the SAME new value before any other
     * admin call. Tried once per 404. True when the admin capability works again.
     */
    private fun recoverWithKept(ctx: Ctx, ep: Long): Boolean {
        val st = ctx.st
        val kept = st.adminCapKept ?: return false
        val cur = st.adminCap ?: return false
        if (st.adminCapNew != null || kept == cur) return false
        if (retrying { api.getState(st.groupId, GroupAuth.Admin(kept)) } !is RelayGroupResult.Ok) return false
        st.adminCap = kept
        st.adminCapNew = cur
        if (!commit(ctx, ep)) return false
        checkpoint("rotate.recover")
        return finishRotation(ctx, ep)
    }

    /** Finishes the write-ahead admin steps (rotation, pending roster) before any other admin action. */
    private fun settleLocked(ctx: Ctx, ep: Long) {
        val st = ctx.st
        if (st.adminCapNew != null) finishRotation(ctx, ep)
        if (st.pendingRoster != null) {
            val r = finishPendingRoster(ctx, ep)
            if (r == Commit.SLOT_GONE) adminRefreshLocked(ctx, ep)
        }
    }

    // ================================================================ gone / heal

    private enum class Gone { NOT_GONE, GONE, HEAL, UNKNOWN }

    /**
     * A generic 404 on a member call is checked before anything is decided (positive evidence
     * only): the state read must be refused too. Then the own inbox tells a lost inbox
     * (needs a new invite) from a removal. An admin whose member slot is gone but whose admin
     * capability still works heals itself instead.
     *
     * The verdict is a STATUS, not an act (review S-H1): a relay that answers 404 on its group
     * routes for a while (rolled back, or started without its group store) gives exactly the
     * same answers as a real removal. So nothing irreversible happens here: the written-ahead
     * roster, the delivery inbox and every key stay, and [recheckGoneLocked] returns
     * the group to ACTIVE once the relay lists this member again.
     */
    private fun checkGone(ctx: Ctx, ep: Long): Gone {
        val st = ctx.st
        when (retrying { api.getState(st.groupId, memberAuth(st)) }) {
            is RelayGroupResult.Ok -> return Gone.NOT_GONE
            RelayGroupResult.Rejected -> Unit
            else -> return Gone.UNKNOWN
        }
        val cap = st.adminCap?.takeIf { st.adminCapNew == null }
        if (cap != null) {
            when (retrying { api.getState(st.groupId, GroupAuth.Admin(cap)) }) {
                is RelayGroupResult.Ok -> return Gone.HEAL
                RelayGroupResult.Rejected -> Unit
                else -> return Gone.UNKNOWN
            }
        }
        val inbox = st.inboxId
        val rc = st.readCap
        val verdict = if (inbox == null || rc == null) GroupV2Status.NEEDS_INVITE else when (retrying { api.peek(inbox, rc) }) {
            RelayGroupResult.Rejected -> GroupV2Status.NEEDS_INVITE
            is RelayGroupResult.Ok -> GroupV2Status.REMOVED
            else -> return Gone.UNKNOWN
        }
        st.status = verdict
        commit(ctx, ep)
        syncRows(st)
        return Gone.GONE
    }

    /**
     * Review S-H1. A REMOVED / NEEDS_INVITE status is re-checked, because the 404 it came from
     * may have been a relay that did not know its groups for a while. The rule:
     *  * a group with a roster (version > 0) and its delivery inbox returns to ACTIVE as soon as
     *    a state read with this phone's slot and member capability is answered (the relay knows
     *    the group and still lists this member); a refused read changes nothing;
     *  * a joiner that never got a roster (version 0) repeats its join (repeat-safe, the token is
     *    client-chosen) while the reservation can still exist (7 days from the accept); after
     *    that its minted inbox is deleted ([deleteOrphanJoinInbox]).
     * One relay call per group. The screen's [refresh] re-checks every time (the user is looking);
     * the background sweep backs off per group (1 min doubling to 1 h, RAM).
     */
    private fun recheckGoneLocked(ctx: Ctx, ep: Long, fromSweep: Boolean) {
        val st = ctx.st
        if (st.status != GroupV2Status.REMOVED && st.status != GroupV2Status.NEEDS_INVITE) return
        val gid = st.groupId
        val t = now()
        if (fromSweep) {
            val due = mapLock.withLock { recheckAt[gid] }
            if (due != null && t < due.first) return
        }
        val back = if (st.version == 0) {
            if (st.joinToken == null || t - st.createdAt !in 0L until RESERVATION_MS) { deleteOrphanJoinInbox(ctx, ep); false }
            else {
                st.status = GroupV2Status.JOINING
                st.joinStage = GroupV2State.JOIN_NONE
                if (!commit(ctx, ep)) return
                continueJoin(ctx, ep)
                !ctx.dead && ctx.st.status == GroupV2Status.JOINING
            }
        } else {
            val ib = st.inboxId
            val rc = st.readCap
            if (ib == null || rc == null) false
            else when (val r = retrying { api.getState(gid, memberAuth(st)) }) {
                is RelayGroupResult.Ok -> if (st.ownSlot in r.value.active || st.ownSlot in r.value.joined) {
                    st.status = GroupV2Status.ACTIVE
                    if (commit(ctx, ep)) { syncRows(st); onDiag("gone status cleared"); true } else false
                } else false
                else -> false
            }
        }
        mapLock.withLock {
            if (back) recheckAt.remove(gid)
            else {
                val next = ((recheckAt[gid]?.second ?: 0L) * 2).coerceIn(RECHECK_MIN_MS, RECHECK_MAX_MS)
                recheckAt[gid] = (t + next) to next
            }
        }
    }

    /** Admin self-heal after its own delivery inbox was lost: mint, reserve, join, commit a roster with the new own slot. */
    private fun healLocked(ctx: Ctx, ep: Long): Commit {
        val st = ctx.st
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return Commit.FAILED
        if (st.pendingRoster?.purpose == GroupV2PendingRoster.PURPOSE_HEAL) return finishPendingRoster(ctx, ep)
        if (st.pendingRoster != null) {
            val r = finishPendingRoster(ctx, ep)
            if (r == Commit.RETRY || r == Commit.FAILED) return r
        }
        val h = st.heal ?: GroupV2Heal(GroupV2Heal.STAGE_CHOSEN, newCap(), newCap(), null, null, -1).also {
            st.heal = it
            if (!commit(ctx, ep)) return Commit.FAILED
            checkpoint("heal.chosen")
        }
        if (h.stage == GroupV2Heal.STAGE_CHOSEN) {
            val m = host.mintDeliveryInbox() ?: return Commit.RETRY
            if (!isValidInboxId(m.inboxId) || !GroupV2Wire.isCapability(m.readCap)) return Commit.RETRY
            h.inboxId = m.inboxId; h.readCap = m.readCap; h.stage = GroupV2Heal.STAGE_MINTED
            if (!commit(ctx, ep)) return Commit.FAILED
            checkpoint("heal.minted")
        }
        val cap = usableAdminCap(ctx, ep) ?: return Commit.RETRY
        if (h.stage == GroupV2Heal.STAGE_MINTED) {
            when (val r = retrying { api.reserveSlot(st.groupId, cap, h.joinToken) }) {
                is RelayGroupResult.Ok -> {
                    h.slot = r.value.slot; h.stage = GroupV2Heal.STAGE_RESERVED
                    if (!commit(ctx, ep)) return Commit.FAILED
                    checkpoint("heal.reserved")
                }
                else -> return Commit.RETRY
            }
        }
        when (val r = retrying { api.join(st.groupId, h.slot, h.joinToken, h.inboxId!!, h.readCap!!, h.memberCap) }) {
            is RelayGroupResult.Ok -> Unit
            RelayGroupResult.Rejected -> {
                // Reservation lapsed or the new inbox is gone: start the heal over.
                st.heal = null; commit(ctx, ep); return Commit.RETRY
            }
            else -> return Commit.RETRY
        }
        checkpoint("heal.joined")
        val rs = (retrying { api.getState(st.groupId, GroupAuth.Admin(cap)) } as? RelayGroupResult.Ok)?.value ?: return Commit.RETRY
        val present = (rs.active + rs.joined).toSet()
        val members = ArrayList<GroupV2Member>()
        for (m in st.members) {
            if (m.pub.contentEquals(st.ownPub) || isRemoving(st, m.pub)) continue
            if (m.slot in present && m.slot != h.slot) members.add(m) else addLost(st, m)
        }
        members.add(GroupV2Member(h.slot, st.ownPub))
        return commitRoster(ctx, ep, members, h.slot, null, st.handoffs, GroupV2PendingRoster.PURPOSE_HEAL, h.slot, rs.version + 1, mayDefer = false)
    }

    private fun addLost(st: GroupV2State, m: GroupV2Member) {
        if (st.lost.any { it.pub.contentEquals(m.pub) }) return
        if (st.lost.size >= GroupV2Store.MAX_LOST) st.lost.removeAt(0)
        st.lost.add(GroupV2Lost(m.pub.copyOf(), m.slot))
    }

    // ================================================================ refresh / admin duties

    /** State check, roster fetch and (admin) the duties: pending joins, stale re-roster, 7-day renewal, lapsed reservations, relay-behind heal. */
    fun refresh(groupId: String): GroupV2GroupStatus = refreshInternal(groupId, fromSweep = false)

    private fun refreshInternal(groupId: String, fromSweep: Boolean): GroupV2GroupStatus = withGroup(groupId, GroupV2GroupStatus(GroupV2StatusKind.UNKNOWN, 0, emptyList())) { ctx, ep ->
        recheckGoneLocked(ctx, ep, fromSweep)
        resumeGroupLocked(ctx, ep)
        val c = mapLock.withLock { cache[groupId] } ?: return@withGroup statusOf(null)
        if (c.st.status == GroupV2Status.ACTIVE) {
            if (c.st.isAdmin) adminRefreshLocked(c, ep) else memberRefreshLocked(c, ep)
        }
        mapLock.withLock { cache[groupId] }?.let { live ->
            // Contract revision 7: a retired own key is erased once its versions passed the kept
            // window, without waiting for the next unlock (pruneDeparted → pruneKeyState).
            if (!live.dead && live.st.retired.isNotEmpty()) {
                val pruned = live.chains.prune(now())
                if (pruneDeparted(live) || pruned) commit(live, ep)
            }
            v3LifeDueLocked(live, ep)
            tagDutiesLocked(live, ep)
        }
        statusOf(mapLock.withLock { cache[groupId] }?.st)
    }

    fun sweepAll() {
        resumeCreates()
        resumeLeaves()
        guard(Unit) { inviteLock.withLock { store.loadInvites(now()) } }
        consumeContactGain()
        val ids = store.groupIds()
        for (gid in ids) refreshInternal(gid, fromSweep = true)
        // Contract 6.3: at most one owed contact-gain tag re-send per sweep, spaced by the random gap.
        guard(Unit) { serveOwedTags() }
        // Contract 6.4: the admin's owed introductions, started outside every group lock.
        for (gid in ids) guard(Unit) { startDueIntroductions(gid) }
    }

    /** Finishes or rolls back every write-ahead step (creates, joins, rosters, rotations, heals, invites, leaves, dissolves) and settles the send marks (nothing is ever posted again). Idempotent. */
    fun resumePending() {
        resumeCreates()
        resumeLeaves()
        for (gid in store.groupIds()) withGroup(gid, Unit) { ctx, ep -> resumeGroupLocked(ctx, ep) }
    }

    private fun resumeGroupLocked(ctx: Ctx, ep: Long) {
        val st = ctx.st
        // Format 8: handed values no hand-off roster followed are erased after their life (every status).
        if (v3AgeHandedIn(st) && !commit(ctx, ep)) return
        when (st.status) {
            GroupV2Status.LEAVING -> { finishLeave(ctx, ep); return }
            GroupV2Status.DISSOLVING -> { finishDissolve(ctx, ep); return }
            GroupV2Status.JOINING -> { continueJoin(ctx, ep); return }
            GroupV2Status.NEEDS_INVITE -> { deleteOrphanJoinInbox(ctx, ep); return }
            GroupV2Status.REMOVED -> return
            GroupV2Status.ACTIVE -> Unit
        }
        if (st.heal != null && st.pendingRoster == null) healLocked(ctx, ep)
        if (!alive(ep)) return
        settleLocked(ctx, ep)
        if (st.isAdmin) processInvites(ctx, ep)
        settleSendMarks(ctx, ep)
    }

    private fun memberRefreshLocked(ctx: Ctx, ep: Long) {
        val st = ctx.st
        val rs = when (val r = retrying { api.getState(st.groupId, memberAuth(st)) }) {
            is RelayGroupResult.Ok -> r.value
            RelayGroupResult.Rejected -> {
                if (st.status == GroupV2Status.JOINING) {
                    // The join may have been rolled back with the relay: try it again (repeat-safe).
                    st.joinStage = GroupV2State.JOIN_NONE
                    if (commit(ctx, ep)) continueJoin(ctx, ep)
                    return
                }
                checkGone(ctx, ep); return
            }
            else -> return
        }
        if (st.status == GroupV2Status.JOINING) {
            if (st.ownSlot in rs.active || rs.version > 0) fetchAndAccept(ctx, ep, null)
            // S-H2: joined at the relay but in no roster yet — the admin may never have had the
            // g2join. Announce again on the back-off (the admin takes a repeat idempotently).
            val c = ctx.st
            if (!ctx.dead && c.status == GroupV2Status.JOINING && c.joinStage == GroupV2State.JOIN_ANNOUNCED &&
                c.ownSlot in rs.joined && repeatDue(c.createdAt, c.lastAnnounceAt)) announceJoin(ctx, ep)
            return
        }
        var changed = false
        when {
            rs.version < st.version -> if (!st.relayBehind) { st.relayBehind = true; changed = true }
            rs.version > st.version -> {
                advance(ctx, ep, rs.version, null, guardQueued = true)
                if (ctx.st.isAdmin) { adminRefreshLocked(ctx, ep); return }
            }
            else -> if (st.relayBehind) { st.relayBehind = false; changed = true }
        }
        val nr = ctx.st.members.count { it.slot != ctx.st.ownSlot && it.slot !in rs.active }
        if (nr != ctx.st.notReceiving) { ctx.st.notReceiving = nr; changed = true }
        if (changed) commit(ctx, ep)
    }

    /**
     * [keyNow]: the key-renewal button — received next keys go into a roster now, without the
     * automatic path's hourly / 48-hour limit (contract revision 7).
     */
    private fun adminRefreshLocked(ctx: Ctx, ep: Long, keyNow: Boolean = false) {
        for (round in 0 until RECONCILE_ROUNDS) {
            if (!alive(ep)) return
            val st = ctx.st
            if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) { if (st.status == GroupV2Status.ACTIVE) memberRefreshLocked(ctx, ep); return }
            settleLocked(ctx, ep)
            if (ctx.st.pendingRoster != null) return
            // Format 8 (13.6): an open hand-off is driven (re-sent on the back-off, lapsed after
            // 7 days, its roster sealed once acknowledged); nothing else changes the membership.
            if (ctx.st.v3?.handoff != null) { v3HandoffDutiesLocked(ctx, ep); return }
            // Format 8: members whose absence deadline passed are removed (removal intents, then the roster below).
            if (!v3AbsenceLocked(ctx, ep)) return
            // Contract revision 8 (9.3): the admin's own next key is made and announced BEFORE the
            // relay's state is read (the announcement is a post, which may itself advance the roster).
            if (!settleOwnKeyClock(ctx, ep)) return
            if (ownKeyDue(st, keyNow)) {
                prepareOwnKeyLocked(ctx, ep)
                if (ctx.dead || !alive(ep)) return
                if (!ctx.st.isAdmin || ctx.st.status != GroupV2Status.ACTIVE || ctx.st.pendingRoster != null) continue
            }
            val cap = usableAdminCap(ctx, ep) ?: return
            val rs = when (val r = retrying { api.getState(st.groupId, GroupAuth.Admin(cap)) }) {
                is RelayGroupResult.Ok -> r.value
                RelayGroupResult.Rejected -> {
                    if (recoverWithKept(ctx, ep)) continue
                    when (checkGone(ctx, ep)) {
                        Gone.NOT_GONE -> fetchAndAccept(ctx, ep, null, forceMember = true)
                        Gone.HEAL -> healLocked(ctx, ep)
                        else -> Unit
                    }
                    return
                }
                else -> return
            }
            if (rs.version > st.version) {
                // Someone else committed (this phone handed off, or a successor): follow the relay's roster.
                if (advance(ctx, ep, rs.version, null, guardQueued = true) == Fetch.DEFERRED) return
                if (!ctx.st.isAdmin) return
                continue
            }
            val present = (rs.active + rs.joined).toSet()
            if (st.ownSlot !in present && st.version > 0) {
                val h = healLocked(ctx, ep)
                if (h == Commit.COMMITTED) continue
                return
            }
            // Lapsed / lost reservations of open invites.
            var changed = false
            for (inv in st.invites.toList()) {
                if (inv.slot < 0 || inv.stage == GroupV2InviteRec.STAGE_WITHDRAWING) continue
                val known = inv.slot in present || inv.slot in rs.reserved
                if (!known) {
                    st.invites.remove(inv)
                    v3Forget(st, inv.pub)
                    val p = inv.pub
                    if (p != null) addLost(st, GroupV2Member(inv.slot, p))
                    changed = true
                }
            }
            if (changed && !commit(ctx, ep)) return
            val behind = rs.version < st.version
            // A slot one of our invites now holds was freed and reused by the relay: the member we
            // still list there is gone (it left, or its inbox was lost) even though the slot is "present".
            val reused = st.invites.filter { it.slot >= 0 }.map { it.slot }.toSet()
            val keep = ArrayList<GroupV2Member>()
            var dropped = false
            var removing = false
            for (m in st.members) {
                if (m.slot != st.ownSlot && isRemoving(st, m.pub)) {
                    // S-M3: a removal the admin was told about; never re-listed.
                    dropped = true
                    removing = true
                } else if (m.slot == st.ownSlot || (m.slot in present && m.slot !in reused)) keep.add(m) else {
                    dropped = true
                    if (behind) addLost(st, m)
                    // The link stays while the member is departed / lost (it is still named, 6.2); pruned after.
                }
            }
            if (keep.none { it.pub.contentEquals(st.ownPub) }) keep.add(GroupV2Member(st.ownSlot, st.ownPub.copyOf()))
            val adds = st.invites.filter { it.stage == GroupV2InviteRec.STAGE_REPORTED && it.slot in present && keep.none { k -> k.slot == it.slot } }
            for (a in adds) keep.add(GroupV2Member(a.slot, a.pub!!.copyOf()))
            val renewal = st.version > 0 && now() - st.lastRosterAt >= RENEW_MS
            // Contract revision 7: received next keys replace their members' keys (never a member
            // being removed, never the admin's own).
            val keyed = applyKeySubs(ctx, keep, immediate = keyNow)
            // Contract revision 8 (9.3): the admin's own next key, once announced, replaces its key
            // in this roster — sealed WITH that key, and vouched for by the key it replaces through
            // a hand-off record to the same slot.
            val own = st.pending?.takeIf { it.announcedAt != 0L && ownKeyDue(st, keyNow) }
            val version = maxOf(st.version + 1, rs.version + 1)
            var members: List<GroupV2Member> = keep
            var handoffs = st.handoffs
            var purpose = GroupV2PendingRoster.PURPOSE_CHANGE
            var author: GroupV2NextKey? = null
            if (own != null && keep.none { it.pub.contentEquals(own.pub) }) {
                val list = keep.map { if (it.slot == st.ownSlot) GroupV2Member(it.slot, own.pub.copyOf()) else it }
                val chain = GroupV2Crypto.createHandoffRecord(ctx.gidBytes, version, st.ownPriv, st.ownPub, st.ownSlot, st.ownSlot, own.pub, list.sortedBy { it.slot })
                    ?.let { GroupV2Crypto.appendHandoff(st.handoffs, it) }
                if (chain != null) { members = list; handoffs = chain; purpose = GroupV2PendingRoster.PURPOSE_OWN_KEY; author = own }
            }
            // The own key counts only when it IS applied: a roster committed for a change that was not
            // made would be committed again at every turn of this loop.
            val need = st.version == 0 || dropped || adds.isNotEmpty() || behind || rs.stale || renewal || keyed || author != null
            if (need) {
                // A roster that carries out a removal intent is not deferred, like removeMember itself (5.2).
                when (commitRoster(ctx, ep, members, st.ownSlot, null, handoffs, purpose, st.ownSlot, version, mayDefer = !removing, author = author)) {
                    Commit.COMMITTED, Commit.SLOT_GONE, Commit.CONFLICT_NEWER -> continue
                    else -> return
                }
            }
            // S-H2: an invite whose slot the relay still reports reserved (not joined) is unanswered;
            // its g2inv may have been lost — send it again on the back-off, until the reservation lapses.
            var resend = false
            for (inv in st.invites) {
                if (inv.stage == GroupV2InviteRec.STAGE_SENT && inv.slot in rs.reserved && repeatDue(inv.createdAt, inv.lastSentAt)) {
                    inv.stage = GroupV2InviteRec.STAGE_RESERVED
                    resend = true
                }
            }
            if (resend && !commit(ctx, ep)) return
            processInvites(ctx, ep)
            val nr = ctx.st.members.count { it.slot != ctx.st.ownSlot && it.slot !in rs.active }
            if (nr != ctx.st.notReceiving || ctx.st.relayBehind) { ctx.st.notReceiving = nr; ctx.st.relayBehind = false; commit(ctx, ep) }
            // Contract revision 7: key requests (stateless: new ones for members whose key is a week
            // old, the back-off re-sends, the lapses).
            if (!ctx.dead && alive(ep) && ctx.st.isAdmin && ctx.st.status == GroupV2Status.ACTIVE) {
                // Format 8 (13.6): after a first install as admin, and after a cancelled hand-off, every
                // other member's key is due: asked like the renewal button does (its one-day rest and the
                // roster limits apply). The mark goes once the requests are recorded.
                val due = ctx.st.v3?.renewDue == true
                val asked = askKeysLocked(ctx, ep, everyone = due)
                if (due && asked != null && !ctx.dead) { ctx.st.v3?.renewDue = false; commit(ctx, ep) }
            }
            return
        }
    }

    // ================================================================ membership changes (admin)

    /** S-M3: [pub] is a member whose removal this admin was told is done (or under way). */
    private fun isRemoving(st: GroupV2State, pub: ByteArray): Boolean = st.removals.any { it.contentEquals(pub) }

    /** The members every roster this admin builds carries: the held ones minus the removal intents (S-M3). */
    private fun rosterMembers(st: GroupV2State): List<GroupV2Member> = st.members.filter { !isRemoving(st, it.pub) }

    /**
     * Removes the member at [slot]. The decision is written ahead FIRST as a removal intent
     * (`removals`, review S-M3): from then on every roster this phone builds leaves the member
     * out — the resumed PUT, a roster rebuilt after a 409 or a refused PUT, the sweep's own
     * re-roster, a heal, a renewal — until a roster without it is installed. OK = committed now;
     * PENDING = the intent is durable and the sweep finishes it. A removal is never deferred
     * for unread blobs (contract 5.2; the loss case is listed in 5.4).
     */
    fun removeMember(groupId: String, slot: Int): GroupV2OpResult =
        withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep -> removeMemberLocked(ctx, ep) { st -> st.members.firstOrNull { it.slot == slot } } }

    /**
     * Review b6d61a4 (P1): removes the member the user selected, named by its member id
     * ([groupV2MemberId] of its key), resolved under the group's lock. A slot read before the lock
     * may hold a replacement by then; a member id cannot. NOT_FOUND when no member has that id now.
     */
    fun removeMemberById(groupId: String, memberId: String): GroupV2OpResult =
        withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep -> removeMemberLocked(ctx, ep) { st -> memberWithId(st, memberId) } }

    /** The one member whose [groupV2MemberId] is [memberId]; null when none (or, impossibly, two). */
    private fun memberWithId(st: GroupV2State, memberId: String): GroupV2Member? =
        st.members.filter { groupV2MemberId(it.pub) == memberId }.singleOrNull()

    private fun removeMemberLocked(ctx: Ctx, ep: Long, pick: (GroupV2State) -> GroupV2Member?): GroupV2OpResult {
        val st = ctx.st
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return GroupV2OpResult.NOT_ADMIN
        val target = pick(st) ?: return GroupV2OpResult.NOT_FOUND
        if (target.slot == st.ownSlot || target.pub.contentEquals(st.ownPub)) return GroupV2OpResult.BAD_INPUT
        // Format 8 (13.6): the membership is frozen while a hand-off is open.
        if (st.v3?.handoff != null) return GroupV2OpResult.RETRY_LATER
        if (!isRemoving(st, target.pub)) {
            if (st.removals.size >= GroupV2Store.MAX_REMOVALS) return GroupV2OpResult.RETRY_LATER
            st.removals.add(target.pub.copyOf())
            if (!commit(ctx, ep)) return GroupV2OpResult.RETRY_LATER
            checkpoint("remove.marked")
        }
        settleLocked(ctx, ep)
        var exclude = emptySet<Int>()
        for (round in 0 until RECONCILE_ROUNDS) {
            val c = ctx.st
            if (ctx.dead || !alive(ep)) return GroupV2OpResult.PENDING
            if (!c.isAdmin || c.status != GroupV2Status.ACTIVE) return GroupV2OpResult.FAILED
            if (c.members.none { it.pub.contentEquals(target.pub) }) return GroupV2OpResult.OK
            if (c.pendingRoster != null) return GroupV2OpResult.PENDING
            val members = rosterMembers(c).filter { it.slot !in exclude }
            when (commitRoster(ctx, ep, members, c.ownSlot, null, c.handoffs, GroupV2PendingRoster.PURPOSE_CHANGE, c.ownSlot, 0, mayDefer = false)) {
                Commit.COMMITTED -> return GroupV2OpResult.OK
                Commit.SLOT_GONE -> exclude = exclude + ctx.lastGoneSlot
                Commit.CONFLICT_NEWER -> Unit
                else -> return GroupV2OpResult.PENDING
            }
        }
        return GroupV2OpResult.PENDING
    }

    /** Admin: commit a fresh roster with the same members now (a new group secret; also what the 7-day renewal does). */
    fun renewNow(groupId: String): GroupV2OpResult = withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep ->
        val st = ctx.st
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return@withGroup GroupV2OpResult.NOT_ADMIN
        settleLocked(ctx, ep)
        if (ctx.st.pendingRoster != null) return@withGroup GroupV2OpResult.RETRY_LATER
        when (commitRoster(ctx, ep, rosterMembers(st), st.ownSlot, null, st.handoffs, GroupV2PendingRoster.PURPOSE_CHANGE, st.ownSlot, 0)) {
            Commit.COMMITTED -> GroupV2OpResult.OK
            Commit.RETRY -> if (ctx.st.pendingRoster != null) GroupV2OpResult.PENDING else GroupV2OpResult.RETRY_LATER
            Commit.SLOT_GONE, Commit.CONFLICT_NEWER -> { adminRefreshLocked(ctx, ep); GroupV2OpResult.RETRY_LATER }
            Commit.DEFERRED -> GroupV2OpResult.DRAIN_FIRST
            Commit.FAILED -> GroupV2OpResult.FAILED
        }
    }

    /**
     * Hand the admin role to [toSlot] (3.1, 4.5). A hand-off cannot carry an open invite (contract
     * 3.1 note: the invitee could not follow it), so — review S-M6, an invitee on an old app never
     * answers — the hand-off first WITHDRAWS every unanswered invite (no g2join yet) and lets the
     * admin's refresh take the answered ones (g2join in, slot joined) into a roster. INVITE_OPEN
     * now only means that could not be finished yet (no answer from the relay); try again.
     */
    fun transferAdmin(groupId: String, toSlot: Int): GroupV2OpResult =
        withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep -> transferAdminLocked(ctx, ep) { st -> st.members.firstOrNull { it.slot == toSlot } } }

    /** Review b6d61a4 (P1): [transferAdmin] to the member the user selected, by member id (see [removeMemberById]). */
    fun transferAdminById(groupId: String, memberId: String): GroupV2OpResult =
        withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep -> transferAdminLocked(ctx, ep) { st -> memberWithId(st, memberId) } }

    /**
     * The target is resolved ONCE, under the lock, to its member key; the hand-off is sealed to the
     * slot that key holds at the end (the refreshes below may reuse a departed member's slot for
     * someone else, review b6d61a4 P1). NOT_FOUND when that key is no longer a member.
     */
    private fun transferAdminLocked(ctx: Ctx, ep: Long, pick: (GroupV2State) -> GroupV2Member?): GroupV2OpResult {
        val st = ctx.st
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return GroupV2OpResult.NOT_ADMIN
        val target = pick(st) ?: return GroupV2OpResult.NOT_FOUND
        if (target.slot == st.ownSlot || target.pub.contentEquals(st.ownPub)) return GroupV2OpResult.BAD_INPUT
        val targetPub = target.pub.copyOf()
        if (st.invites.isNotEmpty()) {
            var marked = false
            for (inv in st.invites.toList()) if (inv.stage < GroupV2InviteRec.STAGE_REPORTED) { markWithdrawn(st, inv); marked = true }
            if (marked && !commit(ctx, ep)) return GroupV2OpResult.RETRY_LATER
            settleLocked(ctx, ep)
            processInvites(ctx, ep)
            if (ctx.st.invites.any { it.stage == GroupV2InviteRec.STAGE_REPORTED }) adminRefreshLocked(ctx, ep)
            if (ctx.st.invites.isNotEmpty()) return GroupV2OpResult.INVITE_OPEN
            if (!ctx.st.isAdmin || ctx.st.status != GroupV2Status.ACTIVE) return GroupV2OpResult.NOT_ADMIN
        }
        settleLocked(ctx, ep)
        // S-M3: a removal still under way is finished first (the hand-off roster must not
        // re-list the member, and the successor would not know of the intent).
        if (ctx.st.removals.isNotEmpty()) {
            adminRefreshLocked(ctx, ep)
            if (ctx.st.removals.isNotEmpty()) return GroupV2OpResult.RETRY_LATER
            if (!ctx.st.isAdmin || ctx.st.status != GroupV2Status.ACTIVE) return GroupV2OpResult.NOT_ADMIN
        }
        if (ctx.st.pendingRoster != null) return GroupV2OpResult.RETRY_LATER
        return v3StartHandoffLocked(ctx, ep, targetPub)
    }

    // ================================================================ format-8 hand-off (13.6)

    /**
     * Outgoing admin, step 1: freezes the membership with a hand-off record (successor, a fresh
     * nonce, index = installed version + 1), committed BEFORE the values go out; step 2 sends them.
     * PENDING until the successor's acknowledgement seals the hand-off roster. A hand-off already
     * open to the same member is driven on; to another member it must be cancelled first.
     */
    private fun v3StartHandoffLocked(ctx: Ctx, ep: Long, targetPub: ByteArray): GroupV2OpResult {
        val st = ctx.st
        val v3 = st.v3 ?: return GroupV2OpResult.FAILED
        if (v3.table == null) return GroupV2OpResult.FAILED
        val to = st.members.firstOrNull { it.pub.contentEquals(targetPub) } ?: return GroupV2OpResult.NOT_FOUND
        val open = v3.handoff
        if (open != null && !open.toPub.contentEquals(to.pub)) return GroupV2OpResult.RETRY_LATER
        // The values go over the pairwise channel: the successor must be a contact of this phone.
        if (contactFor(st, to.pub) == null) return GroupV2OpResult.FAILED
        if (open == null) {
            v3.handoff = GroupV3Handoff(to.pub.copyOf(), secureRandom(GroupV3HandoffValues.NONCE_BYTES), st.version + 1L, now(), 0L, false)
            if (!commit(ctx, ep)) return GroupV2OpResult.RETRY_LATER
            checkpoint("handoff.frozen")
        }
        v3HandoffDutiesLocked(ctx, ep, sendNow = open == null)
        return when {
            ctx.dead -> GroupV2OpResult.RETRY_LATER
            !ctx.st.isAdmin -> GroupV2OpResult.OK
            ctx.st.v3?.handoff == null -> GroupV2OpResult.FAILED
            else -> GroupV2OpResult.PENDING
        }
    }

    /** Outgoing admin: the values of the open hand-off (recomputed from the table: frozen, so always the same bytes). */
    private fun v3HandoffValues(ctx: Ctx): GroupV3HandoffValues? {
        val st = ctx.st
        val v3 = st.v3 ?: return null
        val ho = v3.handoff ?: return null
        val t = v3.table ?: return null
        val pubs = st.members.filter { !it.pub.contentEquals(ho.toPub) && t.holds(it.pub) }.map { it.pub }
        return t.handoffValues(ctx.gidBytes, ho.nonce, ho.index, pubs)
    }

    /**
     * Outgoing admin, the open hand-off: lapses (cancelled) after [HANDOFF_LIFE_MS] without an
     * acknowledgement or when the successor is no longer a member; the values are sent again on the
     * back-off ([sendNow]: at once); once acknowledged, the hand-off roster is sealed (written ahead
     * in the same commit as the acknowledgement) and PUT.
     */
    private fun v3HandoffDutiesLocked(ctx: Ctx, ep: Long, sendNow: Boolean = false) {
        val st = ctx.st
        val v3 = st.v3 ?: return
        val ho = v3.handoff ?: return
        if (v3HandoffLapseLocked(ctx, ep)) return
        val t = now()
        if (ho.acked) { v3SealHandoffLocked(ctx, ep); return }
        if (!sendNow && ho.lastSentAt != 0L && !repeatDue(ho.startedAt, ho.lastSentAt)) return
        val contact = contactFor(st, ho.toPub) ?: return
        val hv = v3HandoffValues(ctx) ?: run { onDiag("hand-off values not made"); return }
        val body = try { "{\"v\":\"3\",\"hv\":\"${hv.encodeField()}\"}" } finally { hv.wipe() }
        val sent = try { host.sendControl(contact, st.groupId, KIND_HANDOFF_VALUES, body) } catch (_: Exception) { false }
        checkpoint("handoff.sent")
        if (!sent) { onDiag("hand-off values not sent"); return }
        ho.lastSentAt = t
        commit(ctx, ep)
    }

    /**
     * Outgoing admin: the open hand-off ends when it lapsed — [HANDOFF_LIFE_MS] after it started,
     * ACKNOWLEDGED OR NOT, so a hand-off roster can never land after the successor's handed values
     * ran out ([HANDED_IN_LIFE_MS]) — together with its written-ahead roster, which is then never PUT;
     * or when the successor is no longer a member. A start ahead of the clock is lowered to now first,
     * so the 7 days run from when it was first seen. True when the caller must stop (the hand-off
     * ended here, or a write failed).
     */
    private fun v3HandoffLapseLocked(ctx: Ctx, ep: Long): Boolean {
        val st = ctx.st
        val ho = st.v3?.handoff ?: return false
        val t = now()
        if (ho.startedAt > t || ho.lastSentAt > t) {
            if (ho.startedAt > t) ho.startedAt = t
            if (ho.lastSentAt > t) ho.lastSentAt = t
            if (!commit(ctx, ep)) return true
        }
        val successor = st.members.firstOrNull { it.pub.contentEquals(ho.toPub) }
        if (successor != null && t - ho.startedAt < HANDOFF_LIFE_MS) return false
        if (successor == null) v3CancelHandoffLocked(ctx, ep, "hand-off cancelled, successor gone")
        else v3CancelHandoffLocked(ctx, ep, "hand-off lapsed", dropRoster = true)
        return true
    }

    /**
     * Ends the open hand-off without a roster; every other member's key is then due for renewal (13.6).
     * A written-ahead hand-off roster keeps it open (it goes through), unless [dropRoster] (the
     * hand-off lapsed): then that roster is dropped in the same commit.
     */
    private fun v3CancelHandoffLocked(ctx: Ctx, ep: Long, why: String, dropRoster: Boolean = false): Boolean {
        val v3 = ctx.st.v3 ?: return false
        if (v3.handoff == null) return false
        if (ctx.st.pendingRoster?.purpose == GroupV2PendingRoster.PURPOSE_HANDOFF) {
            if (!dropRoster) return false
            ctx.st.pendingRoster = null
        }
        v3.handoff = null
        v3.renewDue = true
        if (!commit(ctx, ep)) return false
        onDiag(why)
        checkpoint("handoff.cancelled")
        return true
    }

    /** Outgoing admin: the acknowledged hand-off's roster (admin capability and hand-off record to the successor). */
    private fun v3SealHandoffLocked(ctx: Ctx, ep: Long) {
        val st = ctx.st
        val ho = st.v3?.handoff ?: return
        if (!ho.acked) return
        if (v3HandoffLapseLocked(ctx, ep)) return
        if (st.pendingRoster != null) { settleLocked(ctx, ep); return }
        val cap = usableAdminCap(ctx, ep) ?: return
        val to = st.members.firstOrNull { it.pub.contentEquals(ho.toPub) } ?: return
        val version = v3SealVersion(ctx, null) ?: return
        val rec = GroupV2Crypto.createHandoffRecord(ctx.gidBytes, version, st.ownPriv, st.ownPub, st.ownSlot, to.slot, to.pub, st.members) ?: return
        val chain = GroupV2Crypto.appendHandoff(st.handoffs, rec) ?: return
        commitRoster(ctx, ep, st.members, to.slot, cap, chain, GroupV2PendingRoster.PURPOSE_HANDOFF, st.ownSlot, version)
    }

    /**
     * Admin: cancels an open format-8 hand-off (the user, or nothing came back). OK = cancelled;
     * ALREADY = none open; RETRY_LATER = its roster is already written ahead (it goes through).
     */
    fun cancelAdminHandoff(groupId: String): GroupV2OpResult = withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep ->
        val st = ctx.st
        if (!st.isAdmin) return@withGroup GroupV2OpResult.NOT_ADMIN
        if (st.v3?.handoff == null) return@withGroup GroupV2OpResult.ALREADY
        if (v3CancelHandoffLocked(ctx, ep, "hand-off cancelled")) GroupV2OpResult.OK else GroupV2OpResult.RETRY_LATER
    }

    /**
     * Successor (13.6 step 3): the admin's hand-off values, taken only from the contact linked to
     * the pinned admin key, for current members other than this phone. Stored with their nonce (a
     * new nonce replaces the old values) and acknowledged — every copy, so a lost acknowledgement
     * is answered by the next copy.
     */
    private fun onHandoffValues(contactId: String, groupId: String, f: Map<String, String>) {
        val hv = f["hv"]?.let { GroupV3HandoffValues.decodeField(it) } ?: return
        var keep = false
        try {
            withGroup(groupId, Unit) { ctx, ep ->
                val st = ctx.st
                val v3 = st.v3 ?: return@withGroup
                if (st.status != GroupV2Status.ACTIVE || st.isAdmin || st.version == 0) return@withGroup
                if (contactFor(st, st.adminPin) != contactId) return@withGroup
                // Invariant (as for the admin table): no handed value at or below the installed version is
                // ever stored. A copy of an older hand-off (lapsed or cancelled, then rosters were installed)
                // is dropped, not stepped: it belongs to no open hand-off, and the admin re-sends the open one.
                if (hv.index <= st.version || hv.index > st.version + 1L + GroupV3AdminChains.MAX_RELAY_LEAD) { onDiag("hand-off values refused"); return@withGroup }
                if (hv.values.any { v -> v.isFor(st.ownPub) || st.members.none { v.isFor(it.pub) } }) { onDiag("hand-off values refused"); return@withGroup }
                val held = v3.handedIn
                // Held values are replaced only by a strictly higher index (a later hand-off). The same index
                // under another nonce is a re-started hand-off over an unchanged table (no install in between),
                // so its values are the same: the held ones stay, and the copy is still acknowledged. A lower
                // index is a stale copy: dropped unacknowledged.
                if (held != null && hv.index < held.values.index) { onDiag("hand-off values refused"); return@withGroup }
                if (held == null || hv.index > held.values.index) {
                    held?.values?.wipe()
                    v3.handedIn = GroupV3HandedIn(hv, now())
                    keep = true
                    if (!commit(ctx, ep)) return@withGroup
                    checkpoint("handoff.stored")
                }
                val ack = GroupV3HandoffAck.answer(hv).encodeField()
                val ok = try { host.sendControl(contactId, groupId, KIND_HANDOFF_ACK, "{\"v\":\"3\",\"ack\":\"$ack\"}") } catch (_: Exception) { false }
                onDiag(if (ok) "hand-off acknowledged" else "hand-off acknowledgement not sent")
            }
        } finally {
            if (!keep) hv.wipe()
        }
    }

    /**
     * Outgoing admin (13.6 step 4): the successor's acknowledgement. Matched against the values of
     * the OPEN hand-off (nonce and digest): a replayed one of an earlier or cancelled hand-off is
     * ignored. One commit records it and writes ahead the hand-off roster, then the roster is PUT.
     */
    private fun onHandoffAck(contactId: String, groupId: String, f: Map<String, String>) {
        val ack = f["ack"]?.let { GroupV3HandoffAck.decodeField(it) } ?: return
        withGroup(groupId, Unit) { ctx, ep ->
            val st = ctx.st
            val ho = st.v3?.handoff ?: return@withGroup
            if (!st.isAdmin || st.status != GroupV2Status.ACTIVE) return@withGroup
            if (contactFor(st, ho.toPub) != contactId) return@withGroup
            if (!ho.acked) {
                val hv = v3HandoffValues(ctx) ?: return@withGroup
                val match = try { ack.matches(hv) } finally { hv.wipe() }
                if (!match) { onDiag("hand-off answer does not match"); return@withGroup }
                ho.acked = true
                checkpoint("handoff.acked")
            }
            v3SealHandoffLocked(ctx, ep)
        }
    }

    // ================================================================ format-8 absence (13.6)

    /**
     * Admin: members whose absence deadline passed get a removal intent (the roster that follows
     * drops them). A debug override lowers each deadline to `min(stored, now + override)` and
     * stores it. False when the record could not be written.
     *
     * The app must have had a real chance to receive a sign of life before it removes anyone
     * ([GroupV3Absence.gate] on the stored time of the last check): a clock behind that time removes
     * nobody (the time becomes now); a first check, or one more than a day after the last (the app
     * did not run, or the clock jumped ahead), removes nobody and moves every deadline that is due
     * or falls due within [GroupV3Absence.GRACE_MS] to now + that grace. Only then does a check
     * remove, and first one unread look of this phone's own inbox counts posts that wait there
     * ([absorbSilentLocked]). A debug override (never in a release build) skips the gate.
     */
    private fun v3AbsenceLocked(ctx: Ctx, ep: Long): Boolean {
        val st = ctx.st
        val v3 = st.v3 ?: return true
        if (!st.isAdmin || st.status != GroupV2Status.ACTIVE || v3.handoff != null) return true
        val slots = st.members.filter { it.slot != st.ownSlot }.map { it.slot }
        val ov = absenceOverrideMs
        val t0 = now()
        when (GroupV3Absence.gate(v3.absenceCheckedAt, t0, ov)) {
            GroupV3Absence.Gate.CLOCK_BEHIND -> {
                v3.absenceCheckedAt = t0
                onDiag("absence check: clock behind the last check, nobody removed")
                return commit(ctx, ep)
            }
            GroupV3Absence.Gate.GAP -> {
                for ((slot, until) in GroupV3Absence.postponed(v3.absence, slots, t0)) {
                    v3.absence.firstOrNull { it.slot == slot }?.let { it.until = until; it.graced = true }
                }
                v3.absenceCheckedAt = t0
                onDiag("absence check after a gap, removals postponed")
                return commit(ctx, ep)
            }
            GroupV3Absence.Gate.RUN -> Unit
        }
        var chk = GroupV3Absence.check(v3.absence, slots, t0, ov)
        var changed = false
        for ((slot, until) in chk.lowered) { v3.absence.firstOrNull { it.slot == slot }?.until = until; changed = true }
        if (chk.due.any { s -> st.members.firstOrNull { it.slot == s }?.let { !isRemoving(st, it.pub) } == true }) {
            // A due member's posts may be waiting in this phone's own inbox (the screen drain runs only
            // when the user opens the group): one look counts them before anyone is removed.
            if (changed && !commit(ctx, ep)) return false
            changed = false
            absorbSilentLocked(ctx, ep, oneAttempt = false)
            if (ctx.dead || !alive(ep)) return false
            chk = GroupV3Absence.check(v3.absence, slots, now(), ov)
        }
        for (slot in chk.due) {
            val m = st.members.firstOrNull { it.slot == slot } ?: continue
            if (isRemoving(st, m.pub) || st.removals.size >= GroupV2Store.MAX_REMOVALS) continue
            st.removals.add(m.pub.copyOf())
            changed = true
            onDiag("member removed after absence")
        }
        val t = now()
        if (changed || t - v3.absenceCheckedAt >= GroupV3Absence.CHECK_STAMP_MS) { v3.absenceCheckedAt = t; changed = true }
        return !changed || commit(ctx, ep)
    }

    /**
     * Admin, in a drain's commit: a group message opened from [slot] at [version] is a sign of life
     * (13.6): the deadline becomes `min(now, install time of that version + 48 h) + 30 days` if later.
     */
    private fun v3SignOfLife(ctx: Ctx, slot: Int, version: Int): Boolean {
        val st = ctx.st
        val v3 = st.v3 ?: return false
        if (!st.isAdmin || slot == st.ownSlot) return false
        val d = v3.absence.firstOrNull { it.slot == slot } ?: return false
        // The install time of the current version is held; a superseded one counts from when it was
        // superseded (a little later than its install: a member gains at most that much).
        val at = if (version == st.version) st.lastRosterAt else ctx.chains.supersededAtOf(version) ?: return false
        val until = GroupV3Absence.afterMessage(now(), at)
        if (until <= d.until) return false
        d.until = until
        d.graced = false
        return true
    }

    /**
     * Format 8, a member (never the admin, who removes nobody's sign of life of its own): when this
     * phone has posted nothing under the CURRENT roster version (its send chain there is unused), it
     * owes one silent post so the admin's app, which removes a member after 30 days without
     * receiving from it, counts it even if it only reads. The post is the ordinary contact-tag post
     * (kind 4: no banner, no unread mark, `X-No-Push`, never shown; every app, older ones too, takes
     * it as tags), sent by [serveOwedTags] on the random gap between groups. A post under a version
     * gives credit up to that version's install + 48 h ([GroupV3Absence.afterMessage]), so a later
     * repeat under the same version adds nothing: at most one per version, and none once a text went
     * out under it. Runs only from a refresh (an unlocked session's sweep or screen), never while
     * shut out, without a usable own chain, before the membership's first tags, or while the relay is
     * behind; never while joining, leaving or removed (not ACTIVE).
     */
    private fun v3LifeDueLocked(ctx: Ctx, ep: Long) {
        val st = ctx.st
        val v3 = st.v3 ?: return
        if (ctx.dead || st.isAdmin || st.status != GroupV2Status.ACTIVE || st.version == 0 || st.relayBehind) return
        if (st.tagsOwed || st.lastTagsAt == 0L) return
        if (v3.shutOut || v3.ownChain?.isFor(st.ownPub) != true) return
        if (st.members.none { !it.pub.contentEquals(st.ownPub) }) return
        if (ctx.chains.currentVersion != st.version || ctx.chains.chainPosition(st.version, st.ownSlot) != 0L) return
        st.tagsOwed = true
        if (commit(ctx, ep)) onDiag("sign of life owed")
    }

    // ================================================================ leave / dissolve / local delete

    fun leave(groupId: String): GroupV2OpResult = leave(groupId, null)

    /**
     * Leaves the group. The decision is made durable FIRST (status LEAVING, or DISSOLVING
     * for a sole admin), then [onMarked] runs, then the local delete and the relay half
     * ([forgetThenRelay]): a user who confirms and
     * closes the app at once has still left (the next [resumePending] / [sweepAll] finishes
     * it), and the screens can drop the group the moment [onMarked] fires instead of
     * waiting for the relay. [onMarked] runs under the group's lock: it must not call back
     * into this manager for the same group.
     */
    fun leave(groupId: String, onMarked: (() -> Unit)?): GroupV2OpResult = withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep ->
        val st = ctx.st
        fun marked() { try { onMarked?.invoke() } catch (_: Exception) { } }
        when (st.status) {
            GroupV2Status.REMOVED, GroupV2Status.NEEDS_INVITE -> {
                if (!deleteLocalLocked(ctx, true)) return@withGroup GroupV2OpResult.RETRY_LATER
                marked(); return@withGroup GroupV2OpResult.OK
            }
            GroupV2Status.DISSOLVING -> { marked(); return@withGroup finishDissolve(ctx, ep) }
            else -> Unit
        }
        if (st.isAdmin) {
            // A sole admin may end the group (open invites die with it: every slot is freed).
            if (st.members.size > 1) return@withGroup GroupV2OpResult.MUST_HAND_OFF
            st.status = GroupV2Status.DISSOLVING
            if (!commit(ctx, ep)) return@withGroup GroupV2OpResult.RETRY_LATER
            checkpoint("dissolve.marked")
            marked()
            return@withGroup finishDissolve(ctx, ep)
        }
        val wasActive = st.status == GroupV2Status.ACTIVE
        if (st.status != GroupV2Status.LEAVING) {
            st.status = GroupV2Status.LEAVING
            if (!commit(ctx, ep)) { st.status = if (wasActive) GroupV2Status.ACTIVE else GroupV2Status.JOINING; evict(groupId); return@withGroup GroupV2OpResult.RETRY_LATER }
            checkpoint("leave.marked")
        }
        marked()
        // Best effort leaving notice (3.2 kind 3), one post, before the slot is freed.
        if (wasActive) postLeavingNoticeLocked(ctx, ep)
        finishLeave(ctx, ep)
    }

    /**
     * The leaving notice of a member already marked LEAVING: one sealed post under the held
     * roster, never written ahead, never repeated, its answer ignored. A phone that is
     * behind on the roster loses the notice; the others then learn of the leave from the
     * admin's next roster. The chain advance is committed before the post like any send.
     */
    private fun postLeavingNoticeLocked(ctx: Ctx, ep: Long) {
        val st = ctx.st
        if (st.relayBehind || !alive(ep)) return
        val sealed = GroupV2Crypto.sealMessage(ctx.gidBytes, ctx.chains, ctx.pairCache(), GroupV2Wire.KIND_LEAVING, now(), ByteArray(0))
            as? GroupV2SealResult.Sealed ?: return
        if (!commit(ctx, ep)) return
        checkpoint("leave.noticeSealed")
        try { api.post(st.groupId, st.ownSlot, st.memberCap, sealed.version, sealed.blob) } catch (_: Exception) { }
        checkpoint("leave.noticePosted")
    }

    /** Admin: end the group for everyone (2.11). */
    fun dissolve(groupId: String): GroupV2OpResult = withGroup(groupId, GroupV2OpResult.NOT_FOUND) { ctx, ep ->
        if (!ctx.st.isAdmin) return@withGroup GroupV2OpResult.NOT_ADMIN
        if (ctx.st.status != GroupV2Status.DISSOLVING) {
            ctx.st.status = GroupV2Status.DISSOLVING
            if (!commit(ctx, ep)) return@withGroup GroupV2OpResult.RETRY_LATER
            checkpoint("dissolve.marked")
        }
        finishDissolve(ctx, ep)
    }

    /**
     * finding D02 (2026-12-01): a leave deletes the group from this phone AT ONCE, whether or not the
     * relay can be reached. What the relay half still needs (own slot, member capability, delivery
     * inbox, a heal inbox) is written ahead as `grp_v2l:<groupId>`; then the rows and the record (name,
     * members, keys, chains) go; then the relay half runs, now or in a later [resumePending] /
     * [sweepAll]. OK = gone from this phone (the relay half may still be owed); PENDING = nothing
     * deleted yet (the obligation could not be written, or the rows could not be deleted), the record
     * stays LEAVING and the next resume repeats this.
     */
    private fun finishLeave(ctx: Ctx, ep: Long, relayNow: Boolean = true): GroupV2OpResult {
        val st = ctx.st
        val relayLeave = st.joinStage != GroupV2State.JOIN_NONE || st.version > 0
        return forgetThenRelay(ctx, ep, GroupV2LeaveObligation.LEAVE, listOf((if (relayLeave) st.ownSlot else -1).toString(), st.memberCap), relayNow)
    }

    /**
     * An admin ending the group (also a sole admin's leave): the same rule as [finishLeave] (deleted
     * from this phone at once). The obligation holds every admin capability this phone has: the
     * current one FIRST (it is valid until a pending rotation lands, and once that landed the
     * replacement is), then the pending replacement, then the kept handed value (5.3: a relay rolled
     * back past a rotation accepts only that). Codex review a205c5d.
     */
    private fun finishDissolve(ctx: Ctx, ep: Long, relayNow: Boolean = true): GroupV2OpResult {
        val st = ctx.st
        val caps = listOfNotNull(st.adminCap, st.adminCapNew, st.adminCapKept).distinct()
        return forgetThenRelay(ctx, ep, GroupV2LeaveObligation.DISSOLVE, caps, relayNow)
    }

    private fun forgetThenRelay(ctx: Ctx, ep: Long, kind: String, args: List<String>, relayNow: Boolean): GroupV2OpResult {
        val st = ctx.st
        val gid = st.groupId
        val h = st.heal
        val ob = GroupV2LeaveObligation(kind, args, listOfNotNull(
            if (st.inboxId != null && st.readCap != null) st.inboxId!! to st.readCap!! else null,
            if (h?.inboxId != null && h.readCap != null) h.inboxId!! to h.readCap!! else null,
        ), expiresAt = GroupV2LeaveLifetime.freshExpiry(now()))
        val tag = if (kind == GroupV2LeaveObligation.DISSOLVE) "dissolve" else "leave"
        try { vault.putMeta(GroupV2MetaKeys.leaveKey(gid), ob.encode()) } catch (_: Throwable) { return GroupV2OpResult.PENDING }
        checkpoint("$tag.obligation")
        if (!alive(ep)) return GroupV2OpResult.PENDING
        if (!deleteRowsThenRecord(gid)) return GroupV2OpResult.PENDING
        evict(gid)
        checkpoint("$tag.local")
        if (relayNow) finishLeaveObligation(gid)
        return GroupV2OpResult.OK
    }

    /**
     * The relay half of a leave or a dissolve ([forgetThenRelay]): free the slot (or end the group),
     * then delete the delivery inbox (and a heal inbox), then the obligation. Inside its lifetime
     * ([GroupV2LeaveLifetime], build spec 11.6) no answer keeps the obligation for the next resume; a
     * value without a stamp (2.0.17, or a 3.0 build before the ceiling) is stamped here at first sight.
     * Past its lifetime this is the LAST attempt: the obligation is deleted whatever the answer. Every
     * own inbox whose delete did not get through (all of them when the leave / dissolve itself got no
     * answer) goes into the relay purge queue in the same vault write that deletes the obligation:
     * once the obligation is gone nothing else names that inbox, and at the relay a deleted delivery
     * inbox frees its slot and drops its push registration. A failed write keeps the obligation (the
     * next call repeats). Caller holds [lockFor] the group. Repeat-safe: a slot already freed or a
     * group already ended answers rejected. True when this call deleted the obligation without the
     * relay half getting through (undecodable, or a last attempt that failed), for the caller's count
     * (no identifier).
     */
    private fun finishLeaveObligation(gid: String): Boolean {
        val key = GroupV2MetaKeys.leaveKey(gid)
        val v = try { vault.getMeta(key) } catch (_: Throwable) { return false } ?: return false
        // A value that does not decode can never be run by this build (its layout and 2.0.17's both
        // decode) and names no inbox it could queue: deleted at first sight. A stamp for it would need
        // a second key on every coupled purge / move list for no gain.
        val read = GroupV2LeaveObligation.decode(v) ?: run {
            try { vault.deleteMeta(key) } catch (_: Throwable) { }
            return true
        }
        val nowMs = now()
        val verdict = GroupV2LeaveLifetime.verdict(read, nowMs)
        val last = GroupV2LeaveLifetime.isFinal(verdict)
        val ob = when (verdict) {
            // First sight (no stamp), or the clock went back past the stamp: the lifetime runs from now.
            // A failed write is tried again at the next sight; the relay half runs either way.
            GroupV2LeaveLifetime.Verdict.STAMP, GroupV2LeaveLifetime.Verdict.CLAMP -> read.withExpiry(GroupV2LeaveLifetime.freshExpiry(nowMs)).also {
                try { vault.putMeta(key, it.encode()) } catch (_: Throwable) { }
            }
            else -> read
        }
        val answered = when (ob.kind) {
            GroupV2LeaveObligation.LEAVE -> {
                val slot = ob.args.getOrNull(0)?.toIntOrNull() ?: -1
                val cap = ob.args.getOrNull(1) ?: ""
                !(slot in 0 until GroupV2Wire.MAX_MEMBERS && GroupV2Wire.isCapability(cap)) ||
                    when (retrying { api.leave(gid, slot, cap) }) {
                        is RelayGroupResult.Ok, RelayGroupResult.Rejected, is RelayGroupResult.BadRequest -> true
                        else -> false
                    }
            }
            GroupV2LeaveObligation.DISSOLVE -> {
                var done = true
                for (cap in ob.args) {
                    if (!GroupV2Wire.isCapability(cap)) continue
                    when (retrying { api.dissolve(gid, cap) }) {
                        is RelayGroupResult.Ok -> break
                        RelayGroupResult.Rejected, is RelayGroupResult.BadRequest -> continue
                        else -> { done = false; break }
                    }
                }
                done
            }
            else -> true
        }
        if (!answered && !last) return false
        if (answered) checkpoint(if (ob.kind == GroupV2LeaveObligation.DISSOLVE) "dissolve.relay" else "leave.relay")
        val own = ob.inboxes.filter { (ib, rc) -> isValidInboxId(ib) && GroupV2Wire.isCapability(rc) }
        // Without an answer to the leave / dissolve no inbox delete is sent now: the queue sends it.
        val queue = if (!answered) own else own.filter { (ib, rc) ->
            when (api.deleteInbox(ib, rc)) {
                is RelayGroupResult.Ok, RelayGroupResult.Rejected, is RelayGroupResult.BadRequest -> false
                else -> true
            }
        }
        if (!dropLeaveObligation(key, queue, nowMs)) return false
        return !answered
    }

    /**
     * Deletes the obligation at [key] and queues the relay delete of [queue] ([RelayPurgeQueue]) in ONE
     * vault write, so an inbox never loses its last name without its queued delete. False when that
     * write failed: nothing changed, the obligation stays. With nothing to queue the delete is best
     * effort, as before (a value left behind is run again and answered rejected).
     */
    private fun dropLeaveObligation(key: String, queue: List<Pair<String, String>>, nowMs: Long): Boolean {
        if (queue.isEmpty()) {
            try { vault.deleteMeta(key) } catch (_: Throwable) { }
            return true
        }
        return try {
            val expiresAt = nowMs + RelayPurgeQueue.LIFETIME_MS
            vault.withTransaction {
                for ((id, cap) in queue) vault.putMeta(RelayPurgeQueue.key(id), "$expiresAt|$cap")
                vault.deleteMeta(key)
            }
            true
        } catch (e: Throwable) {
            if (e is GroupV2KillSignal) throw e
            platformLogWarn(TAG, "leave obligation not settled, kept: ${e::class.simpleName}")
            false
        }
    }

    /**
     * At unlock, before any transport: an obligation 14 days past its stamp ([GroupV2LeaveLifetime.Verdict.OVERDUE])
     * was never reached by a call with a transport, so it gets no attempt any more: it is deleted with
     * its own inboxes queued for the relay delete, in one write. That keeps the vault bound the
     * lifetime is for. Undecodable values are left to [finishLeaveObligation]. Returns the count.
     */
    private fun dropOverdueLeaves(): Int {
        var n = 0
        val nowMs = now()
        for (gid in leaveObligationIds()) guard(Unit) {
            lockFor(gid).withLock {
                val key = GroupV2MetaKeys.leaveKey(gid)
                val ob = vault.getMeta(key)?.let { GroupV2LeaveObligation.decode(it) }
                if (ob != null && GroupV2LeaveLifetime.verdict(ob, nowMs) == GroupV2LeaveLifetime.Verdict.OVERDUE) {
                    val own = ob.inboxes.filter { (ib, rc) -> isValidInboxId(ib) && GroupV2Wire.isCapability(rc) }
                    if (dropLeaveObligation(key, own, nowMs)) n++
                }
            }
        }
        if (n > 0) platformLog(TAG, "leave obligations never reached by the relay: $n deleted, own inboxes queued for the relay delete")
        return n
    }

    /**
     * True when a leave / dissolve of [groupId] still owes its relay half: any value there, one past its
     * lifetime or one that does not decode included, until [finishLeaveObligation] deleted it. A failed
     * read counts as owed; since the iOS bridge answers a failed query with "no row", absence must show
     * in two separate queries (the value and the key scan) before it is believed (review c6370c0).
     */
    private fun hasLeaveObligation(groupId: String): Boolean = try {
        val key = GroupV2MetaKeys.leaveKey(groupId)
        vault.getMeta(key) != null || key in vault.metaKeys()
    } catch (_: Throwable) { true }

    /** Every group id with a leave obligation ([finishLeave]). Empty on a scan failure (the next sweep retries). */
    private fun leaveObligationIds(): List<String> = try {
        vault.metaKeys().filter { it.startsWith(GroupV2MetaKeys.LEAVE_PREFIX) }.map { it.removePrefix(GroupV2MetaKeys.LEAVE_PREFIX) }
            .filter { GroupV2Store.isGroupId(it) }
    } catch (_: Exception) { emptyList() }

    private fun resumeLeaves() {
        var ended = 0
        for (gid in leaveObligationIds()) guard(Unit) { lockFor(gid).withLock { if (finishLeaveObligation(gid)) ended++ } }
        if (ended > 0) platformLog(TAG, "leave obligations ended without the relay half: $ended (own inboxes queued for the relay delete)")
    }

    /** Drops every local trace of [groupId] (record, parked invites, group rows); deletes the delivery inbox best effort. */
    fun deleteLocal(groupId: String): GroupV2OpResult = guard(GroupV2OpResult.FAILED) {
        if (!GroupV2Store.isGroupId(groupId)) return@guard GroupV2OpResult.NOT_FOUND
        lockFor(groupId).withLock {
            val ctx = loadCtx(groupId)
            if (ctx != null && ctx.st.status == GroupV2Status.ACTIVE && ctx.st.isAdmin && ctx.st.members.size > 1) {
                return@guard GroupV2OpResult.MUST_HAND_OFF
            }
            if (ctx != null) { if (!deleteLocalLocked(ctx, true)) return@guard GroupV2OpResult.FAILED } else deleteRowsThenRecord(groupId)
            inviteLock.withLock { for (o in store.loadInvites(now())) if (o.groupId == groupId) store.removeInvite(groupId, o.inviterContactId) }
        }
        GroupV2OpResult.OK
    }

    /**
     * [deleteInbox]: this phone's own inboxes of the group (delivery, heal) are deleted at the relay;
     * whatever the relay did not confirm is queued first ([deleteOwnInboxesOrQueue]). False = that
     * queue write failed: nothing was deleted, the record stays (the caller reports it).
     */
    private fun deleteLocalLocked(ctx: Ctx, deleteInbox: Boolean): Boolean {
        val st = ctx.st
        if (deleteInbox) {
            val ib = st.inboxId; val rc = st.readCap
            val h = st.heal
            val own = listOfNotNull(
                if (ib != null && rc != null) ib to rc else null,
                if (h?.inboxId != null && h.readCap != null) h.inboxId!! to h.readCap!! else null,
            )
            if (!deleteOwnInboxesOrQueue(own)) return false
        }
        deleteRowsThenRecord(st.groupId)
        evict(st.groupId)
        return true
    }

    /**
     * The relay delete of this phone's own inboxes of a group it drops (a local delete, a leave of a
     * removed group, a re-accept replacing a removed identity): each is tried once; every one the
     * relay did not confirm (2xx, or 404 = already gone) is put into the relay purge queue
     * ([RelayPurgeQueue], `relay-purge/<inbox>` = `<expiry>|<read cap>`, its own 7 days) in ONE vault
     * write, BEFORE the record that names it is erased or replaced. That cannot share the erase's
     * transaction (the vault's `deleteGroup` is its own and cannot be nested); written first, a crash
     * in between leaves a queued delete for an inbox whose record is still there, never an inbox no
     * record or queue names. False when that write failed (the caller keeps the record).
     */
    private fun deleteOwnInboxesOrQueue(inboxes: List<Pair<String, String>>): Boolean {
        val queue = inboxes.filter { (ib, rc) ->
            val confirmed = when (api.deleteInbox(ib, rc)) {
                is RelayGroupResult.Ok, RelayGroupResult.Rejected, is RelayGroupResult.BadRequest -> true
                else -> false
            }
            !confirmed && isValidInboxId(ib) && GroupV2Wire.isCapability(rc)
        }
        if (queue.isEmpty()) return true
        return try {
            val expiresAt = now() + RelayPurgeQueue.LIFETIME_MS
            vault.withTransaction { for ((id, cap) in queue) vault.putMeta(RelayPurgeQueue.key(id), "$expiresAt|$cap") }
            true
        } catch (e: Throwable) {
            if (e is GroupV2KillSignal) throw e
            platformLogWarn(TAG, "own inbox delete not queued, group kept: ${e::class.simpleName}")
            false
        }
    }

    /**
     * The ordinary group rows go FIRST (the vault's deleteGroup also purges the record in
     * the same transaction, via [isGroupV2ResidueForGroup]), the record only
     * after they are gone. The reverse order could leave rows without a record after a
     * crash or a failed delete, and rows without a record look like an OLD-style group
     * to the v1 code (unresolved members forever). A failed row delete keeps the record,
     * so the group stays visible and the delete can be repeated.
     */
    private fun deleteRowsThenRecord(groupId: String): Boolean {
        val rowsGone = try { vault.deleteGroup(groupId); true } catch (e: Exception) {
            platformLogWarn(TAG, "group rows not deleted: ${e::class.simpleName}")
            false
        }
        if (rowsGone) store.deleteGroupRecord(groupId)
        mapLock.withLock { views.remove(groupId); viewGen++ }
        return rowsGone
    }

    /** Called from the contact-delete path: removes every reference to [contactId] from v2 state (invites withdrawn, links dropped). */
    fun forgetContact(contactId: String) {
        guard(Unit) {
            inviteLock.withLock {
                for (o in store.loadInvites(now())) if (o.inviterContactId == contactId) store.removeInvite(o.groupId, contactId)
            }
            for (gid in store.groupIds()) withGroup(gid, Unit) { ctx, ep ->
                val st = ctx.st
                var changed = false
                // Open invites of that contact are withdrawn (a reserved or joined slot is freed, 2.4).
                for (inv in st.invites.toList()) if (inv.contactId == contactId) {
                    changed = true
                    markWithdrawn(st, inv)
                }
                if (st.contacts.removeAll { it.contactId == contactId }) changed = true
                // Contract revision 7: a key request made through that contact goes with it.
                if (st.keyReqs.removeAll { it.contactId == contactId }) changed = true
                if (st.inviterContactId == contactId) { st.inviterContactId = null; changed = true }
                if (changed) { commit(ctx, ep); syncRows(st); processInvites(ctx, ep) }
            }
            createLock.withLock {
                for (op in store.loadCreates()) if (contactId in op.contactIds) {
                    try {
                        store.putCreate(GroupV2CreateOp(op.opId, op.name, op.contactIds - contactId, op.ownPriv, op.ownPub, op.adminCap, op.memberCap, op.inboxId, op.readCap, op.createdAt))
                    } catch (_: Throwable) { }
                }
            }
        }
    }

    // ================================================================ send

    fun send(groupId: String, text: String): GroupSendResult = sendDetailed(groupId, text).result

    fun sendDetailed(groupId: String, text: String): GroupV2SendOutcome {
        val payload = GroupV2Wire.utf8Exact(text) ?: return GroupV2SendOutcome(GroupSendResult(0, 0), GroupV2SendStatus.FAILED)
        // K-06: [payload] is this call's own UTF-8 copy of the text; sealMessage reads it
        // and keeps no reference (the sealed blob lives for its post call only), so it is zeroed once
        // sendLocked has returned, on every path. The caller's String stays as it is.
        return try {
            withGroup(groupId, GroupV2SendOutcome(GroupSendResult(0, 0), GroupV2SendStatus.FAILED)) { ctx, ep ->
                sendLocked(ctx, ep, GroupV2Wire.KIND_TEXT, payload, SEND_ROUNDS)
            }
        } finally {
            payload.secureWipe()
        }
    }

    fun sendScreenshotNotice(groupId: String): GroupSendResult =
        withGroup(groupId, GroupV2SendOutcome(GroupSendResult(0, 0), GroupV2SendStatus.FAILED)) { ctx, ep ->
            sendLocked(ctx, ep, GroupV2Wire.KIND_SCREENSHOT, ByteArray(0), SEND_ROUNDS)
        }.result

    private fun others(st: GroupV2State) = (st.members.size - 1).coerceAtLeast(0)

    private fun sendLocked(ctx: Ctx, ep: Long, kind: Int, payload: ByteArray, rounds: Int): GroupV2SendOutcome {
        fun out(s: GroupV2SendStatus, d: Int = 0, total: Int = others(ctx.st)) = GroupV2SendOutcome(GroupSendResult(d, total), s)
        when (ctx.st.status) {
            GroupV2Status.ACTIVE -> Unit
            GroupV2Status.JOINING -> return out(GroupV2SendStatus.RETRY_LATER)
            else -> return out(GroupV2SendStatus.NOT_MEMBER)
        }
        if (ctx.st.relayBehind && !ctx.st.isAdmin) return out(GroupV2SendStatus.WAITING_FOR_ADMIN)
        settleLocked(ctx, ep)
        // G-01: a removal still under way is finished FIRST. The screens stopped listing the
        // member at once (S-M3), but the installed roster still wraps for it: nothing is sealed
        // under that roster. The text waits (not sent) until a roster without the member is installed.
        if (ctx.st.removals.isNotEmpty()) {
            adminRefreshLocked(ctx, ep)
            if (ctx.st.status != GroupV2Status.ACTIVE) return out(GroupV2SendStatus.NOT_MEMBER)
            if (ctx.st.removals.isNotEmpty() || !alive(ep)) return out(GroupV2SendStatus.RETRY_LATER)
        }
        settleSendMarks(ctx, ep)
        for (round in 0 until rounds) {
            val st = ctx.st
            if (st.status != GroupV2Status.ACTIVE) return out(GroupV2SendStatus.NOT_MEMBER)
            if (!alive(ep)) return out(GroupV2SendStatus.RETRY_LATER)
            val sealed = when (val s = GroupV2Crypto.sealMessage(ctx.gidBytes, ctx.chains, ctx.pairCache(), kind, now(), payload)) {
                is GroupV2SealResult.Sealed -> s
                GroupV2SealResult.NoRoster -> return out(GroupV2SendStatus.RETRY_LATER)
                GroupV2SealResult.Exhausted -> {
                    // The 2^32 counter space is spent: a renewal starts every chain afresh.
                    if (st.isAdmin) adminRefreshLocked(ctx, ep)
                    return out(GroupV2SendStatus.RETRY_LATER)
                }
                else -> return out(GroupV2SendStatus.FAILED)
            }
            // Message content is never persisted (owner directive 2026-12-09): the chain advance and
            // the in-flight mark go in ONE commit BEFORE the post (a chain key is never used twice);
            // the sealed bytes stay in RAM for this post call only. A session that ends before the
            // clearing commit below leaves the mark: one "may not have been delivered", never a re-post.
            val marked = st.undelivered < GroupV2Store.MAX_UNDELIVERED
            if (marked) st.undelivered++
            val r = try {
                if (!commit(ctx, ep)) return out(GroupV2SendStatus.FAILED)
                checkpoint("send.sealed")
                retrying(ep) { api.post(st.groupId, st.ownSlot, st.memberCap, sealed.version, sealed.blob) }
            } finally {
                sealed.blob.secureWipe()
            }
            checkpoint("send.posted")
            // The outcome is known (and reported to the sender below): the mark goes, in the commit
            // every outcome makes. S-M4: if the vault refuses that write, the RAM note keeps the mark
            // that stays on disk from being shown as "may not have been delivered" in this session
            // ([settleSendMarks]); a session that ends first leaves it to be shown (the remaining case).
            if (marked) ctx.st.undelivered = (ctx.st.undelivered - 1).coerceAtLeast(0)
            if (!commit(ctx, ep) && marked && alive(ep)) {
                mapLock.withLock {
                    if (landedPosts.size < MAX_LANDED || st.groupId in landedPosts) {
                        landedPosts[st.groupId] = (landedPosts[st.groupId] ?: 0) + 1
                    }
                    Unit
                }
            }
            when (r) {
                is RelayGroupResult.Ok -> {
                    val total = maxOf(others(ctx.st), r.value.delivered + r.value.skipped)
                    val d = r.value.delivered.coerceAtMost(total)
                    return GroupV2SendOutcome(GroupSendResult(d, total), GroupV2SendStatus.DELIVERED)
                }
                is RelayGroupResult.Conflict -> {
                    val v = r.version ?: return out(GroupV2SendStatus.RETRY_LATER)
                    if (v < ctx.st.version) {
                        // The relay is behind this phone (contract 4): never accept, never post below.
                        if (!ctx.st.isAdmin) {
                            ctx.st.relayBehind = true; commit(ctx, ep)
                            return out(GroupV2SendStatus.WAITING_FOR_ADMIN)
                        }
                        adminRefreshLocked(ctx, ep)
                    } else {
                        when (advance(ctx, ep, v, null, guardQueued = true)) {
                            Fetch.ACCEPTED, Fetch.STALE -> Unit
                            Fetch.DEFERRED -> return out(GroupV2SendStatus.RETRY_LATER).copy(advanceDeferred = true)
                            Fetch.GONE -> { checkGone(ctx, ep); return out(GroupV2SendStatus.NOT_MEMBER) }
                            Fetch.UNVERIFIABLE -> return out(GroupV2SendStatus.NOT_MEMBER)
                            Fetch.BEHIND -> return out(GroupV2SendStatus.WAITING_FOR_ADMIN)
                            Fetch.RETRY -> return out(GroupV2SendStatus.RETRY_LATER)
                        }
                    }
                }
                RelayGroupResult.Rejected -> {
                    when (checkGone(ctx, ep)) {
                        Gone.GONE -> return out(GroupV2SendStatus.NOT_MEMBER)
                        Gone.HEAL -> if (healLocked(ctx, ep) != Commit.COMMITTED) return out(GroupV2SendStatus.RETRY_LATER)
                        Gone.NOT_GONE -> {
                            // Still a member but not active (a roster is pending at the relay): follow it.
                            if (advance(ctx, ep, null, null, guardQueued = true) != Fetch.ACCEPTED) return out(GroupV2SendStatus.RETRY_LATER)
                        }
                        Gone.UNKNOWN -> return out(GroupV2SendStatus.RETRY_LATER)
                    }
                }
                is RelayGroupResult.BadRequest -> return out(GroupV2SendStatus.FAILED)
                else -> return out(GroupV2SendStatus.RETRY_LATER)
            }
        }
        return out(GroupV2SendStatus.RETRY_LATER)
    }

    /**
     * Settles what a send leaves in the record; nothing is ever posted again (no bytes are kept to
     * post). An in-flight mark left by a session that ended before it learned the outcome IS the
     * durable "may not have been delivered" count already (S-M4: shown by the drain, lowered only by
     * that drain's commit). Two things are done here, in one commit:
     *  - marks whose outcome THIS session reported, but whose clearing write the vault refused
     *    ([landedPosts]), are taken back out of the count: no false notice;
     *  - a record an older build wrote with the sealed bytes of posts in flight
     *    ([GroupV2State.legacyPosts]; already counted, bytes already dropped by the decoder) is
     *    rewritten, so the bytes leave the vault now and not at the group's next change.
     */
    private fun settleSendMarks(ctx: Ctx, ep: Long) {
        val st = ctx.st
        val gid = st.groupId
        val landed = mapLock.withLock { landedPosts[gid] ?: 0 }
        val legacy = st.legacyPosts
        if (landed <= 0 && legacy <= 0) return
        if (landed > 0) st.undelivered = (st.undelivered - landed).coerceAtLeast(0)
        if (!commit(ctx, ep)) return
        st.legacyPosts = 0
        if (landed > 0) mapLock.withLock {
            val left = (landedPosts[gid] ?: 0) - landed
            if (left > 0) {
                landedPosts[gid] = left
            } else {
                landedPosts.remove(gid)
            }
            Unit
        }
        repeat(legacy) { onPendingPostLost() }
    }

    // ================================================================ receive

    fun drain(groupId: String): List<GroupMessage> = drainDetailed(groupId).messages

    /** Background drain: decrypt, persist, acknowledge, return. */
    fun drainDetailed(groupId: String): GroupV2DrainResult {
        val p = drainPending(groupId)
        p.commit()
        return p.result
    }

    /**
     * Screen drain: the messages are returned BEFORE anything is persisted or acknowledged.
     * [GroupV2PendingDrain.commit] (after the messages are on screen) re-applies the processed
     * blobs to the live chain state, persists, then acknowledges; no commit ⇒ the relay
     * re-delivers after its lease and the blobs decrypt again (never lost, worst case shown twice).
     */
    fun drainPending(groupId: String): GroupV2PendingDrain {
        val empty = GroupV2PendingDrain(GroupV2DrainResult(emptyList(), emptyList(), false), { true }, {})
        return withGroup(groupId, empty) { ctx, ep -> drainLocked(ctx, ep) ?: empty }
    }

    private fun drainLocked(ctx: Ctx, ep: Long): GroupV2PendingDrain? {
        val st = ctx.st
        if (st.status == GroupV2Status.LEAVING || st.status == GroupV2Status.DISSOLVING) return null
        val inbox = st.inboxId ?: return null
        val rc = st.readCap ?: return null
        // The screen is looking at the group now: a dot held up by an unsettled unread look has
        // done its work. Blobs that lease still hides come with a later poll of this screen, or
        // raise the dot again through the plain peek once the relay shows them.
        noteLookSettled(st.groupId, inbox, ep)
        // S-M4: a mark this session already reported is not shown as "may not have been delivered".
        settleSendMarks(ctx, ep)
        if (ctx.dead) return null
        if (st.status == GroupV2Status.ACTIVE) settleLocked(ctx, ep)
        var leaseLost = false
        val lb = when (val r = retrying { api.lease(inbox, rc).also { if (it is RelayGroupResult.Transport) leaseLost = true } }) {
            is RelayGroupResult.Ok -> r.value
            RelayGroupResult.Rejected -> {
                if (st.status == GroupV2Status.ACTIVE) {
                    if (checkGone(ctx, ep) == Gone.HEAL) healLocked(ctx, ep)
                } else if (st.status == GroupV2Status.REMOVED) { st.status = GroupV2Status.NEEDS_INVITE; commit(ctx, ep) }
                return null
            }
            else -> { if (leaseLost) ctx.leaseUnknownUntil = now() + LEASE_UNKNOWN_MS; return null }
        }
        onDiag("drain leased n=${lb.blobs.size} token=${lb.token != null} ids=${lb.ids != null} lost=$leaseLost")
        // A lost lease answer may have leased blobs we never saw: they stay hidden for the lease.
        if (leaseLost) ctx.leaseUnknownUntil = now() + LEASE_UNKNOWN_MS
        // finding D01: only roster reads made after this lease may judge its blobs.
        ctx.relayCurrentSeen = -1
        checkpoint("drain.leased")
        val events = ArrayList<GroupV2Event>(handOut(st.groupId, ctx.events, st.keyLinks.filter { it.confirmed }))
        ctx.events.clear()
        // Contract revision 7: a replacement held before this drain began is released at its end if
        // the drain completed without bringing the announcement.
        for (h in ctx.heldSwaps) h.ripe = true
        // S-M4: the durable "not delivered" count; cleared by this drain's commit only (shown).
        val undelivered = st.undelivered
        repeat(undelivered) { events.add(GroupV2Event(st.groupId, GroupV2EventKind.SEND_NOT_DELIVERED, "", null, now())) }
        if (lb.blobs.isEmpty()) {
            val g = st.groupId
            events.addAll(releaseHeldSwaps(ctx))
            return if (events.isEmpty()) null else GroupV2PendingDrain(
                GroupV2DrainResult(emptyList(), events, false),
                { if (undelivered > 0) clearUndelivered(g, undelivered) else true }, {},
            )
        }
        val copy = ctx.chains.deepCopy() ?: return null
        val processed = ArrayList<Int>()
        val messages = ArrayList<GroupMessage>()
        var stopped = false
        var brokeOff = false
        var skipped = 0
        var advances = 0
        try {
            var i = 0
            while (i < lb.blobs.size) {
                // A discarded context (failed commit, scrub) has zeroed keys: everything from here is
                // released, never "dropped" (a blob dropped here would be consumed unseen at commit).
                if (!alive(ep) || ctx.dead) { stopped = true; brokeOff = true; break }
                val blob = lb.blobs[i]
                var res = GroupV2Crypto.openMessage(ctx.gidBytes, blob, copy, ctx.keysFor, now())
                if (res is GroupV2OpenResult.NeedRoster && advances < MAX_ADVANCE_STEPS && ctx.st.status == GroupV2Status.ACTIVE &&
                    !aheadOfRelay(ctx, res.version)) {
                    // 5.2 Receiving step 1: advance (one version at a time) up to THIS blob's version only.
                    advances++
                    val f = advance(ctx, ep, res.version, copy, guardQueued = false)
                    if (ctx.dead) { stopped = true; brokeOff = true; break }
                    val want = res.version
                    res = GroupV2Crypto.openMessage(ctx.gidBytes, blob, copy, ctx.keysFor, now())
                    onDiag("drain needed=$want held=${ctx.st.version} copy=${copy.currentVersion} live=${ctx.chains.currentVersion} adv=$f after=${res::class.simpleName}")
                }
                when (res) {
                    // Not ACTIVE (removed, needs a new invite, joining): a newer roster cannot be
                    // fetched now. The blob is RELEASED, never dropped (S-H1: "removed" may only be a
                    // relay that did not know its groups for a while, and a drop is acknowledged);
                    // the rest is still read. The released blobs lapse with their TTL, or come back
                    // readable once the group is back in the running.
                    is GroupV2OpenResult.NeedRoster -> if (ctx.st.status != GroupV2Status.ACTIVE) {
                        skipped++; stopped = true
                    } else if (aheadOfRelay(ctx, res.version)) {
                        // finding D01: a version the relay has never reached. No member posted it under
                        // that version (2.8), so it is a forgery (its tags cannot be checked); left in
                        // place it would stop every drain until it lapses. Dropped and acknowledged.
                        processed.add(i); onDrop(GroupV2DropReason.VERSION_AHEAD_OF_RELAY)
                    } else { stopped = true; brokeOff = true; break }
                    is GroupV2OpenResult.Drop -> { processed.add(i); onDrop(res.reason) }
                    is GroupV2OpenResult.Message -> {
                        processed.add(i)
                        // Contract 6.3: a tag list takes effect for the rest of THIS drain too (a
                        // message after it is named by the link it makes). Idempotent: the drain's
                        // commit applies it again in the same commit as the chain advance; an
                        // abandoned drain leaves only authenticated, correct links in RAM.
                        try {
                            if (isSilentKind(res.kind)) applySilentLocked(ctx, res, copy)
                            toItem(ctx, copy, res, lb.ids?.getOrNull(i) ?: "", messages, events)
                        } finally {
                            res.payload.secureWipe()   // K-06: also when either throws
                        }
                    }
                }
                i++
            }
        } finally {
            copy.wipe()
        }
        val gid = st.groupId
        // Read once this drain is committed: only blobs this identity cannot open are left.
        ctx.unreadableLeft = if (!brokeOff && processed.size + skipped == lb.blobs.size) skipped else -1
        if (!stopped && !brokeOff && processed.size == lb.blobs.size && !ctx.dead) events.addAll(releaseHeldSwaps(ctx))
        onDiag("drain processed=${processed.size} msgs=${messages.size} stopped=$stopped")
        val result = GroupV2DrainResult(messages, events, stopped)
        val leased = lb.token != null
        val commitFn = { commitDrain(gid, inbox, rc, lb, processed, undelivered) }
        if (!leased) {
            // A relay without leases already deleted at fetch: commit at once.
            commitDrainLocked(ctx, ep, inbox, lb, processed, undelivered)
            return GroupV2PendingDrain(result, { true }, {})
        }
        // Review b6d61a4 (P1): while this screen lease is out (and after an abandon whose release is
        // not answered) its blobs are hidden from a peek: a re-accept must not delete the inbox under
        // them, and no kept version may be evicted for them ([leasesOut]).
        val token = lb.token!!
        noteLeaseOut(inbox, token, fenceGroup = if (st.status != GroupV2Status.ACTIVE) gid else null)
        return GroupV2PendingDrain(result, commitFn) { if (releaseLease(inbox, rc, token)) noteLeaseSettled(inbox, token) }
    }

    /** finding D01: a roster read made after this drain's lease said the relay's current version is below [version]. */
    private fun aheadOfRelay(ctx: Ctx, version: Int): Boolean = ctx.relayCurrentSeen in 0 until version

    private fun toItem(ctx: Ctx, chains: GroupV2ChainState, m: GroupV2OpenResult.Message, blobId: String, out: MutableList<GroupMessage>, events: MutableList<GroupV2Event>) {
        // Contract 6.3: contact tags and asks are never shown and never counted (their effect is
        // applied when the drain is committed, see [applySilentLocked]).
        if (isSilentKind(m.kind)) return
        val st = ctx.st
        val pub = chains.memberPub(m.version, m.senderSlot)
        // Contract 6.2: the name is drawn now (contact → offer alias → "Member N"), never stored.
        val drawn = drawName(st.groupId, pub, m.senderSlot, pub?.let { contactFor(st, it) }, st.keyLinks.filter { it.confirmed })
        val nick = drawn.name
        val contact = drawn.contactId
        val key = pub?.let { groupV2MemberId(it) } ?: ""
        when (m.kind) {
            GroupV2Wire.KIND_TEXT -> out.add(
                GroupMessage(
                    groupId = st.groupId,
                    senderContactId = contact ?: "",
                    senderAlias = nick,
                    text = m.payload.decodeToString(),
                    timestamp = m.timestampMs,
                    counter = m.counter,
                    dedupeId = "g2:${m.version}:${m.senderSlot}:${m.counter}",
                    blobKey = blobId,
                    senderKey = key,
                )
            )
            GroupV2Wire.KIND_SCREENSHOT -> events.add(GroupV2Event(st.groupId, GroupV2EventKind.SCREENSHOT, nick, contact, m.timestampMs, key))
            GroupV2Wire.KIND_LEAVING -> events.add(GroupV2Event(st.groupId, GroupV2EventKind.LEAVING_NOTICE, nick, contact, m.timestampMs, key))
        }
    }

    private fun commitDrain(gid: String, inbox: String, rc: String, lb: LeasedBlobs, processed: List<Int>, undelivered: Int): Boolean =
        withGroup(gid, false) { ctx, ep ->
            if (ctx.st.inboxId != inbox) {
                val tok = lb.token ?: ""
                if (releaseLease(inbox, rc, tok)) noteLeaseSettled(inbox, tok)
                return@withGroup false
            }
            commitDrainLocked(ctx, ep, inbox, lb, processed, undelivered)
        }

    /** S-M4: [shown] "not delivered" notices were shown by a committed drain. */
    private fun clearUndelivered(gid: String, shown: Int): Boolean = withGroup(gid, false) { ctx, ep ->
        ctx.st.undelivered = (ctx.st.undelivered - shown).coerceAtLeast(0)
        commit(ctx, ep)
    }

    /** Re-applies the processed blobs to the LIVE chain state, persists, then acknowledges. */
    private fun commitDrainLocked(ctx: Ctx, ep: Long, inbox: String, lb: LeasedBlobs, processed: List<Int>, undelivered: Int): Boolean {
        var changed = false
        if (undelivered > 0) {
            ctx.st.undelivered = (ctx.st.undelivered - undelivered).coerceAtLeast(0)
            changed = true
        }
        for (i in processed) {
            val r = GroupV2Crypto.openMessage(ctx.gidBytes, lb.blobs[i], ctx.chains, ctx.keysFor, now())
            if (r.stateChanged) changed = true
            if (r is GroupV2OpenResult.Message) {
                // Contract 6.3: tags and asks take effect in the same commit as the chain advance.
                if (applySilentLocked(ctx, r)) changed = true
                // Format 8 (13.6): a message opened and committed in a drain is its sender's sign of life.
                if (v3SignOfLife(ctx, r.senderSlot, r.version)) changed = true
                r.payload.secureWipe()
            }
        }
        if (changed && !commit(ctx, ep)) { onDiag("drain commit failed"); return false }
        checkpoint("drain.persisted")
        val token = lb.token ?: return true
        val ids = lb.ids
        val del = if (ids == null) emptyList() else processed.map { ids[it] }
        if (!alive(ep)) return true
        val a = api.ack(listOf(GroupAckItem(inbox, ctx.st.readCap ?: return true, token, del)))
        if (a is RelayGroupResult.Ok) noteLeaseSettled(inbox, token)
        onDiag("drain ack ${a::class.simpleName} del=${del.size}")
        return true
    }

    /** Releases a lease (nothing deleted). True when the relay answered; false = the blobs may stay hidden for the lease. */
    private fun releaseLease(inbox: String, rc: String, token: String): Boolean {
        if (token.isEmpty()) return true
        return guard(false) { api.ack(listOf(GroupAckItem(inbox, rc, token, emptyList()))) is RelayGroupResult.Ok }
    }

    /**
     * Settles an absorb's lease: [del] deleted, the rest released. Review 2026-11-30, finding 3: until
     * the relay answers, the leased blobs may stay hidden from a peek for the whole lease, so the
     * context says so ([Ctx.leaseUnknownUntil]) BEFORE the call and takes it back only on an answer —
     * an accept that then peeks the old inbox waits instead of deleting blobs it never saw.
     */
    private fun settleAbsorbLease(ctx: Ctx, ep: Long, inbox: String, rc: String, token: String, del: List<String>, look: String?, earlier: Long = 0L): Boolean {
        val before = ctx.leaseUnknownUntil
        val until = now() + LEASE_UNKNOWN_MS
        ctx.leaseUnknownUntil = maxOf(before, until)
        // The lease is also noted per inbox and token ([absorbSilentLocked] did it when it took the
        // lease): a context discarded by a failed commit takes its own record with it.
        val ok = if (del.isEmpty()) releaseLease(inbox, rc, token)
        else guard(false) { api.ack(listOf(GroupAckItem(inbox, rc, token, del))) is RelayGroupResult.Ok }
        if (ok) {
            ctx.leaseUnknownUntil = before
            noteLeaseSettled(inbox, token)
            // [look]: the group whose durable unsettled-look note this lease was taken under;
            // [earlier]: see [noteLookSettled].
            if (look != null) noteLookSettled(look, inbox, ep, earlier)
        }
        return ok
    }


    // ================================================================ contact tags (6.3)

    /**
     * Contract 6.3: a tag post or an ask — `X-No-Push`, carries no send mark (a
     * lost one is not "not delivered": its due mark stays and a later pass seals a new one). The
     * chain advance is committed before the post (3.2); a 409 advances and seals again. True once
     * the relay took it. The time field is 0 (review 2026-11-30, finding 6): the author's clock in
     * a never-shown post only helped a member line up one person's posts across groups.
     */
    private fun postSilentLocked(ctx: Ctx, ep: Long, kind: Int, payload: ByteArray): Boolean {
        for (round in 0 until SEND_ROUNDS) {
            val st = ctx.st
            if (st.status != GroupV2Status.ACTIVE || !alive(ep) || ctx.dead) return false
            if (st.relayBehind && !st.isAdmin) return false
            val sealed = GroupV2Crypto.sealMessage(ctx.gidBytes, ctx.chains, ctx.pairCache(), kind, 0L, payload)
                as? GroupV2SealResult.Sealed ?: return false
            if (!commit(ctx, ep)) return false
            checkpoint("tags.sealed")
            val r = retrying(ep) { api.post(st.groupId, st.ownSlot, st.memberCap, sealed.version, sealed.blob, noPush = true) }
            when (r) {
                is RelayGroupResult.Ok -> return true
                is RelayGroupResult.Conflict -> {
                    val v = r.version ?: return false
                    if (v < ctx.st.version) return false
                    val f = advance(ctx, ep, v, null, guardQueued = true)
                    if (f != Fetch.ACCEPTED && f != Fetch.STALE) return false
                }
                else -> return false
            }
        }
        return false
    }

    /** Contract 6.3 / revision 7: kinds that are never shown and never unread (tags, ask, next key). */
    private fun isSilentKind(kind: Int): Boolean =
        kind == GroupV2Wire.KIND_CONTACT_TAGS || kind == GroupV2Wire.KIND_ASK_TAGS || kind == GroupV2Wire.KIND_NEXT_KEY

    /** Test seam: [keyUsable] for [pk] on this admin's record of [groupId] (a fresh request stands in for `q`). */
    internal fun memberKeyUsableForTest(groupId: String, pk: ByteArray): Boolean =
        withGroup(groupId, false) { ctx, _ -> keyUsable(ctx, pk, GroupV2KeyReq(ByteArray(GroupV2Wire.PUB_BYTES), "", 0L, 0L, null, 0L, false)) }

    /** Test seam: posts a crafted kind-4 / kind-5 message as this phone (a member forging another's tags). */
    internal fun postSilentForTest(groupId: String, kind: Int, payload: ByteArray): Boolean =
        withGroup(groupId, false) { ctx, ep -> postSilentLocked(ctx, ep, kind, payload) }

    /** Test seam: the kind-4 payload this phone would post in [groupId] now (nothing is sent). */
    internal fun tagsPayloadForTest(groupId: String): ByteArray? =
        withGroup<ByteArray?>(groupId, null) { ctx, _ -> buildTagsPayload(ctx) }

    /** A Fisher–Yates shuffle driven by the secure random source. */
    private fun <T> secureShuffle(list: MutableList<T>) {
        for (i in list.size - 1 downTo 1) {
            val r = generateSecureRandom(4)
            val x = ((r[0].toLong() and 0xFF) shl 24) or ((r[1].toLong() and 0xFF) shl 16) or ((r[2].toLong() and 0xFF) shl 8) or (r[3].toLong() and 0xFF)
            val j = (x % (i + 1)).toInt()
            val t = list[i]; list[i] = list[j]; list[j] = t
        }
    }

    /**
     * Contract 6.3 kind-4 payload: a fresh nonce, then one tag per contact (`HMAC(sharedSecret,
     * "RG2C" ‖ groupId ‖ ownPub ‖ nonce)[0..8]`), padded with random tags to a multiple of 16 (at
     * least 16), shuffled. The nonce makes every tag of a post new (review 2026-11-30, finding 7): two
     * posts cannot be intersected to the exact number of contacts. A phone with more contacts than
     * one message carries sends a random subset ([GroupV2Wire.MAX_CONTACT_TAGS]).
     */
    private fun buildTagsPayload(ctx: Ctx): ByteArray? {
        val contacts = try { vault.getAllContacts() } catch (e: Exception) {
            platformLogWarn(TAG, "contacts not readable for tags: ${e::class.simpleName}"); return null
        }
        val tags = ArrayList<ByteArray>()
        val nonce = generateSecureRandom(GroupV2Wire.CONTACT_TAG_NONCE_BYTES)
        try {
            val chosen = if (contacts.size > GroupV2Wire.MAX_CONTACT_TAGS) contacts.shuffled().take(GroupV2Wire.MAX_CONTACT_TAGS) else contacts
            for (c in chosen) GroupV2Crypto.contactTag(c.sharedSecret, ctx.gidBytes, ctx.st.ownPub, nonce)?.let { tags.add(it) }
        } finally {
            for (c in contacts) c.sharedSecret.secureWipe()
        }
        val step = GroupV2Wire.CONTACT_TAG_STEP
        val n = (((tags.size + step - 1) / step) * step).coerceIn(step, GroupV2Wire.MAX_CONTACT_TAGS)
        while (tags.size < n) tags.add(generateSecureRandom(GroupV2Wire.CONTACT_TAG_BYTES))
        secureShuffle(tags)
        return GroupV2Wire.encodeContactTags(nonce, tags)
    }

    /**
     * Contract 6.3 sending, the parts that are not spaced: the FIRST tags of a membership (and their
     * retry), the ask when owed (first membership) or once per 24 hours while a member was not heard
     * from. Every later kind 4 — an answer to an ask, a re-send after a contact gain — goes through
     * [serveOwedTags], one group per random gap (review 2026-11-30, finding 6: an attacker who asks
     * in two groups at once no longer gets two answers at once). Nothing is sent while this phone is
     * the only member. Under the group lock.
     */
    private fun tagDutiesLocked(ctx: Ctx, ep: Long) {
        val st = ctx.st
        if (ctx.dead || st.status != GroupV2Status.ACTIVE || st.version == 0) return
        if (st.members.none { !it.pub.contentEquals(st.ownPub) }) return
        val t = now()
        // First membership: no tags sent in this membership yet ([GroupV2State.lastTagsAt] == 0).
        if (st.tagsDueAt != 0L && st.lastTagsAt == 0L && t >= st.tagsDueAt) {
            val payload = buildTagsPayload(ctx)
            if (payload != null && postSilentLocked(ctx, ep, GroupV2Wire.KIND_CONTACT_TAGS, payload) && !ctx.dead) {
                ctx.st.tagsDueAt = 0L
                ctx.st.lastTagsAt = t
                // These tags were built from the current contacts: an owed contact-gain re-send of
                // this group is done too (never the same tags twice).
                ctx.st.tagsOwed = false
                commit(ctx, ep)
                onDiag("tags sent")
            } else if (!ctx.dead && ctx.st.tagsDueAt != 0L) {
                // Not sent (a 429 from a burst of joins, no transport): try again a little later,
                // spread so the members of one group do not all retry in the same minute.
                ctx.st.tagsDueAt = now() + TAGS_RETRY_MIN_MS + (generateSecureRandom(1)[0].toInt() and 0xFF) * 500L
                commit(ctx, ep)
            }
        }
        if (ctx.dead) return
        val c = ctx.st
        val unheard = c.members.any { m -> !m.pub.contentEquals(c.ownPub) && c.heard.none { it.contentEquals(m.pub) } }
        if (c.askDue || (unheard && t - c.lastAskAt >= ASK_REPEAT_MS)) {
            if (postSilentLocked(ctx, ep, GroupV2Wire.KIND_ASK_TAGS, ByteArray(0)) && !ctx.dead) {
                ctx.st.askDue = false
                ctx.st.lastAskAt = t
                commit(ctx, ep)
                onDiag("ask sent")
            }
        }
    }

    /**
     * Contract 6.3 receiving, applied to the LIVE state when a drain is committed (so it lands in the
     * same commit as the chain advance): a kind 5 owes an answer (no sooner than 10 minutes after the
     * last tags, [GroupV2State.tagsDueAt]; it goes out through [serveOwedTags]); a kind 4 from member
     * key P marks P heard and links P to every own contact whose tag for P (with the post's nonce) is
     * in the list (constant-time compare). Never for the own key. True when it changed.
     */
    private fun applySilentLocked(ctx: Ctx, m: GroupV2OpenResult.Message, chains: GroupV2ChainState = ctx.chains): Boolean {
        val st = ctx.st
        val pub = chains.memberPub(m.version, m.senderSlot) ?: return false
        if (pub.contentEquals(st.ownPub)) return false
        return when (m.kind) {
            // Contract revision 7: [pub] says its next key is the payload (recorded; takes effect
            // with the roster that puts it at [pub]'s slot, whichever of the two comes second).
            GroupV2Wire.KIND_NEXT_KEY -> {
                val next = m.payload
                if (next.size != GroupV2Wire.PUB_BYTES || next.contentEquals(pub) || next.contentEquals(st.ownPub)) false
                else recordKeyLink(ctx, pub, next, m.senderSlot)
            }
            GroupV2Wire.KIND_ASK_TAGS -> {
                val due = maxOf(now(), st.lastTagsAt + TAGS_ANSWER_MIN_MS)
                if (st.tagsDueAt == 0L || st.tagsDueAt > due) { st.tagsDueAt = due; true } else false
            }
            GroupV2Wire.KIND_CONTACT_TAGS -> {
                val decoded = GroupV2Wire.decodeContactTags(m.payload) ?: return false
                val tags = decoded.tags
                var changed = false
                if (st.heard.none { it.contentEquals(pub) }) {
                    if (st.heard.size >= GroupV2Store.MAX_HEARD) pruneMemberState(st)
                    if (st.heard.size < GroupV2Store.MAX_HEARD) { st.heard.add(pub.copyOf()); changed = true }
                }
                val contacts = try { vault.getAllContacts() } catch (e: Exception) {
                    platformLogWarn(TAG, "contacts not readable for tags: ${e::class.simpleName}"); return changed
                }
                try {
                    for (c in contacts) {
                        val t = GroupV2Crypto.contactTag(c.sharedSecret, ctx.gidBytes, pub, decoded.nonce) ?: continue
                        try {
                            if (GroupV2Crypto.containsTag(tags, t) && linkContact(st, pub, c.contactId)) changed = true
                        } finally { t.secureWipe() }
                    }
                } finally {
                    for (c in contacts) c.sharedSecret.secureWipe()
                }
                changed
            }
            else -> false
        }
    }

    /**
     * Consumes the contact-gain mark ([GroupV2ContactGain]): every active or joining group becomes
     * owed a tag re-send ([GroupV2State.tagsOwed]); [serveOwedTags] sends them one group at a time.
     * The mark is cleared only when every group took it (a record that cannot be read just now has
     * not), and only if it still holds the value read at the start: a contact gained meanwhile wrote
     * a new value, which stays for the next sweep (review 2026-11-30, finding 11).
     */
    private fun consumeContactGain() {
        val seen = try { vault.getMeta(GroupV2MetaKeys.CONTACTS_GAINED) } catch (_: Exception) { null } ?: return
        var all = true
        for (gid in store.groupIds()) {
            val ok = withGroup(gid, false) { ctx, ep ->
                val st = ctx.st
                if (st.status != GroupV2Status.ACTIVE && st.status != GroupV2Status.JOINING) return@withGroup true
                if (st.tagsOwed) return@withGroup true
                st.tagsOwed = true
                commit(ctx, ep)
            }
            if (!ok) all = false
        }
        if (!all) return
        try {
            if (vault.getMeta(GroupV2MetaKeys.CONTACTS_GAINED) == seen) vault.deleteMeta(GroupV2MetaKeys.CONTACTS_GAINED)
        } catch (_: Exception) { }
    }

    /** A uniform value in `0 until n` from 63 secure random bits (bias at most n / 2^63). */
    private fun secureUniform(n: Long): Long {
        if (n <= 1L) return 0L
        val b = secureRandom(8)
        var x = 0L
        for (i in 0 until 8) x = (x shl 8) or (b[i].toLong() and 0xFF)
        b.secureWipe()
        return (x and Long.MAX_VALUE) % n
    }

    /**
     * Owed and able to post its tags now (no network): a contact-gain re-send ([GroupV2State.tagsOwed]),
     * or an answer to an ask whose 10-minute bound has passed ([GroupV2State.tagsDueAt] after the
     * membership's first tags; before them [tagDutiesLocked] sends at once).
     */
    private fun owedServable(st: GroupV2State, t: Long): Boolean {
        val asked = st.tagsDueAt != 0L && st.lastTagsAt != 0L && t >= st.tagsDueAt
        return (st.tagsOwed || asked) && st.status == GroupV2Status.ACTIVE && st.version != 0 &&
            st.members.any { !it.pub.contentEquals(st.ownPub) } && !(st.relayBehind && !st.isAdmin)
    }

    /**
     * Contract 6.3, every kind 4 after a membership's first (contact-gain re-sends, answers to asks):
     * picks ONE owed group — while the gap ([GroupV2MetaKeys.TAG_GAP_UNTIL]) runs, only the group
     * served last (RAM; unknown after a restart or lock = none) may be picked, since posts of one
     * member key in one group link nothing; among those allowed, the oldest group whose introduction
     * finished ([introductionFinished]), else one uniformly at random (secure random) — and sends its
     * tags. The gap end (now + a draw uniform in [TAG_GAP_MIN_MS]..[TAG_GAP_MAX_MS], never earlier than
     * a gap still running) is written BEFORE the post, so a kill after the relay took it can never let
     * another group go at once; a failed post puts the previous end back (a failed send keeps the
     * group owed and starts no gap). An unreadable gap sends nothing.
     */
    private fun serveOwedTags() {
        val t = now()
        val raw = try { vault.getMeta(GroupV2MetaKeys.TAG_GAP_UNTIL) } catch (_: Exception) { return }
        var until = raw?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
        if (until > t + TAG_GAP_MAX_MS) {
            // The clock went back: never wait longer than one whole gap from now.
            until = t + TAG_GAP_MAX_MS
            try { vault.putMeta(GroupV2MetaKeys.TAG_GAP_UNTIL, until.toString()) } catch (_: Exception) { return }
        }
        val running = until > t
        val owed = store.groupIds().filter { gid -> withGroup(gid, false) { ctx, _ -> owedServable(ctx.st, t) } }
        if (owed.isEmpty()) {
            // A spent gap names when the last re-send went out: not kept longer than needed.
            if (!running && raw != null) try { vault.deleteMeta(GroupV2MetaKeys.TAG_GAP_UNTIL) } catch (_: Exception) { }
            return
        }
        // While a gap runs only the group served last may post again: posts of one member key in ONE
        // group link nothing, so a joiner's ask (or an introduction's tags) there is answered without
        // the hour's wait. Every other group waits. After a restart or a lock the last-served group
        // is unknown, so the gap holds every group.
        val last = mapLock.withLock { lastTagsServed }
        val candidates = if (running) owed.filter { it == last } else owed
        if (candidates.isEmpty()) return
        val first = mapLock.withLock { tagsFirst.firstOrNull { it in candidates } }
        val gid = first ?: candidates[secureUniform(candidates.size.toLong()).toInt()]
        val gap = TAG_GAP_MIN_MS + secureUniform(TAG_GAP_MAX_MS - TAG_GAP_MIN_MS + 1)
        // A post in the last-served group never lets the other groups go earlier: the later end wins.
        val newUntil = if (running) maxOf(until, t + gap) else t + gap
        try { vault.putMeta(GroupV2MetaKeys.TAG_GAP_UNTIL, newUntil.toString()) } catch (e: Exception) {
            platformLogWarn(TAG, "tag gap not persisted: ${e::class.simpleName}"); return
        }
        val sent = withGroup(gid, false) { ctx, ep ->
            if (ctx.dead || !owedServable(ctx.st, t)) return@withGroup false
            val payload = buildTagsPayload(ctx) ?: return@withGroup false
            if (!postSilentLocked(ctx, ep, GroupV2Wire.KIND_CONTACT_TAGS, payload) || ctx.dead) return@withGroup false
            ctx.st.tagsOwed = false
            ctx.st.lastTagsAt = t
            // The same tags answer a pending ask / first-membership send too: not sent twice.
            ctx.st.tagsDueAt = 0L
            commit(ctx, ep)
            mapLock.withLock { tagsFirst.remove(ctx.st.groupId); lastTagsServed = ctx.st.groupId }
            onDiag("tags re-sent")
            true
        }
        if (!sent) {
            // Nothing went out: no new gap — the one that was running (if any) stays as it was
            // (best effort; a failed write only delays the next try).
            try {
                if (running) vault.putMeta(GroupV2MetaKeys.TAG_GAP_UNTIL, until.toString())
                else vault.deleteMeta(GroupV2MetaKeys.TAG_GAP_UNTIL)
            } catch (_: Exception) { }
        }
    }

    /**
     * Contract 6.3 / unread: a delivery inbox's peek counts every queued blob, contact tags and asks
     * included, and those are never unread. Leases the inbox, takes the tag / ask blobs (and blobs
     * that can only be dropped) that no shown message of the same sender is queued before, applies
     * them, acknowledges only those and releases the rest at once. Never touches a blob that would
     * be shown, never advances the roster. Returns what is left queued, null when unknown.
     *
     * Out of the group (removed, needs a new invite) a blob that needs a newer roster can never be
     * opened by this identity: the roster cannot be fetched any more. Such a blob is left where it is
     * (released, never acknowledged: "removed" may be a relay that did not know its groups for a
     * while, review S-H1) and is not counted in [GroupV2Left.showable], so it raises no unread dot
     * and no wake banner. It lapses with its TTL.
     * Blocking (relay) — background only.
     */
    fun absorbSilent(groupId: String): GroupV2Left? = withGroup<GroupV2Left?>(groupId, null) { ctx, ep -> absorbSilentLocked(ctx, ep, oneAttempt = false) }

    /**
     * [absorbSilent] for the iOS push wake (a short OS budget): never waits for the group's lock (an
     * operation holding it may sit in a relay call over Tor for a minute) and tries the lease once.
     * Null = not done (busy, no answer, vault refused): the caller counts the plain peek instead.
     */
    fun absorbSilentNow(groupId: String): GroupV2Left? = withGroupIfFree<GroupV2Left?>(groupId, null) { ctx, ep -> absorbSilentLocked(ctx, ep, oneAttempt = true) }

    private fun absorbSilentLocked(ctx: Ctx, ep: Long, oneAttempt: Boolean): GroupV2Left? {
        val st = ctx.st
        // REMOVED / NEEDS_INVITE too: a re-accept waits for the old inbox to be read, and blobs that
        // are never shown must not hold it up. Never while joining, leaving or dissolving.
        if (st.status != GroupV2Status.ACTIVE && st.status != GroupV2Status.REMOVED && st.status != GroupV2Status.NEEDS_INVITE) return null
        val active = st.status == GroupV2Status.ACTIVE
        val inbox = st.inboxId ?: return null
        val rc = st.readCap ?: return null
        // In the group: the look is noted durably BEFORE its lease, so a session that ends before the
        // settlement does not leave the next one reading the relay's "0 pending" as "nothing waits"
        // (see [noteLookBegun]). Kept on every exit below that did not see the lease settled.
        val noted = if (active) st.groupId else null
        // An earlier look's note that still ran on this inbox (0 = none); handed back by a settlement
        // of this look that leaves nothing queued (see [noteLookSettled]).
        val earlier = if (noted != null) noteLookBegun(noted, inbox, ep) ?: return null else 0L
        // As in [drainLocked]: an attempt whose answer was lost may have leased blobs at the relay, and
        // the attempt after it is then served without them (an empty inbox, or only what came since).
        var answerLost = false
        var tries = 0
        val r = if (oneAttempt) api.lease(inbox, rc) else retrying {
            // Each further attempt is a request of its own, up to a transport timeout after the one
            // before it: the note's time starts again with it (review of 6398d5e).
            // A note that cannot be renewed (the session ended, the vault refused) covers no further
            // lease: the retry is not sent, and the look ends as the attempt before it did.
            if (tries++ > 0 && noted != null && !noteLookRetried(noted, inbox, ep)) RelayGroupResult.Transport
            else api.lease(inbox, rc).also { if (it is RelayGroupResult.Transport) answerLost = true }
        }
        // The group whose note a settlement below may take back: none after a lost answer (the
        // answer that did arrive says nothing about the lease of the one that did not).
        val look = if (answerLost) null else noted
        val lb = when (r) {
            is RelayGroupResult.Ok -> r.value
            RelayGroupResult.Transport -> { ctx.leaseUnknownUntil = now() + LEASE_UNKNOWN_MS; return null }
            // The relay answered and leased nothing.
            else -> { if (look != null) noteLookSettled(look, inbox, ep, earlier); return null }
        }
        if (lb.blobs.isEmpty()) {
            if (look != null) noteLookSettled(look, inbox, ep, earlier)
            return GroupV2Left(0, 0, active, inbox)
        }
        val token = lb.token
        val ids = lb.ids
        // Noted at once (durably when out of the group): a lock between here and the settlement
        // must not make the next session forget it (review 7baa237).
        if (token != null) noteLeaseOut(inbox, token, fenceGroup = if (!active) st.groupId else null)
        // Only a leased fetch with blob ids can take some blobs and leave the rest. (A relay without
        // leases deletes at fetch; group relays always lease — nothing is taken then, see below.)
        // Blobs without a usable token (a relay that deleted at fetch, or a token that does not
        // parse): nothing can be released, and nothing says the relay holds no lease on them. The
        // note stays; a later look that settles, or a screen drain, drops it.
        if (token == null || ids == null) {
            if (token != null) settleAbsorbLease(ctx, ep, inbox, rc, token, emptyList(), look, earlier)
            return GroupV2Left(lb.blobs.size, lb.blobs.size, active, inbox)
        }
        // [earlier] goes back on every settlement below unless this look left a message it OPENED
        // as one that is shown ([held]) queued: only such a blob makes a peek count something on its
        // own, the loud count included (review of 7cb6f088). A queued tag / ask / next key (kept
        // behind a newer roster), or a blob nobody looked at, says nothing about a message an
        // earlier, unsettled lease may still hide; keeping that deadline only keeps a dot of 1
        // against a peek of 0 until it passes.
        val copy = ctx.chains.deepCopy() ?: run { settleAbsorbLease(ctx, ep, inbox, rc, token, emptyList(), look, earlier); return null }
        val take = ArrayList<Int>()
        val held = HashSet<Int>()
        // Format 8: (sender slot, version) of every shown message this look opened and leaves queued.
        val lifeSigns = ArrayList<Pair<Int, Int>>()
        // Out of the group: blobs that need a roster this identity can no longer fetch (never shown).
        var unopenable = 0
        try {
            for (i in lb.blobs.indices) {
                val blob = lb.blobs[i]
                val sender = GroupV2Wire.decodeMessageBlob(blob)?.senderSlot
                if (sender != null && sender in held) {
                    // Never taken (it waits behind a shown message of the same sender), but an admin
                    // still counts it as a sign of life: opened on the copy only.
                    if (active && st.isAdmin) (GroupV2Crypto.openMessage(ctx.gidBytes, blob, copy, ctx.keysFor, now()) as? GroupV2OpenResult.Message)?.let {
                        lifeSigns.add(it.senderSlot to it.version); it.payload.secureWipe()
                    }
                    continue
                }
                when (val res = GroupV2Crypto.openMessage(ctx.gidBytes, blob, copy, ctx.keysFor, now())) {
                    // A member fetches the roster in its next drain: everything from here on waits
                    // for that. Out of the group there is no such drain; the rest is still looked at
                    // (the same rule as the screen drain, see drainLocked).
                    is GroupV2OpenResult.NeedRoster -> if (active) break else unopenable++
                    is GroupV2OpenResult.Drop -> take.add(i)
                    is GroupV2OpenResult.Message -> {
                        if (isSilentKind(res.kind)) take.add(i)
                        else { held.add(res.senderSlot); lifeSigns.add(res.senderSlot to res.version) }
                        res.payload.secureWipe()
                    }
                }
            }
        } finally {
            copy.wipe()
        }
        // Format 8, the admin: a message this look opened (authenticated by its tag) is its sender's
        // sign of life, as in a screen drain: the deadline a message gives is bounded by its version's
        // install (`min(now, install + 48 h) + 30 d`), so counting one the relay serves again gains
        // nothing. Without this an admin who does not open the group would remove members whose
        // posts wait in its inbox, and a silent sign of life ([v3LifeDueLocked]), which a look takes
        // off before any screen drain sees it, would never count.
        var alive = false
        if (active) for ((slot, v) in lifeSigns) if (v3SignOfLife(ctx, slot, v)) alive = true
        if (take.isEmpty()) {
            if (alive) commit(ctx, ep)
            settleAbsorbLease(ctx, ep, inbox, rc, token, emptyList(), look, if (held.isEmpty()) earlier else 0L)
            noteUnreadableLeft(ctx, active, lb.blobs.size, unopenable)
            return GroupV2Left(lb.blobs.size, lb.blobs.size - unopenable, active, inbox, opened = held.isNotEmpty())
        }
        var changed = alive
        for (i in take) {
            val r = GroupV2Crypto.openMessage(ctx.gidBytes, lb.blobs[i], ctx.chains, ctx.keysFor, now())
            if (r.stateChanged) changed = true
            if (r is GroupV2OpenResult.Message) {
                if (applySilentLocked(ctx, r)) changed = true
                if (active && v3SignOfLife(ctx, r.senderSlot, r.version)) changed = true
                r.payload.secureWipe()
            }
        }
        if (changed && !commit(ctx, ep)) { settleAbsorbLease(ctx, ep, inbox, rc, token, emptyList(), look, earlier); return null }
        if (!alive(ep)) return null
        val queued = lb.blobs.size - take.size
        // Production report 2026-12-08: the app was closed while this look's acknowledgement was
        // under way. The relay took it, the answer came 0.16 s after the session had ended, the
        // note stayed, and the next unlock (55 s later) showed a dot on a group with nothing to
        // read. The lease ANSWER already says what this look's lease can hide: when every blob it
        // served was taken (a tag, an ask, a next key, a drop), nothing of it is ever shown,
        // whether or not the relay gets the acknowledgement (blobs that come back after a lost
        // one are quiet and are taken again). So the note is settled here, before the request,
        // exactly as the relay's answer would settle it. Not after a lost answer ([look] is null
        // then), and not with a blob left queued: that lease hides something this look did not
        // take, and the note waits for the relay's answer as before.
        if (queued == 0 && look != null) noteLookSettled(look, inbox, ep, earlier)
        settleAbsorbLease(ctx, ep, inbox, rc, token, take.map { ids[it] }, look, if (queued == 0 || held.isEmpty()) earlier else 0L)
        noteUnreadableLeft(ctx, active, queued, unopenable)
        return GroupV2Left(queued, queued - unopenable, active, inbox, taken = take.size, opened = held.isNotEmpty())
    }

    /**
     * Review 2026-11-30, finding 4: out of the group, when every blob left is one this identity can
     * never open, say so ([Ctx.unreadableLeft]) as a screen drain does, so a re-accept
     * ([acceptInvite]) does not wait for a drain that could show nothing. Anything else left (a
     * blob that may still be shown, or one this pass did not look at) makes it unknown (-1).
     */
    private fun noteUnreadableLeft(ctx: Ctx, active: Boolean, queued: Int, unopenable: Int) {
        if (active) return
        ctx.unreadableLeft = if (queued == unopenable) unopenable else -1
    }

    // ================================================================ group introductions (6.4)

    /**
     * Under [mapLock], RAM: groups whose introduction finished since the last owed-tag re-send there
     * (oldest first). [serveOwedTags] serves them before the random pick, so the two new contacts
     * find each other's name in that group soon (the link comes from the tags only, finding 2). Lost
     * with the session: the re-send still goes, at the random pick's turn.
     */
    private val tagsFirst = LinkedHashSet<String>()

    /**
     * Under [mapLock], RAM: the group whose spaced kind 4 went out last ([serveOwedTags]). While the
     * gap runs it alone may post again. Null (unknown) after a restart or a lock: the gap then holds
     * every group. [GroupV2MetaKeys.TAG_GAP_UNTIL] still names no group.
     */
    private var lastTagsServed: String? = null

    /**
     * Admin (contract 6.4): starts the owed introductions of [groupId] — for each member that a
     * committed roster made active for the first time, one introduction to every other active member
     * that is one of this phone's contacts. Read under the lock, started outside it, settled under it.
     */
    private fun startDueIntroductions(groupId: String) {
        val intro = introductions ?: return
        class Pair2(val n: ByteArray, val cn: String, val x: ByteArray, val cx: String)
        val work = ArrayList<kotlin.Pair<ByteArray, List<Pair2>>>()
        val done = ArrayList<ByteArray>()
        withGroup(groupId, Unit) { ctx, _ ->
            val st = ctx.st
            if (!st.isAdmin || st.status != GroupV2Status.ACTIVE || st.introsDue.isEmpty()) return@withGroup
            for (n in st.introsDue) {
                val cn = contactFor(st, n)?.takeIf { existingAlias(it) != null }
                if (cn == null || st.members.none { it.pub.contentEquals(n) } || isRemoving(st, n)) { done.add(n.copyOf()); continue }
                val list = ArrayList<Pair2>()
                for (m in st.members) {
                    if (m.pub.contentEquals(st.ownPub) || m.pub.contentEquals(n) || isRemoving(st, m.pub)) continue
                    val cx = contactFor(st, m.pub)?.takeIf { existingAlias(it) != null } ?: continue
                    if (cx == cn) continue
                    list.add(Pair2(n.copyOf(), cn, m.pub.copyOf(), cx))
                }
                work.add(n.copyOf() to list)
            }
        }
        for ((n, pairs) in work) {
            var finished = true
            for (p in pairs) {
                when (try { intro.start(groupId, p.cn, p.n, p.cx, p.x) } catch (_: Exception) { GroupV2IntroStart.RETRY }) {
                    GroupV2IntroStart.STARTED, GroupV2IntroStart.NEVER -> Unit
                    // 6.4: a join that would go over the admin's 512 starts none for the pairs that do not fit.
                    GroupV2IntroStart.FULL -> break
                    // No transport: the member stays owed; a started pair is not started twice (ReferralManager dedupes).
                    GroupV2IntroStart.RETRY -> { finished = false; break }
                }
            }
            if (finished) done.add(n)
        }
        if (done.isEmpty()) return
        withGroup(groupId, Unit) { ctx, ep ->
            if (ctx.st.introsDue.removeAll { d -> done.any { it.contentEquals(d) } }) commit(ctx, ep)
        }
    }

    /**
     * Contract 6.4 / ReferralManager: an introduction of [groupId] finished. Nothing is linked here
     * (review 2026-11-30, finding 2): [memberPub] is the admin's claim, and nothing proves that the
     * party the introduction paired this phone with holds that member key. Both sides gained a
     * contact and send their tags again; a tag that matches is the proof, and links. This only puts
     * [groupId] first in line for that re-send. Never blocks.
     */
    override fun introductionFinished(groupId: String, memberPub: ByteArray, contactId: String) {
        if (!GroupV2Store.isGroupId(groupId)) return
        mapLock.withLock {
            tagsFirst.remove(groupId)
            if (tagsFirst.size >= MAX_TAGS_FIRST) tagsFirst.remove(tagsFirst.first())
            tagsFirst.add(groupId)
        }
    }

    /**
     * Contract 6.4: may a group offer for [memberPub] of [groupId] be taken from [introducerContactId]?
     * Only from the contact linked to the group's admin, for a group this phone holds as a member or
     * joiner, and never for the own key. Reads committed state only (no group lock).
     *
     * A parked invite alone no longer admits an offer (review 2026-11-30, finding 1): it may be a
     * forgery by a contact who knows the group id (review K-L1), and nothing legitimate needs it —
     * the admin introduces a newcomer only after a roster it committed lists it, which needs the
     * newcomer's join, whose accept wrote the record first.
     */
    override fun admitGroupOffer(groupId: String, memberPub: ByteArray, introducerContactId: String): Boolean = guard(false) {
        if (!GroupV2Store.isGroupId(groupId) || memberPub.size != GroupV2Wire.PUB_BYTES) return@guard false
        val v = viewOf(groupId) ?: return@guard false
        if (v.status != GroupV2Status.ACTIVE && v.status != GroupV2Status.JOINING) return@guard false
        if (memberPub.contentEquals(v.ownPub)) return@guard false
        v.adminLink == introducerContactId
    }

    /**
     * Contract 6.4: what to do now with a group offer for [memberPub] of [groupId]:
     *  * DROP — the group is gone here (left, removed, never joined), [introducerContactId] is not
     *    the contact linked to the group's admin, or the member is already linked to a contact (the
     *    offer goes locally, like a decline; nothing is sent);
     *  * HOLD — the member is not yet in an accepted roster, or not heard from (6.3), or the record
     *    cannot be read just now;
     *  * AUTO_ACCEPT — the member was in the first roster this phone accepted (accepting the invite was the yes);
     *  * SHOW — the member joined later: the user is asked.
     */
    override fun decideGroupOffer(groupId: String, memberPub: ByteArray, introducerContactId: String): GroupOfferDecision = guard(GroupOfferDecision.HOLD) {
        if (!GroupV2Store.isGroupId(groupId) || memberPub.size != GroupV2Wire.PUB_BYTES) return@guard GroupOfferDecision.DROP
        val v = viewOf(groupId)
        if (v == null) {
            // Unreadable or undecodable: ambiguous — keep the offer. Positively absent: drop it.
            return@guard if (store.hasGroup(groupId)) GroupOfferDecision.HOLD else GroupOfferDecision.DROP
        }
        when (v.status) {
            GroupV2Status.ACTIVE, GroupV2Status.JOINING -> Unit
            else -> return@guard GroupOfferDecision.DROP
        }
        // Contract 6.4: only the contact linked to the group's admin introduces. Checked again here,
        // not only at receipt: an offer admitted before this phone held the group (on the strength of
        // an invite parked from the same contact, possibly a forged one, review K-L1) or made by an
        // admin from before a hand-off is dropped (review 2026-11-30, finding 1).
        if (v.adminLink != introducerContactId) return@guard GroupOfferDecision.DROP
        if (memberPub.contentEquals(v.ownPub)) return@guard GroupOfferDecision.DROP
        // Contract revision 7: an offer names the key the member had when it was introduced; a
        // confirmed renewal since then leads to the key it has now.
        val key = latestKey(memberPub, v.lineage)
        if (key.contentEquals(v.ownPub)) return@guard GroupOfferDecision.DROP
        val link = v.links.firstOrNull { it.pub.contentEquals(key) }?.contactId
        if (existingAlias(link) != null) return@guard GroupOfferDecision.DROP
        if (v.members.none { it.pub.contentEquals(key) }) return@guard GroupOfferDecision.HOLD
        if (v.heard.none { it.contentEquals(key) }) return@guard GroupOfferDecision.HOLD
        if (v.firstMembers.any { it.contentEquals(key) }) GroupOfferDecision.AUTO_ACCEPT else GroupOfferDecision.SHOW
    }

    /** The group's name as this phone shows it (for the introduction dialog); null when unknown. */
    override fun groupNameFor(groupId: String): String? = guard(null) {
        viewOf(groupId)?.name ?: inviteLock.withLock { store.loadInvites(now()) }.firstOrNull { it.groupId == groupId }?.name?.let { sanitizeGroupV2Display(it) }
    }

    // ================================================================ read-only surface

    /** True when [groupId] is a v2 group on this phone. An unreadable record counts as v2 (never misroute to v1). */
    fun isV2(groupId: String): Boolean {
        if (!GroupV2Store.isGroupId(groupId)) return false
        if (mapLock.withLock { cache.containsKey(groupId) }) return true
        return store.hasGroup(groupId)
    }

    /**
     * The members as the screens show them, names drawn now (contract 6.2: a contact rename shows at
     * once). Never waits for an operation on the group (see [View]).
     */
    fun memberNames(groupId: String): List<GroupV2MemberInfo> {
        val v = viewOf(groupId) ?: return emptyList()
        return v.members.map { m ->
            if (m.isSelf) GroupV2MemberInfo(m.slot, platformString(MEMBER_SELF_KEY), groupV2MemberId(m.pub), m.isAdmin, true, null, null)
            else {
                val d = drawName(groupId, m.pub, m.slot, m.link, v.lineage)
                GroupV2MemberInfo(m.slot, d.name, groupV2MemberId(m.pub), m.isAdmin, false, d.contactId, d.offerAlias)
            }
        }
    }

    /**
     * G-01: the members whose removal is under way (recorded, roster without them not yet installed),
     * drawn like [memberNames]. Empty on a non-admin phone.
     */
    fun membersBeingRemoved(groupId: String): List<GroupV2MemberInfo> {
        val v = viewOf(groupId) ?: return emptyList()
        return v.removing.map { m ->
            val d = drawName(groupId, m.pub, m.slot, m.link, v.lineage)
            GroupV2MemberInfo(m.slot, d.name, groupV2MemberId(m.pub), m.isAdmin, false, d.contactId, d.offerAlias)
        }
    }

    /**
     * Admin only: the members to invite again (spec 4 rule 6) — left out of a roster because the
     * admin held no usable chain for them, or dropped because the relay lost their slot — that are
     * linked to a contact of this phone (the invite goes over the 1:1 channel), drawn like
     * [memberNames]. A new invite to that contact clears the mark. Read from the published view.
     */
    fun membersToInviteAgain(groupId: String): List<GroupV2MemberInfo> {
        val v = viewOf(groupId) ?: return emptyList()
        if (!v.isAdmin) return emptyList()
        return v.lost.mapNotNull { m ->
            val d = drawName(groupId, m.pub, m.slot, m.link, v.lineage)
            val cid = d.contactId ?: return@mapNotNull null
            if (cid in v.invited) return@mapNotNull null
            GroupV2MemberInfo(m.slot, d.name, groupV2MemberId(m.pub), false, false, cid, d.offerAlias)
        }.distinctBy { it.contactId }
    }

    /**
     * Format 8, the outgoing admin: the successor of the open hand-off (13.6), drawn like
     * [memberNames]; null without one (and on every other phone). While it is set the membership
     * is frozen: invites, removals and another hand-off are refused until it ends or is cancelled
     * ([cancelAdminHandoff]). Read from the published view.
     */
    /**
     * Format 8, the admin: a hand-off is open (13.6), so the membership is frozen and
     * [cancelAdminHandoff] applies — true also when its successor is no longer listed
     * ([adminHandoffPending] is then null). Read from the published view.
     */
    fun adminHandoffOpen(groupId: String): Boolean = viewOf(groupId)?.handoffOpen == true

    fun adminHandoffPending(groupId: String): GroupV2MemberInfo? {
        val v = viewOf(groupId) ?: return null
        val m = v.handoffTo ?: return null
        val d = drawName(groupId, m.pub, m.slot, m.link, v.lineage)
        return GroupV2MemberInfo(m.slot, d.name, groupV2MemberId(m.pub), false, false, d.contactId, d.offerAlias)
    }

    /** The status line of the group. Never waits for an operation on the group (see [View]). */
    fun groupStatus(groupId: String): GroupV2GroupStatus {
        val v = viewOf(groupId) ?: return GroupV2GroupStatus(GroupV2StatusKind.UNKNOWN, 0, emptyList())
        return GroupV2GroupStatus(v.statusKind, v.notReceiving, v.lost.map { drawName(groupId, it.pub, it.slot, it.link).name }, v.shutOut)
    }

    /**
     * The e2e debug hook `debug_v3_group_state` (e2e-tests/helpers/V3Contract.ts): exactly
     * `format=8;role=admin|member;chain=1|0;members=<n>`, or null for an unknown group. Read from the published view (never waits for the group's lock).
     */
    fun debugV3GroupState(groupId: String): String? = viewOf(groupId)?.v3State

    private fun statusKindOf(st: GroupV2State): GroupV2StatusKind = when (st.status) {
        GroupV2Status.ACTIVE -> if (st.relayBehind && !st.isAdmin) GroupV2StatusKind.WAITING_FOR_ADMIN else GroupV2StatusKind.OK
        GroupV2Status.JOINING -> GroupV2StatusKind.JOINING
        GroupV2Status.REMOVED -> GroupV2StatusKind.REMOVED
        GroupV2Status.NEEDS_INVITE -> GroupV2StatusKind.NEEDS_NEW_INVITE
        GroupV2Status.LEAVING, GroupV2Status.DISSOLVING -> GroupV2StatusKind.LEAVING
    }

    private fun statusOf(st: GroupV2State?): GroupV2GroupStatus {
        if (st == null) return GroupV2GroupStatus(GroupV2StatusKind.UNKNOWN, 0, emptyList())
        return GroupV2GroupStatus(statusKindOf(st), st.notReceiving, st.lost.map { drawName(st.groupId, it.pub, it.slot, contactFor(st, it.pub)).name }, st.v3?.shutOut == true)
    }

    /**
     * The groups this phone has decided to leave or end (LEAVING / DISSOLVING) whose relay
     * half is not finished. Read from the committed records without taking any group's
     * lock, so a screen can ask while a leave is in flight.
     */
    fun leavingGroupIds(): Set<String> = guard(emptySet()) {
        val out = LinkedHashSet<String>()
        for (gid in store.groupIds()) {
            val s = (store.readGroup(gid) as? GroupV2Read.Present)?.state ?: continue
            try {
                if (s.status == GroupV2Status.LEAVING || s.status == GroupV2Status.DISSOLVING) out.add(gid)
            } finally { s.wipe() }
        }
        out
    }

    /**
     * Admin: the contacts with an open, unanswered invite to [groupId] (reserved or being
     * reserved, no g2join yet). Read from the committed record without the group's lock.
     */
    fun openInvites(groupId: String): List<String> = guard(emptyList()) {
        val s = (store.readGroup(groupId) as? GroupV2Read.Present)?.state ?: return@guard emptyList()
        try { s.invites.filter { it.stage < GroupV2InviteRec.STAGE_REPORTED }.map { it.contactId } } finally { s.wipe() }
    }

    /**
     * Admin: the contacts invited to [groupId] who are in no roster yet, oldest invite first, for
     * the member list on the group's screen. Unlike [openInvites] it keeps an invite whose join has
     * arrived until the roster that carries the member is out, so the row does not disappear and
     * come back as a member; an invite being withdrawn is left out. An invite that could not be
     * sent yet (no relay, no channel to the contact) is listed too: the admin has invited, and the
     * sweep keeps trying. Read from the published view like [memberNames] (the screen asks every
     * two seconds): never a group lock, and no decode of the group record.
     */
    fun invitedContacts(groupId: String): List<String> = viewOf(groupId)?.invited ?: emptyList()

    /** Every delivery inbox this phone owns (push registration, batch peek, wipe, device move). */
    fun deliveryInboxes(): List<GroupV2Inbox> = guard(emptyList()) {
        val out = ArrayList<GroupV2Inbox>()
        for (gid in store.groupIds()) {
            val s = (store.readGroup(gid) as? GroupV2Read.Present)?.state ?: continue
            try {
                val ib = s.inboxId; val rc = s.readCap
                val absorbable = s.status == GroupV2Status.ACTIVE || s.status == GroupV2Status.REMOVED || s.status == GroupV2Status.NEEDS_INVITE
                if (ib != null && rc != null) out.add(GroupV2Inbox(gid, ib, rc, GroupV2InboxRole.MEMBER, s.status == GroupV2Status.ACTIVE, absorbable))
                val h = s.heal
                if (h?.inboxId != null && h.readCap != null) out.add(GroupV2Inbox(gid, h.inboxId!!, h.readCap!!, GroupV2InboxRole.HEALING))
            } finally {
                s.wipe()
            }
        }
        for (op in store.loadCreates()) {
            try {
                val ib = op.inboxId; val rc = op.readCap
                if (ib != null && rc != null) out.add(GroupV2Inbox(null, ib, rc, GroupV2InboxRole.CREATING))
            } finally { op.ownPriv.secureWipe() }
        }
        out
    }

    /** Every group id with a record. */
    fun recordedGroupIds(): List<String> = guard(emptyList()) { store.groupIds() }

    /**
     * What a post-move pass must account for: [groupIds] = the records that decode (the admin
     * rotation's worklist: a record that does not decode can never be loaded and must not block the
     * rest, review 7baa237), their member / healing delivery inboxes, and a [fingerprint] of every
     * listed record and inbox (undecodable ones included).
     */
    internal class MoveInventory(val groupIds: List<String>, val inboxes: List<GroupV2Inbox>, val fingerprint: String)

    /**
     * Review b6d61a4 / 7baa237 (P1): the post-move inventory, complete or nothing, as far as this
     * phone can tell. Null when the key scan failed, did not list [mustList] (a key the caller just
     * read: on iOS a failed query comes back as an empty or shortened result, not an error), or a
     * listed record could not be read (or read as absent), or a group row's relay-group record reads
     * but the scan did not list it. The caller also requires two passes to agree ([fingerprint])
     * before it acts on it.
     */
    internal fun moveInventory(mustList: String): MoveInventory? = guard<MoveInventory?>(null) {
        val keys = try { vault.metaKeys() } catch (_: Exception) { return@guard null }
        if (mustList !in keys) return@guard null
        val ids = keys.filter { it.startsWith(GroupV2MetaKeys.STATE_PREFIX) }
            .map { it.removePrefix(GroupV2MetaKeys.STATE_PREFIX) }.filter { GroupV2Store.isGroupId(it) }.sorted()
        // Cross-check from another table: every group row whose relay-group record reads must be in
        // the scan. A scan that silently left a record out is caught here even if it repeats.
        val rows = try { vault.getAllGroups().map { it.groupId } } catch (_: Exception) { return@guard null }
        for (rid in rows) {
            if (rid in ids || !GroupV2Store.isGroupId(rid)) continue
            val v = try { vault.getMeta(GroupV2MetaKeys.stateKey(rid)) } catch (_: Exception) { return@guard null }
            if (v != null) return@guard null
        }
        val decoded = ArrayList<String>()
        val out = ArrayList<GroupV2Inbox>()
        val print = StringBuilder()
        for (gid in ids) {
            print.append(gid).append(';')
            when (val r = store.readGroup(gid)) {
                GroupV2Read.Unreadable, GroupV2Read.Absent -> return@guard null
                GroupV2Read.Corrupt -> print.append("corrupt;")
                is GroupV2Read.Present -> {
                    val s = r.state
                    decoded.add(gid)
                    try {
                        val ib = s.inboxId; val rc = s.readCap
                        if (ib != null && rc != null) {
                            out.add(GroupV2Inbox(gid, ib, rc, GroupV2InboxRole.MEMBER, s.status == GroupV2Status.ACTIVE))
                            print.append(ib).append(';')
                        }
                        val h = s.heal
                        if (h?.inboxId != null && h.readCap != null) {
                            out.add(GroupV2Inbox(gid, h.inboxId!!, h.readCap!!, GroupV2InboxRole.HEALING))
                            print.append(h.inboxId).append(';')
                        }
                    } finally { s.wipe() }
                }
            }
        }
        MoveInventory(decoded, out, bytesToHex(sha256(print.toString().encodeToByteArray())))
    }

    /**
     * Device move (new phone), review K-M1: the old phone's frozen vault holds this group's
     * admin capability. Writes a fresh one ahead ([GroupV2State.adminCapNew]) and rotates it at
     * the relay (2.10); a rotation that does not finish now is finished before any later admin
     * call ([usableAdminCap]). True when the rotation is written ahead (or this phone is not
     * the admin); false = nothing durable, try again.
     */
    fun beginAdminRotationAfterMove(groupId: String): Boolean = withGroup(groupId, false) { ctx, ep ->
        val st = ctx.st
        if (st.adminCap == null) return@withGroup true
        if (st.adminCapNew == null) {
            st.adminCapNew = newCap()
            if (!commit(ctx, ep)) return@withGroup false
            checkpoint("move.adminRotation")
        }
        finishRotation(ctx, ep)
        true
    }

    /**
     * Device move (new phone): the delivery inbox's read capability was rotated through the
     * crash-safe rotation path; write it back, compare-and-set on [oldCap]. True when the record
     * now holds [newCap] for [inboxId] (also when it already did).
     */
    fun replaceReadCap(groupId: String, inboxId: String, oldCap: String, newCap: String): Boolean = withGroup(groupId, false) { ctx, ep ->
        if (!GroupV2Wire.isCapability(newCap)) return@withGroup false
        val st = ctx.st
        val h = st.heal
        when {
            st.inboxId == inboxId && st.readCap == newCap -> true
            h?.inboxId == inboxId && h.readCap == newCap -> true
            st.inboxId == inboxId && st.readCap == oldCap -> { st.readCap = newCap; commit(ctx, ep) }
            h?.inboxId == inboxId && h.readCap == oldCap -> { h.readCap = newCap; commit(ctx, ep) }
            else -> false
        }
    }

    // ================================================================ ordinary rows

    /** Keeps the ordinary GroupRecord / GroupMemberRecord rows in step so the existing screens list v2 groups. Best effort. */
    private fun syncRows(st: GroupV2State) {
        try {
            val existing = vault.getGroup(st.groupId)
            val record = GroupRecord(
                groupId = st.groupId,
                name = sanitizeGroupV2Display(st.name),
                epoch = st.version.toLong(),
                adminMemberId = groupV2MemberId(st.adminPin),
                myMemberId = groupV2MemberId(st.ownPub),
                createdAt = existing?.createdAt ?: st.createdAt,
            )
            if (existing != record) vault.insertGroup(record)
            val rows = vault.getGroupMembers(st.groupId)
            val wanted = LinkedHashMap<String, String?>()
            if (st.members.isEmpty()) {
                wanted[groupV2MemberId(st.ownPub)] = null
                wanted[groupV2MemberId(st.adminPin)] = contactFor(st, st.adminPin)
            } else for (m in st.members) wanted[groupV2MemberId(m.pub)] = if (m.pub.contentEquals(st.ownPub)) null else contactFor(st, m.pub)
            for (r in rows) if (r.memberId !in wanted) vault.deleteGroupMember(st.groupId, r.memberId)
            for ((id, cid) in wanted) {
                val old = rows.firstOrNull { it.memberId == id }
                if (old == null || old.contactId != cid) vault.insertGroupMember(GroupMemberRecord(st.groupId, id, cid, old?.addedAt ?: now()))
            }
        } catch (e: Exception) {
            platformLogWarn(TAG, "group rows not synced: ${e::class.simpleName}")
        }
    }
}
