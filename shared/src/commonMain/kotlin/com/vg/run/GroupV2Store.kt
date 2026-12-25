package com.vg.run

// ---------------------------------------------------------------------------
// GroupV2Store — every piece of relay-group ("groups v2") state in the vault's
// `_meta` table, bounded and strictly parsed. No schema change (plan D15).
//
// COMMIT POINT. VaultDatabase has no multi-key transaction a caller can rely on
// for `_meta` across both platforms' failure modes, so each group's COUPLED
// state lives in ONE value: identity (own slot, member key pair, member
// capability, delivery inbox), roster state (version, members, admin pin, name,
// hand-off records, admin capability), the serialized chain state, and that
// group's write-ahead records (pending roster blob, the in-flight send mark, invites,
// admin-capability rotation, self-heal). One putMeta is therefore the commit
// point of every step: a kill between two writes can never leave a half-applied
// roster, or a chain that is behind a message already posted.
//
// Keys (all start with `grp_v2`, so MoveMetaPolicy's existing `grp_` entry
// carries them in a device move):
//   grp_v2s:<groupId>               one sealed group record (see [GroupV2State])
//   grp_v2i:<groupId>:<contactId>   a received v2 invite parked for consent, or the
//                                   tombstone of one the user declined (same TTL)
//   grp_v2c:<opId>                  a create in flight (no group id yet)
//
// Values are base64 of a strict binary layout (magic, format byte, then fields
// with explicit lengths). Every decoder checks every length / range / shape and
// rejects trailing bytes; it never throws. A record that READS but does not
// decode is reported as corrupt (positive evidence); a read that FAILS is
// ambiguous absence and is never treated as "no group".
//
// The records hold key material (member private key, capabilities, chain keys)
// exactly like the Double Ratchet's `dr/` state does: inside the encrypted
// vault, nowhere else. Nothing here logs an identifier, capability or key.
// ---------------------------------------------------------------------------

/**
 * The value of `grp_v2l:<groupId>` (finding D02; see GroupV2Manager.forgetThenRelay): [kind] L = leave
 * ([args] = own slot, member capability; slot -1 = no relay leave owed) or D = dissolve ([args] = the
 * admin capabilities, tried in order); [inboxes] = (inbox id, read capability) to delete afterwards.
 * Encoded `kind|n|args…|m|id|cap|…`; every part is an id, a number or a base64url capability, so
 * none holds `|`. Names no member, holds no group key or name.
 *
 * Lifetime (build spec 11.6): [expiresAt] (wall-clock ms, the clock [RelayPurgeQueue] uses) is a
 * trailing `|e<decimal>` part. 2.0.17 and the 3.0 builds before the ceiling wrote no such part: a
 * value without it decodes with [expiresAt] = null and is stamped at first sight
 * ([GroupV2LeaveLifetime]). The two layouts cannot be confused: n and m sit at fixed places, so the
 * part count is either exactly `3+n+2m` (no stamp) or exactly one more, and that last part must be
 * `e` followed by digits only.
 */
internal class GroupV2LeaveObligation(
    val kind: String,
    val args: List<String>,
    val inboxes: List<Pair<String, String>>,
    val expiresAt: Long? = null,
) {
    fun encode(): String = (listOf(kind, args.size.toString()) + args + listOf(inboxes.size.toString()) +
        inboxes.flatMap { listOf(it.first, it.second) } + listOfNotNull(expiresAt?.let { "$EXPIRY_MARK$it" })).joinToString("|")

    fun withExpiry(at: Long) = GroupV2LeaveObligation(kind, args, inboxes, at)

    companion object {
        const val LEAVE = "L"
        const val DISSOLVE = "D"
        private const val MAX_PARTS = 8
        private const val EXPIRY_MARK = "e"
        private const val MAX_EXPIRY_DIGITS = 18

        fun decode(v: String): GroupV2LeaveObligation? {
            val f = v.split('|')
            if (f.size < 3 || (f[0] != LEAVE && f[0] != DISSOLVE)) return null
            val n = f[1].toIntOrNull() ?: return null
            if (n !in 0..MAX_PARTS || f.size < 3 + n) return null
            val m = f[2 + n].toIntOrNull() ?: return null
            if (m !in 0..MAX_PARTS) return null
            val base = 3 + n + 2 * m
            val expiresAt = when (f.size) {
                base -> null
                base + 1 -> {
                    val t = f[base]
                    val digits = t.removePrefix(EXPIRY_MARK)
                    if (!t.startsWith(EXPIRY_MARK) || digits.isEmpty() || digits.length > MAX_EXPIRY_DIGITS ||
                        !digits.all { it in '0'..'9' }) return null
                    digits.toLongOrNull() ?: return null
                }
                else -> return null
            }
            val ib = (0 until m).map { f[3 + n + 2 * it] to f[4 + n + 2 * it] }
            return GroupV2LeaveObligation(f[0], f.subList(2, 2 + n).toList(), ib, expiresAt)
        }
    }
}

/**
 * The ceiling of a leave obligation (build spec 11.6). For [LIFETIME_MS] from the moment this build
 * first saw it, every resume and sweep tries the relay half again and keeps it while the relay does
 * not answer. Past that ([Verdict.EXPIRED]) the next call with a transport makes ONE last attempt (the
 * same leave or dissolve) and deletes the obligation whatever the answer: when it did not get
 * through, the delivery inbox(es) it names go into the relay purge queue ([RelayPurgeQueue]) in the
 * same vault write, because at the relay a deleted delivery inbox frees its slot and drops its push
 * registration, and once the obligation is gone nothing else can name that inbox. An obligation no
 * call with a transport ever reached is deleted at unlock once it is [LIFETIME_MS] past its expiry
 * ([Verdict.OVERDUE], twice the lifetime after the stamp), its inboxes queued the same way. Until it is
 * deleted, whatever its verdict, its inboxes stay on the push surface and it holds a re-join back.
 * Clock = the wall clock, as [RelayPurgeQueue] (an absolute expiry, `now >= expiresAt` = expired).
 *  * A forward clock jump can make it expire early; it then still gets its last attempt, unless the
 *    jump is so large that the next unlock finds it overdue (then only the queued inbox delete is left).
 *  * A backward jump never ends it early, and never makes it live longer than [LIFETIME_MS] from the
 *    moment the jump is seen: an expiry more than [LIFETIME_MS] ahead of now is lowered to
 *    now + [LIFETIME_MS] ([Verdict.CLAMP]). The real time that passed before the jump cannot be known, so
 *    that much (at most [LIFETIME_MS]) can be added once per backward jump; the purge queue, which
 *    keeps its expiry, would add the whole jump.
 */
internal object GroupV2LeaveLifetime {
    const val LIFETIME_MS = RelayPurgeQueue.LIFETIME_MS

    enum class Verdict { LIVE, STAMP, CLAMP, EXPIRED, OVERDUE }

    fun verdict(ob: GroupV2LeaveObligation, nowMs: Long): Verdict {
        val at = ob.expiresAt ?: return Verdict.STAMP
        if (nowMs >= at) return if (nowMs - at >= LIFETIME_MS) Verdict.OVERDUE else Verdict.EXPIRED
        return if (at - nowMs > LIFETIME_MS) Verdict.CLAMP else Verdict.LIVE
    }

    /** Past the lifetime: the next call with a transport makes the last attempt (or unlock drops it, [Verdict.OVERDUE]). */
    fun isFinal(v: Verdict): Boolean = v == Verdict.EXPIRED || v == Verdict.OVERDUE

    fun freshExpiry(nowMs: Long): Long = nowMs + LIFETIME_MS
}

internal object GroupV2MetaKeys {
    const val STATE_PREFIX = "grp_v2s:"
    const val INVITE_PREFIX = "grp_v2i:"
    const val CREATE_PREFIX = "grp_v2c:"
    /** `grp_v2a:<opId>` = "" or "<inboxId>|<readCap>": a create the caller abandoned (see GroupV2Manager.createOrAbandon). */
    const val ABANDON_PREFIX = "grp_v2a:"
    /**
     * `grp_v2l:<groupId>` = a [GroupV2LeaveObligation]: the relay half of a leave or dissolve whose
     * local delete is done (finding D02, see GroupV2Manager.forgetThenRelay). Names no member, holds no group key
     * or name. Deleted once the relay answered; past its 7-day lifetime ([GroupV2LeaveLifetime], stamped
     * inside the value) after one last attempt whatever the answer, or at unlock 14 days after the stamp,
     * its own inboxes queued for the relay delete ([RelayPurgeQueue]) in the same write when the relay
     * half did not get through. Survives the group's purge on purpose.
     */
    const val LEAVE_PREFIX = "grp_v2l:"
    /**
     * `grp_v2tg` = 16 random hex characters: this phone gained a contact since the relay groups last sent their contact
     * tags (contract 6.3). Written by the pairing commit and the introduction finalize, consumed by
     * the relay-group sweep. Names no group and no contact.
     */
    const val CONTACTS_GAINED = "grp_v2tg"
    /**
     * `grp_v2tw` = decimal ms: no contact-gain tag re-send (contract 6.3) goes out in any relay group
     * before this time — the random 10 to 60 minute gap after the last one, written BEFORE that
     * re-send's post so a kill cannot let the next group go at once. Deleted by the sweep once it has
     * passed. Names no group and no contact.
     */
    const val TAG_GAP_UNTIL = "grp_v2tw"
    /**
     * `grp_v2lf:<groupId>:<inboxId>` = decimal ms: until then a lease this phone took on that
     * delivery inbox of a group it is OUT of may still hide blobs at the relay (review 7baa237). A
     * re-accept does not delete the inbox before. Written when the lease is taken, put back /
     * dropped when it is settled, dropped at unlock once passed and with the group.
     */
    const val LEASE_FENCE_PREFIX = "grp_v2lf:"
    /**
     * `grp_v2ul:<groupId>:<inboxId>` = decimal ms: an unread look (GroupV2Manager.absorbSilent) took a
     * lease on that delivery inbox of a group this phone is IN and has not seen it settled; until
     * then the relay may hide blobs from a peek, so a peek of 0 is not "nothing waits" (production
     * report 2026-12-01). Written BEFORE the leased retrieve (its answer can arrive after a lock has
     * closed the vault). One note per inbox, not per look: a settled look that left a blob queued
     * deletes it, one that left nothing queued puts back the deadline of an earlier look still
     * running (else deletes it); an attempt whose answer was lost, and blobs served without a usable
     * token, keep it (review of 36a882e, 2026-12-02). Deleted when a screen drain of the group
     * runs, at unlock once passed and with the group. Decides a dot only.
     */
    const val UNSETTLED_LOOK_PREFIX = "grp_v2ul:"

    fun stateKey(groupId: String) = STATE_PREFIX + groupId
    fun inviteKey(groupId: String, contactId: String) = "$INVITE_PREFIX$groupId:$contactId"
    fun createKey(opId: String) = CREATE_PREFIX + opId
    fun abandonKey(opId: String) = ABANDON_PREFIX + opId
    fun leaveKey(groupId: String) = LEAVE_PREFIX + groupId
    fun leaseFenceKey(groupId: String, inboxId: String) = "$LEASE_FENCE_PREFIX$groupId:$inboxId"
    fun unsettledLookKey(groupId: String, inboxId: String) = "$UNSETTLED_LOOK_PREFIX$groupId:$inboxId"
}

/**
 * Purge classifier for `VaultDatabase.deleteGroup(groupId)`: the group record and every parked
 * invite for [groupId]. The `:` after the group id in the invite key is the boundary a
 * prefix-sharing sibling id cannot straddle (group ids carry no `:`).
 */
internal fun isGroupV2ResidueForGroup(key: String, groupId: String): Boolean =
    groupId.isNotEmpty() && (key == GroupV2MetaKeys.stateKey(groupId) || key.startsWith(GroupV2MetaKeys.INVITE_PREFIX + groupId + ":") ||
        key.startsWith(GroupV2MetaKeys.LEASE_FENCE_PREFIX + groupId + ":") ||
        key.startsWith(GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX + groupId + ":"))

/**
 * Purge classifier for `VaultDatabase.deleteContact(contactId)`: the invites that contact sent.
 * Group RECORDS that merely name the contact (an invite it holds, the admin it was invited by)
 * are NOT purged by key — the membership is not the contact's — they are rewritten by
 * [GroupV2Manager.forgetContact], which the hook-up calls in the same delete path.
 */
internal fun isGroupV2ResidueForContact(key: String, contactId: String): Boolean =
    contactId.isNotEmpty() && key.startsWith(GroupV2MetaKeys.INVITE_PREFIX) && key.endsWith(":$contactId")

/** True for every key this store owns (wipe / diagnostics / move-bundle checks). */
internal fun isGroupV2MetaKey(key: String): Boolean =
    key.startsWith(GroupV2MetaKeys.STATE_PREFIX) || key.startsWith(GroupV2MetaKeys.INVITE_PREFIX) ||
        key.startsWith(GroupV2MetaKeys.CREATE_PREFIX) || key.startsWith(GroupV2MetaKeys.ABANDON_PREFIX) ||
        key.startsWith(GroupV2MetaKeys.LEAVE_PREFIX) ||
        key == GroupV2MetaKeys.CONTACTS_GAINED || key == GroupV2MetaKeys.TAG_GAP_UNTIL || key.startsWith(GroupV2MetaKeys.LEASE_FENCE_PREFIX) ||
        key.startsWith(GroupV2MetaKeys.UNSETTLED_LOOK_PREFIX)

/**
 * Contract 6.3: this phone gained a contact (a QR pairing committed, an introduction finalized).
 * Durable (one `_meta` write, no group lock, no network): the relay-group sweep marks every relay
 * group as owing a tag re-send ([GroupV2State.tagsOwed]) and clears the mark; the owed re-sends then
 * go out one group at a time, a random 10 to 60 minutes apart. [nudge] (RAM, best effort) asks the
 * session to run that sweep soon. Never throws.
 */
internal object GroupV2ContactGain {
    private val lock = SyncLock()
    private var nudge: (() -> Unit)? = null

    fun mark(vault: VaultDatabase) {
        // A fresh random value per gain (it names nothing): the sweep deletes the mark only if it
        // still holds the value it read, so a gain written meanwhile is not lost (finding 11).
        try { vault.putMeta(GroupV2MetaKeys.CONTACTS_GAINED, bytesToHex(generateSecureRandom(8))) } catch (e: Exception) {
            platformLogWarn("GroupV2Store", "contact-gain mark not persisted: ${e::class.simpleName}")
        }
        val n = lock.withLock { nudge }
        try { n?.invoke() } catch (_: Exception) { }
    }

    /** The session's sweep trigger; replaced by every new session, cleared with [clearNudge]. */
    fun setNudge(n: (() -> Unit)?) = lock.withLock { nudge = n }

    /** Clears the trigger only if it is still [n] (a later session's trigger is left alone). */
    fun clearNudge(n: () -> Unit) = lock.withLock { if (nudge === n) nudge = null }
}

internal enum class GroupV2Status(val code: Int) {
    /** A member with a roster. */
    ACTIVE(0),
    /** Accepted an invite; not yet in a roster (join in progress or awaiting the admin's roster). */
    JOINING(1),
    /** The relay refuses this phone's membership while its inbox still exists. History kept. */
    REMOVED(2),
    /** The membership cannot continue (inbox lost, newest roster unverifiable). History kept. */
    NEEDS_INVITE(3),
    /** A leave is in flight (write-ahead). */
    LEAVING(4),
    /** A dissolve is in flight (write-ahead). */
    DISSOLVING(5);

    companion object {
        fun of(code: Int): GroupV2Status? = entries.firstOrNull { it.code == code }
    }
}

/** Admin side: one invite from reservation to roster. */
internal class GroupV2InviteRec(
    val contactId: String,
    val joinToken: String,
    var slot: Int,          // -1 until reserved
    var stage: Int,         // see STAGE_*
    var pub: ByteArray?,    // from the g2join
    val createdAt: Long,
    /** When the g2inv last left (S-H2 re-send back-off). Format 1 records read it as [createdAt]. */
    var lastSentAt: Long = createdAt,
) {
    companion object {
        const val STAGE_RESERVING = 0
        const val STAGE_RESERVED = 1   // g2inv not yet accepted by the transport
        const val STAGE_SENT = 2       // g2inv sent, waiting for g2join / g2dec
        const val STAGE_REPORTED = 3   // g2join received: pub known
        const val STAGE_WITHDRAWING = 4
    }
}

/** A sealed roster written ahead of its PUT. [purpose] is informational (PURPOSE_*). */
internal class GroupV2PendingRoster(val version: Int, val slots: List<Int>, val blob: ByteArray, val purpose: Int) {
    companion object {
        const val PURPOSE_CHANGE = 0
        const val PURPOSE_HANDOFF = 1
        const val PURPOSE_HEAL = 2
        /** Contract revision 8 (9.3): sealed with the admin's pending own key; installing it takes that key into use. */
        const val PURPOSE_OWN_KEY = 3
    }
}

// Message content is never persisted, sealed or not (owner directive 2026-12-09). A send in
// flight is marked by [GroupV2State.undelivered] alone (raised in the commit before the post,
// lowered in the commit after it); the sealed bytes live in RAM for the post call only. The
// record's old "pending posts" slot is still read (legacy records) and always written empty.

/** The admin's own-inbox self-heal, written ahead step by step. */
internal class GroupV2Heal(
    var stage: Int,
    val joinToken: String,
    val memberCap: String,
    var inboxId: String?,
    var readCap: String?,
    var slot: Int,
) {
    companion object {
        const val STAGE_CHOSEN = 0
        const val STAGE_MINTED = 1
        const val STAGE_RESERVED = 2
    }
}

/**
 * A member key this phone links to one of its contacts (contract 6.2): from the admin's invite
 * (admin ↔ invitee), a matching contact tag (6.3) or a finished group introduction (6.4). A link
 * whose contact no longer exists counts as no link; links are kept for departed and lost members
 * too, so they keep being named the same way.
 */
internal class GroupV2ContactLink(val pub: ByteArray, val contactId: String)

/**
 * A member that is no longer in the roster but still has to be named: dropped by the admin because
 * the relay no longer had its slot ("needs a new invite"), or departed while a kept version still
 * lists it. Its name is drawn like any member's (6.2) from [pub] and [slot]; no name is stored.
 */
internal class GroupV2Lost(val pub: ByteArray, val slot: Int)

/**
 * Contract revision 7: a member key pair of this phone — the pending next key ([announcedAt] = when
 * the relay last took its kind-6 announcement, 0 = not yet) or a retired one ([announcedAt] unused).
 * A format-8 group keeps the pending key's chain value in [GroupV3Record.pendingChain].
 */
internal class GroupV2NextKey(val priv: ByteArray, val pub: ByteArray, var announcedAt: Long = 0L)

/**
 * Contract revision 7: member key [old] said its successor is [new] (a kind 6 it posted, or, on the
 * admin, the key roster the admin sealed). [confirmed]: a roster put [new] at the slot [old] held, so
 * [new] carries [old]'s link, tag flag, first-roster mark and introduction-offer alias.
 */
internal class GroupV2KeyLink(val old: ByteArray, val new: ByteArray, var confirmed: Boolean)

/**
 * Contract revision 7, admin: a key-renewal request to the member holding [pub], asked through
 * contact [contactId]. [newPub]: the key that contact answered with; [doneAt]: when a roster with it
 * was installed (0 = not yet; [pub] is then still the member's key); [conflict]: that contact
 * answered with two different keys within the request's life — nothing more is committed for it.
 */
internal class GroupV2KeyReq(
    val pub: ByteArray,
    val contactId: String,
    var askedAt: Long,
    var lastSentAt: Long,
    var newPub: ByteArray?,
    var doneAt: Long,
    var conflict: Boolean,
) {
    /** The member's key now: the new one once it is installed. */
    val currentPub: ByteArray get() = if (doneAt != 0L) newPub ?: pub else pub
}

/**
 * The whole coupled state of one group (one `grp_v2s:` value). Mutable: the manager edits a
 * loaded copy and commits it with ONE [GroupV2Store.putGroup]; on a failed commit the manager
 * discards its copy and reloads.
 */
internal class GroupV2State(
    val groupId: String,
    var status: GroupV2Status,
    var ownSlot: Int,
    var ownPriv: ByteArray,
    var ownPub: ByteArray,
    var memberCap: String,
    var inboxId: String?,
    var readCap: String?,
    var adminSlot: Int,
    var adminPin: ByteArray,
    var adminCap: String?,
    var adminCapNew: String?,
    /** Contract 5.3: the capability this phone was handed (and rotated away from), kept until its next hand-off. */
    var adminCapKept: String?,
    var name: String,
    var version: Int,
    var members: List<GroupV2Member>,
    var handoffs: List<GroupV2HandoffRecord>,
    var inviterContactId: String?,
    val createdAt: Long,
    var lastRosterAt: Long,
    var joinToken: String?,
    var joinStage: Int,
    var invites: MutableList<GroupV2InviteRec>,
    var pendingRoster: GroupV2PendingRoster?,
    var lost: MutableList<GroupV2Lost>,
    var contacts: MutableList<GroupV2ContactLink>,
    var heal: GroupV2Heal?,
    var notReceiving: Int,
    var relayBehind: Boolean,
    var chains: ByteArray,
    /** Joiner: when the g2join last left (S-H2 re-announce back-off); 0 = unknown (format 1). */
    var lastAnnounceAt: Long = 0L,
    /**
     * Admin: public keys of members whose removal the admin was told succeeded, until a roster
     * without them is installed (S-M3). Every roster this phone builds leaves them out.
     */
    var removals: MutableList<ByteArray> = ArrayList(),
    /**
     * Sends whose delivery this phone cannot confirm, not yet shown as "may not have been delivered"
     * (S-M4). Also the in-flight mark of a send: raised in the commit before the post, lowered in
     * the commit after it, so a session that ends in between leaves exactly one count. No bytes.
     */
    var undelivered: Int = 0,
    /**
     * Members a roster dropped (left, removed, lost) while a kept version still lists them, so their
     * queued messages and notices are named like before. Pruned when no held version lists the key.
     */
    var departed: MutableList<GroupV2Lost> = ArrayList(),
    /** Contract 6.3: member keys a kind-4 tag list was received from (a flag per member; no tag is kept). */
    var heard: MutableList<ByteArray> = ArrayList(),
    /** Contract 6.4: the member keys of the first roster this phone accepted (the members it auto-accepts introductions to). */
    var firstMembers: MutableList<ByteArray> = ArrayList(),
    /** Contract 6.3: when the next kind-4 send is due (0 = none). */
    var tagsDueAt: Long = 0L,
    /** Contract 6.3: a kind-5 ask is owed (first membership). */
    var askDue: Boolean = false,
    /** Contract 6.3 rate limits: the last kind-4 and kind-5 sends that the relay took. */
    var lastTagsAt: Long = 0L,
    var lastAskAt: Long = 0L,
    /** Contract 6.4, admin: members whose introductions to the other members are still to be started. */
    var introsDue: MutableList<ByteArray> = ArrayList(),
    /**
     * Joiner: the relay once accepted this identity's join (2.5). A later refused join with the own
     * inbox still alive is then a removal (the slot was freed after the join), not a lapsed reservation.
     */
    var everJoined: Boolean = false,
    /**
     * Contract 6.3: this phone gained a contact since this group last carried its tags. Served one
     * group at a time, [GroupV2MetaKeys.TAG_GAP_UNTIL] apart; cleared by any tag post that the relay
     * took in this group (it carries the current contacts). Format 5; format 4 reads false.
     */
    var tagsOwed: Boolean = false,
    /**
     * Contract revision 7, member: the next member key, made on the admin's first `g2rk` and kept
     * until a roster names it at the own slot (then it becomes [ownPriv] / [ownPub] in the same commit
     * as that roster). One per group, never replaced, never expired. Format 6.
     */
    var pending: GroupV2NextKey? = null,
    /** Contract revision 7, member: when this phone last took a renewed key into use (0 = never). */
    var promotedAt: Long = 0L,
    /** Contract revision 7, member: own keys a renewal replaced, kept while a held version lists them (their blobs still open). */
    var retired: MutableList<GroupV2NextKey> = ArrayList(),
    /** Contract revision 7: announced key successions (kind 6, or the admin's own key roster); see [GroupV2KeyLink]. */
    var keyLinks: MutableList<GroupV2KeyLink> = ArrayList(),
    /** Contract revision 7, admin: one key-renewal request per member asked. */
    var keyReqs: MutableList<GroupV2KeyReq> = ArrayList(),
    /** Contract revision 7, admin: when the last automatic key rosters were installed (last 48 h, at most 8). */
    var keyRosterAt: MutableList<Long> = ArrayList(),
    /**
     * The format-8 part of the group (docs/build-spec-3.0.md 13.6 / 14.3): the chain values, the
     * admin's chain table, the shut-out flag, absence deadlines and hand-off state. Every stored
     * record has it (only format 8 is read); null only between the constructor and the line of the
     * create / accept that sets it, and a record without it is never written ([GroupV2Store.encodeState]).
     */
    var v3: GroupV3Record? = null,
) {
    /**
     * RAM only, never encoded: posts an older build wrote ahead WITH their sealed bytes. The decoder
     * dropped the bytes and counted each into [undelivered]; the record is rewritten without them at
     * the first unlock ([GroupV2Manager.unlock]). Never posted.
     */
    var legacyPosts: Int = 0

    val isAdmin: Boolean get() = adminCap != null || adminCapNew != null

    fun wipe() {
        ownPriv.secureWipe()
        chains.secureWipe()
        pending?.priv?.secureWipe()
        for (r in retired) r.priv.secureWipe()
        v3?.wipe()
    }

    companion object {
        const val JOIN_NONE = 0
        const val JOIN_JOINED = 1
        const val JOIN_ANNOUNCED = 2
    }
}

/** A received `g2inv`, parked for the user's consent. */
internal class GroupV2ReceivedInvite(
    val groupId: String,
    val inviterContactId: String,
    val name: String,
    val slot: Int,
    val joinToken: String,
    val adminSlot: Int,
    val adminPub: ByteArray,
    val memberCount: Int,
    val receivedAt: Long,
)

/** A create in flight: everything chosen before the first request. */
internal class GroupV2CreateOp(
    val opId: String,
    val name: String,
    val contactIds: List<String>,
    val ownPriv: ByteArray,
    val ownPub: ByteArray,
    val adminCap: String,
    val memberCap: String,
    var inboxId: String?,
    var readCap: String?,
    val createdAt: Long,
)

/** Outcome of reading one group record. */
internal sealed class GroupV2Read {
    object Absent : GroupV2Read()
    /** The read failed (ambiguous absence): never act as if the group did not exist. */
    object Unreadable : GroupV2Read()
    /** The value is present but does not decode (positive evidence of a corrupt row). */
    object Corrupt : GroupV2Read()
    class Present(val state: GroupV2State) : GroupV2Read()
}

internal class GroupV2Store(private val vault: VaultDatabase) {
    companion object {
        private const val TAG = "GroupV2Store"
        internal val MAGIC_STATE = "RG2G".encodeToByteArray()
        internal val MAGIC_INVITE = "RG2I".encodeToByteArray()
        private val MAGIC_CREATE = "RG2K".encodeToByteArray()
        /** A declined invite (tombstone) kept under the invite's own key until it lapses. */
        internal val MAGIC_DECLINED = "RG2D".encodeToByteArray()
        /** Format byte of a decline tombstone. */
        private const val FMT = 1
        /** Format byte of a parked invite: a format-8 invite (`g2inv` v "3"). The only one read. */
        internal const val INVITE_FMT = 8
        /** Create-op format. 2 (contract revision 5): no nickname. Format 1 is not read (the op is dropped). */
        private const val CREATE_FMT = 2
        /**
         * Group record format: 8 (Rún 3.0, format-8 groups) is the only one written and read. Its
         * layout is the earlier formats' (contract revisions 5, 7 and 8) plus one [GroupV3Record]
         * block before the chain state; the three wrap-secret fields of revision 8 are kept in the
         * layout and are always empty. A record of an older format does not decode (it is reported
         * as corrupt and left untouched); the first unlock removes it by its format byte
         * ([V3OldData.stateFormatOf]).
         *
         * The "pending posts" slot (which held the sealed bytes of a send in flight before
         * 2026-12-09) is always written with count 0; a non-empty one is still read, its bytes
         * discarded and each post counted in `undelivered`.
         */
        const val STATE_FMT_V8 = 8
        const val MAX_RETIRED = 4
        const val MAX_KEY_LINKS = 64
        const val MAX_KEY_REQS = 64
        const val MAX_KEY_ROSTER_AT = 8
        const val MAX_DEPARTED = 64
        const val MAX_HEARD = 128
        const val MAX_FIRST_MEMBERS = 64
        const val MAX_INTROS_DUE = 63
        const val MAX_REMOVALS = 63
        const val MAX_UNDELIVERED = 255

        const val MAX_INVITES_PER_GROUP = 63
        /** Read bound of the legacy "pending posts" slot (records of builds before 2026-12-09); nothing writes one. */
        private const val LEGACY_MAX_PENDING_POSTS = 8
        const val MAX_LOST = 64
        /** Members (64) plus departed (64) plus lost (64) members can each carry a link. */
        const val MAX_CONTACT_LINKS = 192
        const val MAX_RECEIVED_INVITES = 64
        const val MAX_CREATE_OPS = 8
        const val MAX_STR = 1024
        /**
         * Worst case (64 members, current + 32 superseded versions, 256 skipped keys on every other
         * member's chain): 7 + 714 509 + 32 × 714 467 = 23 577 460 bytes. Bounded with headroom.
         * Skipped keys expire after 48 h, so this is a theoretical ceiling, not a working size.
         */
        const val MAX_CHAINS_BYTES = 24 * 1024 * 1024
        const val MAX_ID_CHARS = 128
        /** A received invite lapses with the relay reservation (2.3). */
        const val RECEIVED_INVITE_TTL_MS = 7L * 24 * 60 * 60 * 1000

        /** Contact ids are embedded in `:`-delimited keys and are UUID / referral ids. */
        fun isStorableId(id: String): Boolean =
            id.isNotEmpty() && id.length <= MAX_ID_CHARS && id.none { it == ':' || it == '|' || it.code < 0x21 || it.code > 0x7E }

        fun isGroupId(id: String): Boolean = GroupV2Wire.groupIdBytes(id) != null

        fun isOpId(id: String): Boolean = id.length == 16 && id.all { it in '0'..'9' || it in 'a'..'f' }

        // ---------------------------------------------------- shared codecs

        private fun W.str(s: String) {
            val b = s.encodeToByteArray()
            require(b.size <= MAX_STR)
            u16(b.size); bytes(b)
        }
        private fun W.optStr(s: String?) { if (s == null) u8(0) else { u8(1); str(s) } }
        private fun W.blob(b: ByteArray) { u32(b.size); bytes(b) }

        private fun R.str(): String? {
            val n = u16()
            if (n < 0 || n > MAX_STR) return null
            val b = bytes(n) ?: return null
            if (!GroupV2Wire.isValidUtf8(b)) return null
            return b.decodeToString()
        }
        private fun R.optStr(): Pair<Boolean, String?> = when (u8()) {
            0 -> true to null
            1 -> str()?.let { true to it } ?: (false to null)
            else -> false to null
        }
        private fun R.blob(max: Int): ByteArray? {
            val n = u32() ?: return null
            if (n < 0 || n > max) return null
            return bytes(n.toInt())
        }

        private fun W.pubs(list: List<ByteArray>, max: Int) {
            val l = list.takeLast(max)
            u8(l.size); for (p in l) bytes(p)
        }
        private fun R.pubs(max: Int): MutableList<ByteArray>? {
            val n = u8(); if (n < 0 || n > max) return null
            val out = ArrayList<ByteArray>(n)
            repeat(n) { out.add(bytes(32) ?: return null) }
            return out
        }
        private fun W.lostList(list: List<GroupV2Lost>, max: Int) {
            val l = list.takeLast(max)
            u8(l.size); for (x in l) { bytes(x.pub); u8(x.slot) }
        }
        private fun R.lostList(max: Int): MutableList<GroupV2Lost>? {
            val n = u8(); if (n < 0 || n > max) return null
            val out = ArrayList<GroupV2Lost>(n)
            repeat(n) {
                val p = bytes(32) ?: return null
                val sl = u8(); if (!GroupV2Wire.isSlot(sl)) return null
                out.add(GroupV2Lost(p, sl))
            }
            return out
        }
        private fun nameOk(n: String): Boolean {
            val b = GroupV2Wire.utf8Exact(n) ?: return false
            return b.size in GroupV2Wire.NAME_MIN_BYTES..GroupV2Wire.NAME_MAX_BYTES
        }

        // ---------------------------------------------------- group record

        fun encodeState(s: GroupV2State): String {
            val v3 = requireNotNull(s.v3) { "a group record without its format-8 part" }
            val w = W()
            w.bytes(MAGIC_STATE); w.u8(STATE_FMT_V8)
            w.str(s.groupId)
            w.u8(s.status.code)
            w.u8(s.ownSlot)
            w.bytes(s.ownPriv); w.bytes(s.ownPub)
            w.str(s.memberCap)
            w.optStr(s.inboxId); w.optStr(s.readCap)
            w.u8(s.adminSlot); w.bytes(s.adminPin)
            w.optStr(s.adminCap); w.optStr(s.adminCapNew); w.optStr(s.adminCapKept)
            w.str(s.name)
            w.u32(s.version)
            w.u8(s.members.size)
            for (m in s.members) { w.u8(m.slot); w.bytes(m.pub) }
            w.u8(s.handoffs.size)
            for (h in s.handoffs) {
                w.u32(h.version); w.u8(h.fromSlot); w.bytes(h.fromPub); w.u8(h.toSlot); w.bytes(h.toPub)
                w.u8(h.tags.size)
                for (t in h.tags) { w.u8(t.slot); w.bytes(t.tag) }
            }
            w.optStr(s.inviterContactId)
            w.u64(s.createdAt); w.u64(s.lastRosterAt)
            w.optStr(s.joinToken); w.u8(s.joinStage)
            w.u8(s.invites.size)
            for (i in s.invites) {
                w.str(i.contactId); w.str(i.joinToken); w.u8(i.slot + 1); w.u8(i.stage)
                val p = i.pub
                if (p == null) w.u8(0) else { w.u8(1); w.bytes(p) }
                w.u64(i.createdAt)
                w.u64(i.lastSentAt.coerceAtLeast(0))
            }
            val pr = s.pendingRoster
            if (pr == null) w.u8(0) else {
                w.u8(1); w.u32(pr.version); w.u8(pr.slots.size); for (x in pr.slots) w.u8(x); w.blob(pr.blob); w.u8(pr.purpose)
            }
            // The legacy "pending posts" slot: always empty (message content is never persisted). Same
            // layout and format numbers as before, so an older build reads this record as "nothing pending".
            w.u8(0)
            w.lostList(s.lost, MAX_LOST)
            val links = s.contacts.takeLast(MAX_CONTACT_LINKS)
            w.u8(links.size)
            for (c in links) { w.bytes(c.pub); w.str(c.contactId) }
            val h = s.heal
            if (h == null) w.u8(0) else {
                w.u8(1); w.u8(h.stage); w.str(h.joinToken); w.str(h.memberCap); w.optStr(h.inboxId); w.optStr(h.readCap); w.u8(h.slot + 1)
            }
            w.u8(s.notReceiving.coerceIn(0, 64)); w.u8(if (s.relayBehind) 1 else 0)
            w.u64(s.lastAnnounceAt.coerceAtLeast(0))
            w.pubs(s.removals, MAX_REMOVALS)
            w.u8(s.undelivered.coerceIn(0, MAX_UNDELIVERED))
            w.lostList(s.departed, MAX_DEPARTED)
            w.pubs(s.heard, MAX_HEARD)
            w.pubs(s.firstMembers, MAX_FIRST_MEMBERS)
            w.u64(s.tagsDueAt.coerceAtLeast(0)); w.u8(if (s.askDue) 1 else 0)
            w.u64(s.lastTagsAt.coerceAtLeast(0)); w.u64(s.lastAskAt.coerceAtLeast(0))
            w.pubs(s.introsDue, MAX_INTROS_DUE)
            w.u8(if (s.everJoined) 1 else 0)
            w.u8(if (s.tagsOwed) 1 else 0)
            run {
                val p = s.pending
                if (p == null) w.u8(0) else { w.u8(1); w.bytes(p.priv); w.bytes(p.pub); w.u64(p.announcedAt.coerceAtLeast(0)) }
                w.u64(s.promotedAt.coerceAtLeast(0))
                val ret = s.retired.takeLast(MAX_RETIRED)
                w.u8(ret.size); for (r in ret) { w.bytes(r.priv); w.bytes(r.pub) }
                val kl = s.keyLinks.takeLast(MAX_KEY_LINKS)
                w.u8(kl.size); for (l in kl) { w.bytes(l.old); w.bytes(l.new); w.u8(if (l.confirmed) 1 else 0) }
                val kr = s.keyReqs.takeLast(MAX_KEY_REQS)
                w.u8(kr.size)
                for (q in kr) {
                    w.bytes(q.pub); w.str(q.contactId); w.u64(q.askedAt.coerceAtLeast(0)); w.u64(q.lastSentAt.coerceAtLeast(0))
                    val n = q.newPub
                    if (n == null) w.u8(0) else { w.u8(1); w.bytes(n) }
                    w.u64(q.doneAt.coerceAtLeast(0)); w.u8(if (q.conflict) 1 else 0)
                }
                val ka = s.keyRosterAt.takeLast(MAX_KEY_ROSTER_AT)
                w.u8(ka.size); for (t in ka) w.u64(t.coerceAtLeast(0))
            }
            // The three wrap-secret fields of contract revision 8 (own secret, pending key's secret,
            // the members' secrets): always absent / empty in a format-8 record.
            w.u8(0); w.u8(0); w.u8(0)
            GroupV3Record.encode(v3).let { b -> w.bytes(b); b.secureWipe() }
            w.blob(s.chains)
            val bytes = w.toByteArray()
            return try { encodeBase64(bytes) } finally { bytes.secureWipe() }
        }

        fun decodeState(expectedGroupId: String, value: String): GroupV2State? {
            val bytes = try { decodeBase64(value) } catch (_: Throwable) { return null }
            return try { decodeStateInner(expectedGroupId, bytes) } catch (_: Exception) { null } finally { bytes.secureWipe() }
        }

        private fun decodeStateInner(expectedGroupId: String, bytes: ByteArray): GroupV2State? {
            val r = R(bytes)
            if (!(r.bytes(4) ?: return null).contentEquals(MAGIC_STATE)) return null
            // Format 8 only (an older record is left to the first unlock).
            if (r.u8() != STATE_FMT_V8) return null
            val gid = r.str() ?: return null
            if (gid != expectedGroupId || !isGroupId(gid)) return null
            val status = GroupV2Status.of(r.u8()) ?: return null
            val ownSlot = r.u8(); if (!GroupV2Wire.isSlot(ownSlot)) return null
            val priv = r.bytes(32) ?: return null
            val pub = r.bytes(32) ?: return null
            val mc = r.str() ?: return null
            if (!GroupV2Wire.isCapability(mc)) return null
            val (ok1, inbox) = r.optStr(); if (!ok1) return null
            val (ok2, rc) = r.optStr(); if (!ok2) return null
            if ((inbox == null) != (rc == null)) return null
            if (inbox != null && (!isValidInboxId(inbox) || !GroupV2Wire.isCapability(rc!!))) return null
            val adminSlot = r.u8(); if (!GroupV2Wire.isSlot(adminSlot)) return null
            val pin = r.bytes(32) ?: return null
            val (ok3, ac) = r.optStr(); if (!ok3) return null
            val (ok4, acNew) = r.optStr(); if (!ok4) return null
            if (ac != null && !GroupV2Wire.isCapability(ac)) return null
            if (acNew != null && (!GroupV2Wire.isCapability(acNew) || ac == null)) return null
            val (ok4b, acKept) = r.optStr(); if (!ok4b) return null
            if (acKept != null && (!GroupV2Wire.isCapability(acKept) || ac == null)) return null
            val name = r.str() ?: return null
            if (!nameOk(name)) return null
            val version = r.u32() ?: return null
            if (version < 0 || version > GroupV2Wire.MAX_VERSION) return null
            val mcount = r.u8(); if (mcount < 0 || mcount > GroupV2Wire.MAX_MEMBERS) return null
            val members = ArrayList<GroupV2Member>(mcount)
            repeat(mcount) {
                val slot = r.u8(); if (!GroupV2Wire.isSlot(slot)) return null
                val p = r.bytes(32) ?: return null
                members.add(GroupV2Member(slot, p))
            }
            if (!GroupV2Wire.slotsStrictlyAscending(members.map { it.slot })) return null
            if ((version == 0L) != members.isEmpty()) return null
            val hcount = r.u8(); if (hcount < 0 || hcount > GroupV2Wire.MAX_HANDOFFS) return null
            val handoffs = ArrayList<GroupV2HandoffRecord>(hcount)
            repeat(hcount) {
                val v = r.u32() ?: return null
                if (v < 1 || v > GroupV2Wire.MAX_VERSION) return null
                val fs = r.u8(); val fp = r.bytes(32) ?: return null
                val ts = r.u8(); val tp = r.bytes(32) ?: return null
                val tc = r.u8(); if (tc < 0 || tc > GroupV2Wire.MAX_MEMBERS - 1) return null
                val tags = ArrayList<GroupV2SlotTag>(tc)
                repeat(tc) {
                    val s = r.u8(); val t = r.bytes(GroupV2Wire.TAG_BYTES) ?: return null
                    tags.add(GroupV2SlotTag(s, t))
                }
                handoffs.add(GroupV2HandoffRecord(v.toInt(), fs, fp, ts, tp, tags))
            }
            if (!GroupV2Wire.handoffsValid(handoffs)) return null
            val (ok5, inviter) = r.optStr(); if (!ok5) return null
            if (inviter != null && !isStorableId(inviter)) return null
            val createdAt = r.u64() ?: return null
            val lastRoster = r.u64() ?: return null
            if (createdAt < 0 || lastRoster < 0) return null
            val (ok6, jt) = r.optStr(); if (!ok6) return null
            if (jt != null && !GroupV2Wire.isCapability(jt)) return null
            val joinStage = r.u8(); if (joinStage !in 0..2) return null
            val icount = r.u8(); if (icount < 0 || icount > MAX_INVITES_PER_GROUP) return null
            val invites = ArrayList<GroupV2InviteRec>(icount)
            repeat(icount) {
                val cid = r.str() ?: return null
                if (!isStorableId(cid)) return null
                val tok = r.str() ?: return null
                if (!GroupV2Wire.isCapability(tok)) return null
                val slot = r.u8() - 1; if (slot < -1 || slot > GroupV2Wire.MAX_SLOT) return null
                val stage = r.u8(); if (stage !in 0..4) return null
                val ip = when (r.u8()) { 0 -> null; 1 -> r.bytes(32) ?: return null; else -> return null }
                if ((stage == GroupV2InviteRec.STAGE_REPORTED) != (ip != null)) return null
                if (stage >= GroupV2InviteRec.STAGE_RESERVED && slot < 0) return null
                val ca = r.u64() ?: return null
                if (ca < 0) return null
                val sent = r.u64() ?: return null
                if (sent < 0) return null
                invites.add(GroupV2InviteRec(cid, tok, slot, stage, ip, ca, sent))
            }
            val pr = when (r.u8()) {
                0 -> null
                1 -> {
                    val v = r.u32() ?: return null
                    if (v < 1 || v > GroupV2Wire.MAX_VERSION) return null
                    val sc = r.u8(); if (sc < 1 || sc > GroupV2Wire.MAX_MEMBERS) return null
                    val slots = ArrayList<Int>(sc)
                    repeat(sc) { slots.add(r.u8()) }
                    if (!GroupV2Wire.slotsStrictlyAscending(slots)) return null
                    val b = r.blob(GroupV2Wire.MAX_ROSTER_BYTES) ?: return null
                    if (b.isEmpty()) return null
                    val purpose = r.u8(); if (purpose !in 0..3) return null
                    GroupV2PendingRoster(v.toInt(), slots, b, purpose)
                }
                else -> return null
            }
            // Legacy "pending posts" (a build before 2026-12-09 kept the sealed bytes of a send in
            // flight here). Parsed with the old checks so the layout stays strict, then DISCARDED: each
            // is counted as "may not have been delivered" and never posted; the record is rewritten
            // without them at the first unlock ([GroupV2State.legacyPosts]).
            val pcount = r.u8(); if (pcount < 0 || pcount > LEGACY_MAX_PENDING_POSTS) return null
            repeat(pcount) {
                val v = r.u32() ?: return null
                if (v < 1 || v > GroupV2Wire.MAX_VERSION) return null
                val ca = r.u64() ?: return null
                val b = r.blob(GroupV2Wire.MAX_MESSAGE_BYTES) ?: return null
                val empty = b.isEmpty()
                b.secureWipe()
                if (empty || ca < 0) return null
            }
            val lost = r.lostList(MAX_LOST) ?: return null
            val ccount = r.u8(); if (ccount < 0 || ccount > MAX_CONTACT_LINKS) return null
            val links = ArrayList<GroupV2ContactLink>(ccount)
            repeat(ccount) {
                val p = r.bytes(32) ?: return null
                val c = r.str() ?: return null
                if (!isStorableId(c)) return null
                links.add(GroupV2ContactLink(p, c))
            }
            val heal = when (r.u8()) {
                0 -> null
                1 -> {
                    val st = r.u8(); if (st !in 0..2) return null
                    val hj = r.str() ?: return null
                    val hm = r.str() ?: return null
                    if (!GroupV2Wire.isCapability(hj) || !GroupV2Wire.isCapability(hm)) return null
                    val (o1, hi) = r.optStr(); if (!o1) return null
                    val (o2, hr) = r.optStr(); if (!o2) return null
                    if ((hi == null) != (hr == null)) return null
                    if (hi != null && (!isValidInboxId(hi) || !GroupV2Wire.isCapability(hr!!))) return null
                    if (st >= GroupV2Heal.STAGE_MINTED && hi == null) return null
                    val hs = r.u8() - 1; if (hs < -1 || hs > GroupV2Wire.MAX_SLOT) return null
                    if (st >= GroupV2Heal.STAGE_RESERVED && hs < 0) return null
                    GroupV2Heal(st, hj, hm, hi, hr, hs)
                }
                else -> return null
            }
            val nr = r.u8(); if (nr < 0 || nr > 64) return null
            val rb = r.u8(); if (rb !in 0..1) return null
            val announced = r.u64() ?: return null
            if (announced < 0) return null
            val removals = r.pubs(MAX_REMOVALS) ?: return null
            val undelivered = r.u8(); if (undelivered < 0 || undelivered > MAX_UNDELIVERED) return null
            val departed = r.lostList(MAX_DEPARTED) ?: return null
            val heard = r.pubs(MAX_HEARD) ?: return null
            val first = r.pubs(MAX_FIRST_MEMBERS) ?: return null
            val tagsDueAt = r.u64() ?: return null
            val askDue = r.u8(); if (askDue !in 0..1) return null
            val lastTagsAt = r.u64() ?: return null
            val lastAskAt = r.u64() ?: return null
            if (tagsDueAt < 0 || lastTagsAt < 0 || lastAskAt < 0) return null
            val introsDue = r.pubs(MAX_INTROS_DUE) ?: return null
            val everJoined = r.u8(); if (everJoined !in 0..1) return null
            val owed = r.u8()
            if (owed !in 0..1) return null
            var pending: GroupV2NextKey? = null
            var promotedAt = 0L
            val retired = ArrayList<GroupV2NextKey>()
            val keyLinks = ArrayList<GroupV2KeyLink>()
            val keyReqs = ArrayList<GroupV2KeyReq>()
            val keyRosterAt = ArrayList<Long>()
            run {
                pending = when (r.u8()) {
                    0 -> null
                    1 -> {
                        val pp = r.bytes(32) ?: return null
                        val pq = r.bytes(32) ?: return null
                        val at = r.u64() ?: return null
                        if (at < 0) return null
                        GroupV2NextKey(pp, pq, at)
                    }
                    else -> return null
                }
                promotedAt = r.u64() ?: return null
                if (promotedAt < 0) return null
                val rn = r.u8(); if (rn < 0 || rn > MAX_RETIRED) return null
                repeat(rn) {
                    val pp = r.bytes(32) ?: return null
                    val pq = r.bytes(32) ?: return null
                    retired.add(GroupV2NextKey(pp, pq))
                }
                val ln = r.u8(); if (ln < 0 || ln > MAX_KEY_LINKS) return null
                repeat(ln) {
                    val o = r.bytes(32) ?: return null
                    val n = r.bytes(32) ?: return null
                    val c = r.u8(); if (c !in 0..1) return null
                    keyLinks.add(GroupV2KeyLink(o, n, c == 1))
                }
                val qn = r.u8(); if (qn < 0 || qn > MAX_KEY_REQS) return null
                repeat(qn) {
                    val p = r.bytes(32) ?: return null
                    val cid = r.str() ?: return null
                    if (!isStorableId(cid)) return null
                    val asked = r.u64() ?: return null
                    val sent = r.u64() ?: return null
                    val np = when (r.u8()) { 0 -> null; 1 -> r.bytes(32) ?: return null; else -> return null }
                    val done = r.u64() ?: return null
                    val cf = r.u8(); if (cf !in 0..1) return null
                    if (asked < 0 || sent < 0 || done < 0 || (done != 0L && np == null)) return null
                    keyReqs.add(GroupV2KeyReq(p, cid, asked, sent, np, done, cf == 1))
                }
                val an = r.u8(); if (an < 0 || an > MAX_KEY_ROSTER_AT) return null
                repeat(an) {
                    val t = r.u64() ?: return null
                    if (t < 0) return null
                    keyRosterAt.add(t)
                }
            }
            // The three wrap-secret fields: a format-8 record never holds one (one that does is
            // not a record this app wrote).
            if (r.u8() != 0 || r.u8() != 0 || r.u8() != 0) return null
            // The admin's own-key roster is sealed with the pending key. Without that key it can never
            // be installed from here (the relay's copy is met by the fetch, like any roster): it is
            // dropped, never a reason to refuse the whole record (that would lose the group).
            val prKept = if (pr?.purpose == GroupV2PendingRoster.PURPOSE_OWN_KEY && pending == null) null else pr
            val v3 = GroupV3Record.decode(r) ?: return null
            val chains = r.blob(MAX_CHAINS_BYTES).also { if (it == null) v3.wipe() } ?: return null
            if (r.remaining() != 0) { v3.wipe(); return null }
            // The chain state must parse and belong to this phone's slot (or be the empty slot-0
            // state of a not-yet-joined record).
            val cs = GroupV2ChainState.deserialize(chains) ?: run { v3.wipe(); return null }
            val csSlot = cs.ownSlot
            val csVersion = cs.currentVersion
            cs.wipe()
            if (version > 0L && (csSlot != ownSlot || csVersion != version.toInt())) { v3.wipe(); return null }
            return GroupV2State(
                gid, status, ownSlot, priv, pub, mc, inbox, rc, adminSlot, pin, ac, acNew, acKept, name, version.toInt(),
                members, handoffs, inviter, createdAt, lastRoster, jt, joinStage, invites, prKept, lost, links, heal,
                nr, rb == 1, chains, announced, removals, (undelivered + pcount).coerceAtMost(MAX_UNDELIVERED), departed,
                heard, first, tagsDueAt, askDue == 1, lastTagsAt, lastAskAt, introsDue, everJoined == 1,
                owed == 1, pending, promotedAt, retired, keyLinks, keyReqs, keyRosterAt, v3,
            ).also { it.legacyPosts = pcount }
        }

        // ---------------------------------------------------- received invite

        fun encodeInvite(i: GroupV2ReceivedInvite): String {
            val w = W()
            w.bytes(MAGIC_INVITE); w.u8(INVITE_FMT)
            w.str(i.name); w.u8(i.slot); w.str(i.joinToken); w.u8(i.adminSlot); w.bytes(i.adminPub); w.u8(i.memberCount); w.u64(i.receivedAt)
            return encodeBase64(w.toByteArray())
        }

        fun decodeInvite(key: String, value: String): GroupV2ReceivedInvite? = try {
            if (!key.startsWith(GroupV2MetaKeys.INVITE_PREFIX)) return null
            val parts = key.removePrefix(GroupV2MetaKeys.INVITE_PREFIX).split(':')
            if (parts.size != 2 || !isGroupId(parts[0]) || !isStorableId(parts[1])) return null
            val r = R(decodeBase64(value))
            if (!(r.bytes(4) ?: return null).contentEquals(MAGIC_INVITE)) return null
            if (r.u8() != INVITE_FMT) return null
            val name = r.str() ?: return null
            if (!nameOk(name)) return null
            val slot = r.u8(); if (!GroupV2Wire.isSlot(slot)) return null
            val jt = r.str() ?: return null
            if (!GroupV2Wire.isCapability(jt)) return null
            val asl = r.u8(); if (!GroupV2Wire.isSlot(asl)) return null
            val apk = r.bytes(32) ?: return null
            val n = r.u8(); if (n < 1 || n > GroupV2Wire.MAX_MEMBERS) return null
            val ts = r.u64() ?: return null
            if (ts <= 0 || r.remaining() != 0) return null
            GroupV2ReceivedInvite(parts[0], parts[1], name, slot, jt, asl, apk, n, ts)
        } catch (_: Throwable) {
            null
        }

        // ---------------------------------------------------- declined invite (tombstone)

        fun encodeDeclined(joinToken: String, slot: Int, declinedAt: Long): String {
            val w = W()
            w.bytes(MAGIC_DECLINED); w.u8(FMT)
            w.str(joinToken); w.u8(slot); w.u64(declinedAt)
            return encodeBase64(w.toByteArray())
        }

        /** (join token, slot, declined at) of a tombstone under an invite key; null when the value is not one. */
        fun decodeDeclined(value: String): Triple<String, Int, Long>? = try {
            val r = R(decodeBase64(value))
            if (!(r.bytes(4) ?: return null).contentEquals(MAGIC_DECLINED) || r.u8() != FMT) return null
            val jt = r.str() ?: return null
            if (!GroupV2Wire.isCapability(jt)) return null
            val slot = r.u8(); if (!GroupV2Wire.isSlot(slot)) return null
            val ts = r.u64() ?: return null
            if (ts <= 0 || r.remaining() != 0) return null
            Triple(jt, slot, ts)
        } catch (_: Throwable) {
            null
        }

        // ---------------------------------------------------- create op

        fun encodeCreate(c: GroupV2CreateOp): String {
            val w = W()
            w.bytes(MAGIC_CREATE); w.u8(CREATE_FMT)
            w.str(c.opId); w.str(c.name)
            w.u8(c.contactIds.size); for (x in c.contactIds) w.str(x)
            w.bytes(c.ownPriv); w.bytes(c.ownPub)
            w.str(c.adminCap); w.str(c.memberCap)
            w.optStr(c.inboxId); w.optStr(c.readCap)
            w.u64(c.createdAt)
            val b = w.toByteArray()
            return try { encodeBase64(b) } finally { b.secureWipe() }
        }

        fun decodeCreate(key: String, value: String): GroupV2CreateOp? = try {
            val opId = key.removePrefix(GroupV2MetaKeys.CREATE_PREFIX)
            if (!key.startsWith(GroupV2MetaKeys.CREATE_PREFIX) || !isOpId(opId)) return null
            val r = R(decodeBase64(value))
            if (!(r.bytes(4) ?: return null).contentEquals(MAGIC_CREATE) || r.u8() != CREATE_FMT) return null
            if (r.str() != opId) return null
            val name = r.str() ?: return null
            if (!nameOk(name)) return null
            val n = r.u8(); if (n < 0 || n > GroupV2Wire.MAX_MEMBERS - 1) return null
            val cids = ArrayList<String>(n)
            repeat(n) { val c = r.str() ?: return null; if (!isStorableId(c)) return null; cids.add(c) }
            val priv = r.bytes(32) ?: return null
            val pub = r.bytes(32) ?: return null
            val ac = r.str() ?: return null
            val mc = r.str() ?: return null
            if (!GroupV2Wire.isCapability(ac) || !GroupV2Wire.isCapability(mc)) return null
            val (o1, ib) = r.optStr(); if (!o1) return null
            val (o2, rc) = r.optStr(); if (!o2) return null
            if ((ib == null) != (rc == null)) return null
            if (ib != null && (!isValidInboxId(ib) || !GroupV2Wire.isCapability(rc!!))) return null
            val ts = r.u64() ?: return null
            if (ts < 0 || r.remaining() != 0) return null
            GroupV2CreateOp(opId, name, cids, priv, pub, ac, mc, ib, rc, ts)
        } catch (_: Throwable) {
            null
        }
    }

    // ------------------------------------------------------------ group I/O

    fun readGroup(groupId: String): GroupV2Read {
        if (!isGroupId(groupId)) return GroupV2Read.Absent
        val raw = try {
            vault.getMeta(GroupV2MetaKeys.stateKey(groupId))
        } catch (e: Exception) {
            platformLogWarn(TAG, "group record read failed: ${e::class.simpleName}")
            return GroupV2Read.Unreadable
        } ?: return GroupV2Read.Absent
        val s = decodeState(groupId, raw) ?: return GroupV2Read.Corrupt
        return GroupV2Read.Present(s)
    }

    /** The commit point of every group step. Throws on a vault failure (the caller fails closed). */
    @Throws(Throwable::class)
    fun putGroup(state: GroupV2State) {
        vault.putMeta(GroupV2MetaKeys.stateKey(state.groupId), encodeState(state))
    }

    /** Presence only (no decode). A failed read answers true: never treat ambiguity as "no group". */
    fun hasGroup(groupId: String): Boolean = try {
        vault.getMeta(GroupV2MetaKeys.stateKey(groupId)) != null
    } catch (_: Exception) {
        true
    }

    fun deleteGroupRecord(groupId: String) {
        try { vault.deleteMeta(GroupV2MetaKeys.stateKey(groupId)) } catch (_: Exception) { }
    }

    /** Every group id with a record. Empty on a scan failure (callers retry next sweep). */
    fun groupIds(): List<String> = try {
        vault.metaKeys().filter { it.startsWith(GroupV2MetaKeys.STATE_PREFIX) }
            .map { it.removePrefix(GroupV2MetaKeys.STATE_PREFIX) }.filter { isGroupId(it) }.sorted()
    } catch (e: Exception) {
        platformLogWarn(TAG, "group key scan failed: ${e::class.simpleName}")
        emptyList()
    }

    // ------------------------------------------------------- invites I/O

    /** Every still-valid received invite, oldest first. Expired / corrupt rows are deleted; unreadable rows left. */
    /** [scannedKeys]: a key scan the caller has already made and checked ("Pair again" guard); null = scan here. */
    fun loadInvites(now: Long, scannedKeys: List<String>? = null): List<GroupV2ReceivedInvite> {
        val keys = try { (scannedKeys ?: vault.metaKeys()).filter { it.startsWith(GroupV2MetaKeys.INVITE_PREFIX) } } catch (_: Exception) { return emptyList() }
        val live = ArrayList<GroupV2ReceivedInvite>()
        for (k in keys) {
            when (val r = vault.readMetaForGc(k, TAG, "group v2 invite")) {
                MetaRead.Unreadable -> continue
                is MetaRead.Read -> {
                    // A decline tombstone is not an invite: kept until it lapses like one.
                    val tomb = r.raw?.let { decodeDeclined(it) }
                    if (tomb != null) {
                        if (now - tomb.third >= RECEIVED_INVITE_TTL_MS) try { vault.deleteMeta(k) } catch (_: Exception) { }
                        continue
                    }
                    val inv = r.raw?.let { decodeInvite(k, it) }
                    // A future stamp is never "expired" (a clock jump must not eat an invite).
                    if (inv == null || now - inv.receivedAt >= RECEIVED_INVITE_TTL_MS) {
                        try { vault.deleteMeta(k) } catch (_: Exception) { }
                    } else live.add(inv)
                }
            }
        }
        live.sortWith(compareBy({ it.receivedAt }, { it.groupId }, { it.inviterContactId }))
        val over = live.size - MAX_RECEIVED_INVITES
        if (over > 0) {
            for (i in 0 until over) removeInvite(live[i].groupId, live[i].inviterContactId)
            return live.drop(over)
        }
        return live
    }

    fun putInvite(i: GroupV2ReceivedInvite): Boolean = try {
        vault.putMeta(GroupV2MetaKeys.inviteKey(i.groupId, i.inviterContactId), encodeInvite(i)); true
    } catch (e: Throwable) {
        platformLogWarn(TAG, "invite not persisted: ${e::class.simpleName}"); false
    }

    fun removeInvite(groupId: String, contactId: String) {
        try { vault.deleteMeta(GroupV2MetaKeys.inviteKey(groupId, contactId)) } catch (_: Exception) { }
    }

    /** Replaces the parked invite with a decline tombstone (S-H2: a re-sent invite must not prompt again). */
    fun putDeclined(groupId: String, contactId: String, joinToken: String, slot: Int, now: Long) {
        try {
            vault.putMeta(GroupV2MetaKeys.inviteKey(groupId, contactId), encodeDeclined(joinToken, slot, now))
        } catch (e: Throwable) {
            // Not durable: the parked invite goes anyway; a re-sent invite may prompt again.
            platformLogWarn(TAG, "decline not persisted: ${e::class.simpleName}")
            removeInvite(groupId, contactId)
        }
    }

    /** The tombstone of an invite from [contactId] for [groupId] this phone declined, if one is kept. */
    fun declined(groupId: String, contactId: String): Triple<String, Int, Long>? = try {
        vault.getMeta(GroupV2MetaKeys.inviteKey(groupId, contactId))?.let { decodeDeclined(it) }
    } catch (_: Exception) { null }

    /** A parked (not declined) invite from [contactId] for [groupId]; null when none or unreadable. */
    fun parked(groupId: String, contactId: String): GroupV2ReceivedInvite? = try {
        val k = GroupV2MetaKeys.inviteKey(groupId, contactId)
        vault.getMeta(k)?.let { decodeInvite(k, it) }
    } catch (_: Exception) { null }

    // ------------------------------------------------------- create I/O

    fun loadCreates(): List<GroupV2CreateOp> {
        val keys = try { vault.metaKeys().filter { it.startsWith(GroupV2MetaKeys.CREATE_PREFIX) } } catch (_: Exception) { return emptyList() }
        val out = ArrayList<GroupV2CreateOp>()
        for (k in keys) {
            when (val r = vault.readMetaForGc(k, TAG, "group v2 create")) {
                MetaRead.Unreadable -> continue
                is MetaRead.Read -> {
                    val c = r.raw?.let { decodeCreate(k, it) }
                    if (c == null) { try { vault.deleteMeta(k) } catch (_: Exception) { } } else out.add(c)
                }
            }
        }
        return out.sortedBy { it.createdAt }
    }

    @Throws(Throwable::class)
    fun putCreate(c: GroupV2CreateOp) { vault.putMeta(GroupV2MetaKeys.createKey(c.opId), encodeCreate(c)) }

    fun removeCreate(opId: String) {
        try { vault.deleteMeta(GroupV2MetaKeys.createKey(opId)) } catch (_: Exception) { }
    }
}

private typealias W = GroupV2Wire.Writer
private typealias R = GroupV2Wire.Reader
