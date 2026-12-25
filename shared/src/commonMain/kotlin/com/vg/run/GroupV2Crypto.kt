package com.vg.run

// ---------------------------------------------------------------------------
// GroupV2Crypto — client cryptography of relay groups ("groups v2").
//
// Contract: docs/relay-groups-wire.md section 3 (keys, sender chain), 3.1
// (roster seal / acceptance, hand-off tags, admin-capability wrap) and 3.2
// (message seal / tag / open). Byte layouts are in GroupV2Wire, chain state in
// GroupV2Chains.
//
// ONE DELIBERATE DEVIATION from the 3.1 text (reported to the contract owner):
// the content-key wrap's associated data additionally binds SHA-256 of the
// body ciphertext:
//     wrap AAD = "RG3W" ‖ groupId ‖ H ‖ u8(slot) ‖ SHA-256(body ciphertext)
// (format 8, [GroupV3Chain.wrapAad]; 2.0's label was "RG2W"). Without it every member of a roster knows that roster's content key and can
// re-encrypt a DIFFERENT body under the same header and wraps (the body AAD
// only covers H); a member colluding with (or acting as) a dishonest relay
// could then hand another member a forged version-n roster naming itself
// admin, choosing the group secret and the member list. Binding the body hash
// into each per-member wrap (which only the author and that member can
// compute) closes it. Sizes are unchanged and the relay never parses rosters.
//
// Hygiene: ECDH outputs, pair keys, content keys and the group secret are
// wiped as soon as they are no longer needed; tags compare in constant time;
// nothing here logs. Pure commonMain over PlatformCrypto.
// ---------------------------------------------------------------------------

/**
 * The three sub-keys of one pair key (3): `Kwrap`, `Ktag`, `Kho`. The 32-byte pair key itself is
 * wiped right after the sub-keys are derived. Call [wipe] when the holder is done.
 */
internal class GroupV2PairKeys(val wrapKey: ByteArray, val tagKey: ByteArray, val handoffKey: ByteArray) {
    fun wipe() {
        wrapKey.secureWipe(); tagKey.secureWipe(); handoffKey.secureWipe()
    }
}

/**
 * Caller-held cache of pair keys for one group and one own member key (the tag hot path: up to
 * 63 tags per message). Keyed by the peer's public key, so a slot that is re-used by a different
 * member gets a different entry. RAM only; never persisted. Holds [ownPrivate] BY REFERENCE: it
 * must stay valid (unwiped) for the cache's lifetime. Call [wipe] on lock / group close.
 */
internal class GroupV2PairKeyCache(
    private val groupId: ByteArray,
    private val ownPrivate: ByteArray,
    private val ownPublic: ByteArray,
) {
    private val entries = HashMap<String, GroupV2PairKeys>()

    /** Pair keys with [peerPub] (derived once, then cached); null on a degenerate / malformed key. */
    fun get(peerPub: ByteArray): GroupV2PairKeys? {
        val id = encodeBase64Url(peerPub)
        entries[id]?.let { return it }
        val k = GroupV2Crypto.derivePairKeys(groupId, ownPrivate, ownPublic, peerPub) ?: return null
        if (entries.size >= MAX_ENTRIES) clearEntries()
        entries[id] = k
        return k
    }

    /** True when this cache was built for exactly this own public key. */
    fun isFor(ownPub: ByteArray): Boolean = ownPublic.contentEquals(ownPub)

    fun wipe() = clearEntries()

    private fun clearEntries() {
        val all = entries.values.toList() // snapshot before clearing (K/N map views)
        entries.clear()
        for (k in all) k.wipe()
    }

    private companion object { const val MAX_ENTRIES = 256 }
}

/**
 * A message blob whose OWN tag verified (3.2 Receiving step 2). The constructor is private: the
 * only way to obtain one is [verify], so [GroupV2ChainState.receive] (which requires it) can never
 * touch chain state for an unauthenticated blob.
 */
internal class GroupV2VerifiedMessage private constructor(
    val blob: GroupV2MessageBlob,
    val ownSlot: Int,
    val senderPub: ByteArray,
) {
    companion object {
        /**
         * Verifies [ownSlot]'s tag in [blob] under [tagKey] = `Ktag(sender, own)` derived with
         * [senderPub]. Constant-time comparison. Null when there is no own tag or it is wrong.
         */
        fun verify(
            groupId: ByteArray,
            blob: GroupV2MessageBlob,
            ownSlot: Int,
            senderPub: ByteArray,
            tagKey: ByteArray,
        ): GroupV2VerifiedMessage? {
            if (blob.senderSlot == ownSlot) return null
            val own = blob.tags.firstOrNull { it.slot == ownSlot } ?: return null
            val expected = GroupV2Crypto.messageTag(tagKey, groupId, blob.version, blob.senderSlot, blob.counter, blob.ciphertext)
                ?: return null
            val ok = constantTimeEquals(expected, own.tag)
            expected.secureWipe()
            return if (ok) GroupV2VerifiedMessage(blob, ownSlot, senderPub.copyOf()) else null
        }
    }
}

/** An accepted roster (3.1 step 4 inputs). Holds the chain starts: call [wipe] after installing. */
internal class GroupV2AcceptedRoster(
    val version: Int,
    val authorSlot: Int,
    val authorPub: ByteArray,
    /** Admin from this version on; [adminPub] is the new pin. */
    val adminSlot: Int,
    val adminPub: ByteArray,
    val name: String,
    val members: List<GroupV2Member>,
    /** CK0 of every member slot; the group secret itself is already erased. */
    val chainStarts: Map<Int, ByteArray>,
    /** The admin capability, only when this phone is [adminSlot] and the roster carried it. Rotate it (2.10) before any other admin call. */
    val adminCapability: String?,
    /** The hand-off records, to be copied unchanged by this phone if it is or becomes admin. */
    val handoffs: List<GroupV2HandoffRecord>,
    val timestampMs: Long,
    /**
     * This phone's chain at `version + 1` ([GroupV3MemberOpenResult.Opened.commit]), to be
     * committed IN THE INSTALL COMMIT of this version. Wiped by [wipe]: take a copy first.
     */
    val chainNext: GroupV3MemberChainValue? = null,
) {
    /** Installs into [chains] (members + chain starts). False when [chains] refuses (not newer, own slot missing). */
    fun installInto(chains: GroupV2ChainState, nowMs: Long): Boolean =
        chains.install(version, members.map { it.slot to it.pub }, chainStarts, nowMs)

    fun wipe() { for (v in chainStarts.values.toList()) v.secureWipe(); chainNext?.wipe() }
}

internal enum class GroupV2RosterReject {
    BAD_INPUT,
    MALFORMED,
    STALE_VERSION,
    NO_OWN_WRAP,
    BAD_KEY,
    WRAP_OPEN_FAILED,
    BODY_OPEN_FAILED,
    BODY_MALFORMED,
    AUTHOR_NOT_TRUSTED,
    HANDOFF_TAG_INVALID,
    OWN_MEMBER_MISSING,
    AUTHOR_NOT_MEMBER,
    ADMIN_NOT_MEMBER,
    WRAP_SET_MISMATCH,
    ADMIN_CAP_INVALID,
    /** Format 8: the own chain is already past this version (installed here already). */
    CHAIN_PAST,
    /** Format 8: the version is more than [GroupV3Chain.MAX_STEPS] above the own chain. */
    CHAIN_TOO_FAR,
}

internal sealed class GroupV2RosterResult {
    class Accepted(val roster: GroupV2AcceptedRoster) : GroupV2RosterResult()
    class Rejected(val reason: GroupV2RosterReject) : GroupV2RosterResult()
}

/** Outcome of [GroupV2Crypto.sealRosterV3]. */
internal sealed class GroupV3RosterSeal {
    class Sealed(val roster: GroupV2SealedRoster) : GroupV3RosterSeal()
    /** These members cannot be wrapped for at this version (owner decision: they are left out). Nothing was sealed. */
    class ShutOut(val members: List<GroupV3ShutOut>) : GroupV3RosterSeal()
    object Failed : GroupV3RosterSeal()
}

/** A sealed roster for `PUT /group/{gid}/roster`, plus the author's own chain starts. Call [wipe]. */
internal class GroupV2SealedRoster(val blob: ByteArray, val version: Int, val slots: List<Int>, val chainStarts: Map<Int, ByteArray>) {
    fun wipe() { for (v in chainStarts.values.toList()) v.secureWipe() }
}

internal sealed class GroupV2SealResult {
    /** [blob] is the exact body to post; repeat THESE bytes on a transport failure. */
    class Sealed(val blob: ByteArray, val version: Int, val counter: Long) : GroupV2SealResult()
    object NoRoster : GroupV2SealResult()
    object BadInput : GroupV2SealResult()
    object TooLarge : GroupV2SealResult()
    object KeyFailure : GroupV2SealResult()
    object Exhausted : GroupV2SealResult()
}

internal enum class GroupV2DropReason {
    MALFORMED,
    VERSION_NOT_HELD,
    NOT_MEMBER,
    OWN_SLOT,
    BAD_TAG,
    REPLAY,
    GAP_TOO_LARGE,
    DECRYPT_FAILED,
    BAD_PLAINTEXT,
    UNKNOWN_KIND,
    /** finding D01 (manager-side): the blob's version is above the relay's current version, so no member posted it. */
    VERSION_AHEAD_OF_RELAY,
}

/** Outcome of [GroupV2Crypto.openMessage]. [stateChanged] = persist the chain state. */
internal sealed class GroupV2OpenResult(val stateChanged: Boolean) {
    class Message(
        val version: Int,
        val senderSlot: Int,
        val counter: Long,
        val kind: Int,
        val timestampMs: Long,
        val payload: ByteArray,
        stateChanged: Boolean,
    ) : GroupV2OpenResult(stateChanged)

    /** The blob's version is newer than held: accept the roster first, then retry; still unknown → release (do not ack). */
    class NeedRoster(val version: Int, stateChanged: Boolean) : GroupV2OpenResult(stateChanged)

    /** Drop and acknowledge. */
    class Drop(val reason: GroupV2DropReason, stateChanged: Boolean) : GroupV2OpenResult(stateChanged)
}

internal object GroupV2Crypto {

    private val W = GroupV2Wire
    private val ONE = byteArrayOf(0x01)
    private val TWO = byteArrayOf(0x02)
    private val SUB_WRAP = "wrap".encodeToByteArray()
    private val SUB_TAG = "tag".encodeToByteArray()
    private val SUB_HANDOFF = "handoff".encodeToByteArray()

    // ------------------------------------------------------------ keys (3)

    private fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
        for (i in 0 until minOf(a.size, b.size)) {
            val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
            if (d != 0) return d
        }
        return a.size - b.size
    }

    /**
     * The 32-byte pair key `K` (3). Null on a malformed input or a degenerate (low-order, all-zero)
     * ECDH result. The caller wipes the result.
     */
    fun pairKey(groupId: ByteArray, ownPrivate: ByteArray, ownPublic: ByteArray, peerPublic: ByteArray): ByteArray? {
        if (groupId.size != W.GROUP_ID_BYTES) return null
        if (ownPrivate.size != W.KEY_BYTES || ownPublic.size != W.PUB_BYTES || peerPublic.size != W.PUB_BYTES) return null
        val shared = try {
            x25519EcdhChecked(ownPrivate, peerPublic)
        } catch (_: Exception) {
            return null
        }
        if (shared.size != W.KEY_BYTES) { shared.secureWipe(); return null }
        val (lo, hi) = if (compareUnsigned(ownPublic, peerPublic) <= 0) ownPublic to peerPublic else peerPublic to ownPublic
        val info = W.concat(W.LABEL_PAIR, lo, hi)
        return try {
            hkdfSha256(shared, groupId, info, 32)
        } catch (_: Exception) {
            null
        } finally {
            shared.secureWipe()
        }
    }

    /** `Kwrap`, `Ktag`, `Kho` of the pair key with [peerPublic]; the pair key itself is wiped. */
    fun derivePairKeys(groupId: ByteArray, ownPrivate: ByteArray, ownPublic: ByteArray, peerPublic: ByteArray): GroupV2PairKeys? {
        val k = pairKey(groupId, ownPrivate, ownPublic, peerPublic) ?: return null
        return try {
            GroupV2PairKeys(hmacSha256(k, SUB_WRAP), hmacSha256(k, SUB_TAG), hmacSha256(k, SUB_HANDOFF))
        } catch (_: Exception) {
            null
        } finally {
            k.secureWipe()
        }
    }

    /**
     * Contract revision 7 (8.1), the `g2key` proof of possession:
     * `HMAC-SHA256(pairKey(newKey, adminKey), "RG2P" ‖ groupId ‖ u8(slot) ‖ currentPub ‖ newPub)` (32 bytes).
     * The member computes it with the NEW private key and the admin's public key; the admin with its
     * own private key and [newPub] (the pair key is symmetric). Null on a malformed or degenerate input.
     */
    fun keyProof(
        groupId: ByteArray, ownPrivate: ByteArray, ownPublic: ByteArray, peerPublic: ByteArray,
        slot: Int, currentPub: ByteArray, newPub: ByteArray,
    ): ByteArray? {
        if (!W.isSlot(slot) || currentPub.size != W.PUB_BYTES || newPub.size != W.PUB_BYTES) return null
        val k = pairKey(groupId, ownPrivate, ownPublic, peerPublic) ?: return null
        return try {
            hmacSha256(k, W.concat("RG2P".encodeToByteArray(), groupId, W.u8(slot), currentPub, newPub))
        } catch (_: Exception) {
            null
        } finally {
            k.secureWipe()
        }
    }

    /** `CK0 = HMAC(GS, "RG2C" ‖ u32(version) ‖ u8(slot))`. */
    fun chainStart(groupSecret: ByteArray, version: Int, slot: Int): ByteArray {
        require(groupSecret.size == W.KEY_BYTES && W.isVersion(version) && W.isSlot(slot)) { "bad chain input" }
        return hmacSha256(groupSecret, W.concat(W.LABEL_CHAIN, W.u32(version), W.u8(slot)))
    }

    /** `MK(i) = HMAC(CK(i), 0x01)`. */
    fun messageKey(ck: ByteArray): ByteArray = hmacSha256(ck, ONE)

    /** `CK(i+1) = HMAC(CK(i), 0x02)`. */
    fun nextChainKey(ck: ByteArray): ByteArray = hmacSha256(ck, TWO)

    // ------------------------------------------------------ hand-off (3.1)

    private fun handoffInput(groupId: ByteArray, version: Int, fromSlot: Int, fromPub: ByteArray, toSlot: Int, toPub: ByteArray): ByteArray =
        W.concat(W.LABEL_HANDOFF, groupId, W.u32(version), W.u8(fromSlot), fromPub, W.u8(toSlot), toPub)

    /** `HMAC(Kho(from, s), "RG2H" ‖ groupId ‖ u32(version) ‖ u8(fromSlot) ‖ fromPub ‖ u8(toSlot) ‖ toPub)[0..16]`. */
    fun handoffTag(handoffKey: ByteArray, groupId: ByteArray, version: Int, fromSlot: Int, fromPub: ByteArray, toSlot: Int, toPub: ByteArray): ByteArray? {
        if (groupId.size != W.GROUP_ID_BYTES || !W.isVersion(version) || !W.isSlot(fromSlot) || !W.isSlot(toSlot)) return null
        if (fromPub.size != W.PUB_BYTES || toPub.size != W.PUB_BYTES || handoffKey.size != W.KEY_BYTES) return null
        val full = hmacSha256(handoffKey, handoffInput(groupId, version, fromSlot, fromPub, toSlot, toPub))
        val out = full.copyOf(W.TAG_BYTES)
        full.secureWipe()
        return out
    }

    /**
     * The outgoing admin's hand-off record for roster [version] (the hand-off roster itself): one
     * tag for every member of [members] (the hand-off roster's member list) except [fromSlot].
     * Null on bad input or a degenerate member key.
     *
     * Contract revision 8 (9.3): [fromSlot] == [toSlot] is the admin replacing its OWN key. The
     * roster then lists [toPub] at that slot, so [fromPublic] is not (and must not be) in [members].
     */
    fun createHandoffRecord(
        groupId: ByteArray,
        version: Int,
        fromPrivate: ByteArray,
        fromPublic: ByteArray,
        fromSlot: Int,
        toSlot: Int,
        toPub: ByteArray,
        members: List<GroupV2Member>,
    ): GroupV2HandoffRecord? {
        if (!W.slotsStrictlyAscending(members.map { it.slot })) return null
        if (members.none { it.slot == toSlot && it.pub.contentEquals(toPub) }) return null
        if (fromSlot == toSlot) {
            if (toPub.contentEquals(fromPublic) || members.any { it.pub.contentEquals(fromPublic) }) return null
        } else if (members.none { it.slot == fromSlot && it.pub.contentEquals(fromPublic) }) return null
        val tags = ArrayList<GroupV2SlotTag>()
        for (m in members) {
            if (m.slot == fromSlot) continue
            val keys = derivePairKeys(groupId, fromPrivate, fromPublic, m.pub) ?: return null
            val t = try {
                handoffTag(keys.handoffKey, groupId, version, fromSlot, fromPublic, toSlot, toPub)
            } finally {
                keys.wipe()
            } ?: return null
            tags.add(GroupV2SlotTag(m.slot, t))
        }
        val rec = GroupV2HandoffRecord(version, fromSlot, fromPublic.copyOf(), toSlot, toPub.copyOf(), tags)
        return if (W.handoffsValid(listOf(rec))) rec else null
    }

    /** [existing] plus [record], keeping the newest 8 (3.1). Null if [record] is not newer than the last one. */
    fun appendHandoff(existing: List<GroupV2HandoffRecord>, record: GroupV2HandoffRecord): List<GroupV2HandoffRecord>? {
        val all = existing + record
        val kept = if (all.size > W.MAX_HANDOFFS) all.subList(all.size - W.MAX_HANDOFFS, all.size).toList() else all
        return if (W.handoffsValid(kept) && W.handoffsValid(existing)) kept else null
    }

    // ------------------------------------------------------- roster (3.1)

    private fun bodyAad(groupId: ByteArray, header: ByteArray) = W.concat(W.LABEL_BODY, groupId, header)

    private fun adminCapAad(groupId: ByteArray, version: Int) = W.concat(W.LABEL_ADMIN_CAP, groupId, W.u32(version))

    /** What the wrap step of [sealCore] made. */
    private sealed class Wraps {
        class Made(val wraps: List<GroupV2Wrap>) : Wraps()
        class Shut(val members: List<GroupV3ShutOut>) : Wraps()
        object Fail : Wraps()
    }

    private sealed class SealCore {
        class Done(val roster: GroupV2SealedRoster) : SealCore()
        class Shut(val members: List<GroupV3ShutOut>) : SealCore()
        object Fail : SealCore()
    }

    /**
     * The roster seal around the wraps: header, body, body hash, chain starts. The body is sealed
     * with a fresh content key under [groupSecret]; [adminCapability] (43-char b64url) is wrapped to
     * the member at [adminSlot] when non-null (hand-off); [handoffs] are copied in as given (oldest
     * first, at most 8; append a new record with [appendHandoff] first). [makeWraps] seals the content key once per member (ascending by slot) for the
     * header and body hash it is given. Every intermediate is wiped here.
     */
    private fun sealCore(
        groupId: ByteArray,
        version: Int,
        authorPrivate: ByteArray,
        authorPublic: ByteArray,
        authorSlot: Int,
        adminSlot: Int,
        name: String,
        members: List<GroupV2Member>,
        adminCapability: String?,
        handoffs: List<GroupV2HandoffRecord>,
        timestampMs: Long,
        groupSecret: ByteArray,
        makeWraps: (header: ByteArray, bodyHash: ByteArray, contentKey: ByteArray) -> Wraps,
    ): SealCore {
        if (groupId.size != W.GROUP_ID_BYTES || groupSecret.size != W.KEY_BYTES) return SealCore.Fail
        val header = W.encodeRosterHeader(version, authorSlot, authorPublic) ?: return SealCore.Fail
        if (members.none { it.slot == authorSlot && it.pub.contentEquals(authorPublic) }) return SealCore.Fail
        val adminMember = members.firstOrNull { it.slot == adminSlot } ?: return SealCore.Fail
        if (handoffs.any { it.version > version }) return SealCore.Fail
        if (adminCapability != null && !W.isCapability(adminCapability)) return SealCore.Fail

        val contentKey = generateSecureRandom(W.KEY_BYTES)
        var bodyPlain: ByteArray? = null
        val chainStarts = HashMap<Int, ByteArray>()
        var ok = false
        try {
            val capWrap: ByteArray? = if (adminCapability != null) {
                val keys = derivePairKeys(groupId, authorPrivate, authorPublic, adminMember.pub) ?: return SealCore.Fail
                try {
                    aesGcmEncrypt(adminCapability.encodeToByteArray(), keys.wrapKey, adminCapAad(groupId, version))
                } finally {
                    keys.wipe()
                }
            } else null
            val body = GroupV2RosterBody(adminSlot, name, groupSecret, members, capWrap, handoffs, timestampMs)
            bodyPlain = W.encodeRosterBody(body) ?: return SealCore.Fail
            val bodyCt = aesGcmEncrypt(bodyPlain, contentKey, bodyAad(groupId, header))
            val bodyHash = sha256(bodyCt)
            val wraps = when (val w = makeWraps(header, bodyHash, contentKey)) {
                is Wraps.Made -> w.wraps
                is Wraps.Shut -> return SealCore.Shut(w.members)
                Wraps.Fail -> return SealCore.Fail
            }
            val blob = W.encodeRosterBlob(GroupV2RosterBlob(version, authorSlot, authorPublic, header, wraps, bodyCt)) ?: return SealCore.Fail
            for (m in members) chainStarts[m.slot] = chainStart(groupSecret, version, m.slot)
            ok = true
            return SealCore.Done(GroupV2SealedRoster(blob, version, members.map { it.slot }, chainStarts))
        } catch (_: Exception) {
            return SealCore.Fail
        } finally {
            contentKey.secureWipe()
            bodyPlain?.secureWipe()
            if (!ok) for (v in chainStarts.values.toList()) v.secureWipe()
        }
    }

    /**
     * A format-8 roster (Rún 3.0, docs/build-spec-3.0.md 4 / 13.6 / 14.3): a fresh random group
     * secret, the header with format byte [GroupV2Wire.ROSTER_FMT_V3], and every
     * member's wrap made by [GroupV3AdminChains.seal] — the content key under
     * `HKDF(s(version) ‖ Kwrap(author, member), gid, "run-grp3-wrap")`, AAD label "RG3W". [chains]
     * is NOT changed (never step at seal time; the install commit does). A member the table cannot
     * wrap for is reported ([GroupV3RosterSeal.ShutOut]) and nothing is sealed: leave it out and
     * seal again.
     */
    fun sealRosterV3(
        groupId: ByteArray,
        version: Int,
        authorPrivate: ByteArray,
        authorPublic: ByteArray,
        authorSlot: Int,
        adminSlot: Int,
        name: String,
        members: List<GroupV2Member>,
        adminCapability: String?,
        handoffs: List<GroupV2HandoffRecord>,
        timestampMs: Long,
        chains: GroupV3AdminChains,
    ): GroupV3RosterSeal {
        val gs = generateSecureRandom(W.KEY_BYTES)
        val kwraps = ArrayList<ByteArray>()
        try {
            val r = sealCore(groupId, version, authorPrivate, authorPublic, authorSlot, adminSlot, name, members, adminCapability, handoffs, timestampMs, gs) { header, bodyHash, contentKey ->
                val kwrapOf: (ByteArray) -> ByteArray? = { pub ->
                    derivePairKeys(groupId, authorPrivate, authorPublic, pub)?.let { k ->
                        try { k.wrapKey.copyOf().also { kwraps.add(it) } } finally { k.wipe() }
                    }
                }
                when (val s = chains.seal(groupId, version, header, bodyHash, contentKey, members, kwrapOf)) {
                    is GroupV3AdminSealResult.Sealed -> { s.wipe(); Wraps.Made(s.wraps) }
                    is GroupV3AdminSealResult.ShutOut -> Wraps.Shut(s.members)
                    GroupV3AdminSealResult.BadInput -> Wraps.Fail
                }
            }
            return when (r) {
                is SealCore.Done -> GroupV3RosterSeal.Sealed(r.roster)
                is SealCore.Shut -> GroupV3RosterSeal.ShutOut(r.members)
                SealCore.Fail -> GroupV3RosterSeal.Failed
            }
        } finally {
            gs.secureWipe()
            for (k in kwraps) k.secureWipe()
        }
    }

    /**
     * Accepts a roster blob (3.1 "Accepting a roster"; header format byte
     * [GroupV2Wire.ROSTER_FMT_V3], an older roster is MALFORMED). Nothing is installed here: on
     * success the caller installs [GroupV2AcceptedRoster] (members, name, version, chain starts, new
     * admin pin, admin capability) and then wipes it. A rejection returns a reason and changes
     * nothing. [pinnedAdminPub] is the currently pinned admin key (from the invite for a new member,
     * whose [heldVersion] is 0). The own
     * wrap opens only with a key made from [held], this phone's chain value of [ownPublic]
     * ([GroupV3MemberSide.open]: a COPY is stepped; [held] is not changed). On success
     * [GroupV2AcceptedRoster.chainNext] is the chain at `version + 1`, to be committed IN THE
     * INSTALL COMMIT of this version and nowhere else. Refusals of the chain itself:
     * [GroupV2RosterReject.CHAIN_PAST] (this phone is already past this version: it installed it
     * or a later one), [GroupV2RosterReject.CHAIN_TOO_FAR] (beyond the step bound),
     * [GroupV2RosterReject.WRAP_OPEN_FAILED].
     */
    fun acceptRosterV3(
        groupId: ByteArray,
        blob: ByteArray,
        ownPrivate: ByteArray,
        ownPublic: ByteArray,
        ownSlot: Int,
        pinnedAdminPub: ByteArray,
        heldVersion: Int,
        held: GroupV3MemberChainValue,
    ): GroupV2RosterResult = try {
        if (!held.isFor(ownPublic)) reject(GroupV2RosterReject.BAD_INPUT)
        else acceptRosterInner(groupId, blob, ownPrivate, ownPublic, ownSlot, pinnedAdminPub, heldVersion) { rb, ownWrap, bodyHash, kwrap ->
            when (val o = GroupV3MemberSide.open(groupId, held, rb.version, kwrap, rb.headerBytes, ownSlot, bodyHash, ownWrap)) {
                is GroupV3MemberOpenResult.Opened -> OwnOpen.Ok(o.contentKey, o.commit)
                GroupV3MemberOpenResult.AlreadyPast -> OwnOpen.Fail(GroupV2RosterReject.CHAIN_PAST)
                GroupV3MemberOpenResult.TooFar -> OwnOpen.Fail(GroupV2RosterReject.CHAIN_TOO_FAR)
                GroupV3MemberOpenResult.WrapOpenFailed -> OwnOpen.Fail(GroupV2RosterReject.WRAP_OPEN_FAILED)
                GroupV3MemberOpenResult.BadInput -> OwnOpen.Fail(GroupV2RosterReject.BAD_INPUT)
            }
        }
    } catch (_: Exception) {
        GroupV2RosterResult.Rejected(GroupV2RosterReject.MALFORMED)
    }

    /** How the own wrap opened (or why not). [chainNext]: the chain at `version + 1`. */
    private sealed class OwnOpen {
        class Ok(val contentKey: ByteArray, val chainNext: GroupV3MemberChainValue?) : OwnOpen()
        class Fail(val reason: GroupV2RosterReject) : OwnOpen()
    }

    private fun reject(r: GroupV2RosterReject) = GroupV2RosterResult.Rejected(r)

    private fun acceptRosterInner(
        groupId: ByteArray,
        blob: ByteArray,
        ownPrivate: ByteArray,
        ownPublic: ByteArray,
        ownSlot: Int,
        pinnedAdminPub: ByteArray,
        heldVersion: Int,
        openOwn: (rb: GroupV2RosterBlob, ownWrap: ByteArray, bodyHash: ByteArray, kwrap: ByteArray) -> OwnOpen,
    ): GroupV2RosterResult {
        if (groupId.size != W.GROUP_ID_BYTES || !W.isSlot(ownSlot) || heldVersion < 0) return reject(GroupV2RosterReject.BAD_INPUT)
        if (ownPrivate.size != W.KEY_BYTES || ownPublic.size != W.PUB_BYTES || pinnedAdminPub.size != W.PUB_BYTES) {
            return reject(GroupV2RosterReject.BAD_INPUT)
        }
        // Step 1: strict parse, version above held.
        val rb = W.decodeRosterBlob(blob) ?: return reject(GroupV2RosterReject.MALFORMED)
        if (rb.version <= heldVersion) return reject(GroupV2RosterReject.STALE_VERSION)

        // Step 3 (first half) — the hand-off records live inside the encrypted body, so the own
        // wrap and the body are opened BEFORE the step-2 trust walk; nothing is used until the
        // walk has authenticated the author.
        val ownWrap = rb.wraps.firstOrNull { it.slot == ownSlot } ?: return reject(GroupV2RosterReject.NO_OWN_WRAP)
        val keys = derivePairKeys(groupId, ownPrivate, ownPublic, rb.authorPub) ?: return reject(GroupV2RosterReject.BAD_KEY)
        var contentKey: ByteArray? = null
        var bodyPlain: ByteArray? = null
        var body: GroupV2RosterBody? = null
        val chainStarts = HashMap<Int, ByteArray>()
        var ok = false
        var chainNext: GroupV3MemberChainValue? = null
        try {
            val bodyHash = sha256(rb.bodyCiphertext)
            val ck = when (val o = openOwn(rb, ownWrap.wrap, bodyHash, keys.wrapKey)) {
                is OwnOpen.Ok -> { chainNext = o.chainNext; o.contentKey }
                is OwnOpen.Fail -> return reject(o.reason)
            }
            contentKey = ck
            if (ck.size != W.KEY_BYTES) return reject(GroupV2RosterReject.WRAP_OPEN_FAILED)
            bodyPlain = try {
                aesGcmDecrypt(rb.bodyCiphertext, ck, bodyAad(groupId, rb.headerBytes))
            } catch (_: Exception) {
                null
            } ?: return reject(GroupV2RosterReject.BODY_OPEN_FAILED)
            val b = W.decodeRosterBody(bodyPlain) ?: return reject(GroupV2RosterReject.BODY_MALFORMED)
            body = b
            if (b.handoffs.any { it.version > rb.version }) return reject(GroupV2RosterReject.BODY_MALFORMED)

            // Step 2: author trust walk.
            var pin = pinnedAdminPub.copyOf()
            if (!pin.contentEquals(rb.authorPub)) {
                for (rec in b.handoffs) {
                    // Only hand-offs this phone has not yet seen (its pin reflects heldVersion).
                    if (rec.version <= heldVersion) continue
                    if (!rec.fromPub.contentEquals(pin)) continue
                    val own = rec.tags.firstOrNull { it.slot == ownSlot } ?: return reject(GroupV2RosterReject.HANDOFF_TAG_INVALID)
                    val hk = derivePairKeys(groupId, ownPrivate, ownPublic, rec.fromPub) ?: return reject(GroupV2RosterReject.BAD_KEY)
                    val expected = try {
                        handoffTag(hk.handoffKey, groupId, rec.version, rec.fromSlot, rec.fromPub, rec.toSlot, rec.toPub)
                    } finally {
                        hk.wipe()
                    } ?: return reject(GroupV2RosterReject.HANDOFF_TAG_INVALID)
                    val good = constantTimeEquals(expected, own.tag)
                    expected.secureWipe()
                    if (!good) return reject(GroupV2RosterReject.HANDOFF_TAG_INVALID)
                    pin = rec.toPub.copyOf()
                    if (pin.contentEquals(rb.authorPub)) break
                }
                if (!pin.contentEquals(rb.authorPub)) return reject(GroupV2RosterReject.AUTHOR_NOT_TRUSTED)
            }

            // Step 3 (second half): member-list checks.
            val ownMember = b.members.firstOrNull { it.slot == ownSlot }
            if (ownMember == null || !ownMember.pub.contentEquals(ownPublic)) return reject(GroupV2RosterReject.OWN_MEMBER_MISSING)
            val author = b.members.firstOrNull { it.slot == rb.authorSlot }
            if (author == null || !author.pub.contentEquals(rb.authorPub)) return reject(GroupV2RosterReject.AUTHOR_NOT_MEMBER)
            val admin = b.members.firstOrNull { it.slot == b.adminSlot } ?: return reject(GroupV2RosterReject.ADMIN_NOT_MEMBER)
            if (rb.wraps.map { it.slot } != b.members.map { it.slot }) return reject(GroupV2RosterReject.WRAP_SET_MISMATCH)

            // Step 4: admin capability (only the named successor can open it).
            var capability: String? = null
            val capWrap = b.adminCapWrap
            if (capWrap != null && b.adminSlot == ownSlot) {
                val capBytes = try {
                    aesGcmDecrypt(capWrap, keys.wrapKey, adminCapAad(groupId, rb.version))
                } catch (_: Exception) {
                    null
                } ?: return reject(GroupV2RosterReject.ADMIN_CAP_INVALID)
                try {
                    if (capBytes.size != W.CAPABILITY_CHARS || capBytes.any { it < 0 }) return reject(GroupV2RosterReject.ADMIN_CAP_INVALID)
                    val s = capBytes.decodeToString()
                    if (!W.isCapability(s)) return reject(GroupV2RosterReject.ADMIN_CAP_INVALID)
                    capability = s
                } finally {
                    capBytes.secureWipe()
                }
            }

            // Step 4: chain starts, then the group secret is erased (finally).
            for (m in b.members) chainStarts[m.slot] = chainStart(b.groupSecret, rb.version, m.slot)
            ok = true
            return GroupV2RosterResult.Accepted(
                GroupV2AcceptedRoster(
                    version = rb.version,
                    authorSlot = rb.authorSlot,
                    authorPub = rb.authorPub.copyOf(),
                    adminSlot = b.adminSlot,
                    adminPub = admin.pub.copyOf(),
                    name = b.name,
                    members = b.members,
                    chainStarts = chainStarts,
                    adminCapability = capability,
                    handoffs = b.handoffs,
                    timestampMs = b.timestampMs,
                    chainNext = chainNext,
                )
            )
        } finally {
            keys.wipe()
            contentKey?.secureWipe()
            bodyPlain?.secureWipe()
            body?.wipe()
            if (!ok) {
                for (v in chainStarts.values.toList()) v.secureWipe()
                chainNext?.wipe()
            }
        }
    }

    // ------------------------------------------------- contact tags (6.3)

    /**
     * `HMAC-SHA256(sharedSecret, "RG2C" ‖ groupId ‖ senderPub ‖ nonce)[0..8]` (contract 6.3). [sharedSecret]
     * is the pairing's `ContactRecord.sharedSecret` (the same value on both phones of a pairing);
     * [nonce] is the post's own ([GroupV2Wire.CONTACT_TAG_NONCE_BYTES], review 2026-11-30 finding 7).
     * Null on a malformed input. The full HMAC is wiped.
     */
    fun contactTag(sharedSecret: ByteArray, groupId: ByteArray, senderPub: ByteArray, nonce: ByteArray): ByteArray? {
        if (sharedSecret.isEmpty() || groupId.size != W.GROUP_ID_BYTES || senderPub.size != W.PUB_BYTES) return null
        if (nonce.size != W.CONTACT_TAG_NONCE_BYTES) return null
        val full = hmacSha256(sharedSecret, W.concat(W.LABEL_CONTACT_TAG, groupId, senderPub, nonce))
        val out = full.copyOf(W.CONTACT_TAG_BYTES)
        full.secureWipe()
        return out
    }

    /**
     * True when [received] holds [tag]. Every received tag is compared in constant time (no early
     * exit on a match), so the time taken does not tell which position matched.
     */
    fun containsTag(received: List<ByteArray>, tag: ByteArray): Boolean {
        var hit = false
        for (t in received) if (constantTimeEquals(t, tag)) hit = true
        return hit
    }

    // ------------------------------------------------------ message (3.2)

    private fun messageAad(groupId: ByteArray, version: Int, senderSlot: Int, counter: Long): ByteArray =
        W.concat(W.MAGIC_MESSAGE, groupId, W.u8(W.FMT), W.u32(version), W.u8(senderSlot), W.u32(counter))

    /** `HMAC(Ktag, "RG2T" ‖ groupId ‖ u8(1) ‖ u32(version) ‖ u8(senderSlot) ‖ u32(counter) ‖ SHA-256(ciphertext))[0..16]`. */
    fun messageTag(tagKey: ByteArray, groupId: ByteArray, version: Int, senderSlot: Int, counter: Long, ciphertext: ByteArray): ByteArray? {
        if (tagKey.size != W.KEY_BYTES || groupId.size != W.GROUP_ID_BYTES) return null
        if (!W.isVersion(version) || !W.isSlot(senderSlot) || counter < 0 || counter > W.MAX_COUNTER) return null
        val input = W.concat(W.LABEL_TAG, groupId, W.u8(W.FMT), W.u32(version), W.u8(senderSlot), W.u32(counter), sha256(ciphertext))
        val full = hmacSha256(tagKey, input)
        val out = full.copyOf(W.TAG_BYTES)
        full.secureWipe()
        return out
    }

    private fun paddedSize(plainLen: Int): Int {
        var bucket = W.PAD_MIN_BYTES
        while (bucket < 4 + plainLen && bucket < W.PAD_MAX_BYTES) bucket *= 2
        return bucket
    }

    /**
     * Seals one message under the current version of [chains] (3.2). Advances the own send chain:
     * the caller MUST persist `chains.serialize()` before posting [GroupV2SealResult.Sealed.blob].
     * [kind] is 1 (text, UTF-8 payload), 2 (screenshot), 3 (leaving), 4 (contact tags, contract 6.3)
     * or 5 (ask for tags) — 2, 3 and 5 take an empty payload, 4 a well-formed tag list — or 6 (next
     * member key, contract revision 7: a 32-byte payload).
     */
    fun sealMessage(
        groupId: ByteArray,
        chains: GroupV2ChainState,
        pairKeys: GroupV2PairKeyCache,
        kind: Int,
        timestampMs: Long,
        payload: ByteArray,
    ): GroupV2SealResult {
        if (groupId.size != W.GROUP_ID_BYTES || timestampMs < 0) return GroupV2SealResult.BadInput
        when (kind) {
            W.KIND_TEXT -> if (!W.isValidUtf8(payload)) return GroupV2SealResult.BadInput
            W.KIND_SCREENSHOT, W.KIND_LEAVING, W.KIND_ASK_TAGS -> if (payload.isNotEmpty()) return GroupV2SealResult.BadInput
            W.KIND_CONTACT_TAGS -> if (W.decodeContactTags(payload) == null) return GroupV2SealResult.BadInput
            W.KIND_NEXT_KEY -> if (payload.size != W.PUB_BYTES) return GroupV2SealResult.BadInput
            else -> return GroupV2SealResult.BadInput
        }
        if (chains.currentVersion == 0) return GroupV2SealResult.NoRoster
        val members = chains.currentMembers()
        val recipients = members.filter { it.first != chains.ownSlot }
        val plainLen = 9 + payload.size
        if (4 + plainLen > W.PAD_MAX_BYTES) return GroupV2SealResult.TooLarge
        val size = W.MESSAGE_HEADER_BYTES + 1 + recipients.size * (1 + W.TAG_BYTES) + W.GCM_OVERHEAD + paddedSize(plainLen)
        if (size > W.MAX_MESSAGE_BYTES) return GroupV2SealResult.TooLarge
        // Every tag key first, so a key failure burns no counter. Copies: a cache eviction during
        // this loop wipes the evicted entries' arrays.
        val tagKeys = ArrayList<Pair<Int, ByteArray>>(recipients.size)
        fun wipeTagKeys() { for (p in tagKeys) p.second.secureWipe() }
        for ((slot, pub) in recipients) {
            val k = pairKeys.get(pub)
            if (k == null) { wipeTagKeys(); return GroupV2SealResult.KeyFailure }
            tagKeys.add(slot to k.tagKey.copyOf())
        }
        val plain = W.encodeMessagePlain(kind, timestampMs, payload)
        if (plain == null) { wipeTagKeys(); return GroupV2SealResult.BadInput }
        var padded: ByteArray? = null
        val sk = chains.nextSend()
        if (sk == null) { plain.secureWipe(); wipeTagKeys(); return GroupV2SealResult.Exhausted }
        try {
            padded = padMessage(plain)
            val ct = aesGcmEncrypt(padded, sk.mk, messageAad(groupId, sk.version, chains.ownSlot, sk.counter))
            val tags = ArrayList<GroupV2SlotTag>(tagKeys.size)
            for ((slot, tk) in tagKeys) {
                val t = messageTag(tk, groupId, sk.version, chains.ownSlot, sk.counter, ct) ?: return GroupV2SealResult.KeyFailure
                tags.add(GroupV2SlotTag(slot, t))
            }
            val blob = W.encodeMessageBlob(GroupV2MessageBlob(sk.version, chains.ownSlot, sk.counter, tags, ct))
                ?: return GroupV2SealResult.TooLarge
            return GroupV2SealResult.Sealed(blob, sk.version, sk.counter)
        } catch (_: Exception) {
            return GroupV2SealResult.BadInput
        } finally {
            sk.wipe()
            plain.secureWipe()
            padded?.secureWipe()
            wipeTagKeys()
        }
    }

    /**
     * Opens one message blob (3.2 Receiving steps 1-3): strict parse, version classification,
     * sender membership, constant-time own-tag check BEFORE any chain state is touched, chain
     * advance committed only after a successful decrypt. Prunes expired keys first ([nowMs]).
     * [pairKeys] must be the cache for the own member key of [chains] (one key in every held version).
     */
    fun openMessage(
        groupId: ByteArray,
        blob: ByteArray,
        chains: GroupV2ChainState,
        pairKeys: GroupV2PairKeyCache,
        nowMs: Long,
    ): GroupV2OpenResult = openMessage(groupId, blob, chains, { own: ByteArray -> if (pairKeys.isFor(own)) pairKeys else null }, nowMs)

    /**
     * [openMessage] where the own member key may differ between held versions (contract revision 7:
     * a renewed key): [pairKeysFor] answers the cache for the own key the blob's version lists at the
     * own slot, null when this phone no longer holds that key (the blob is then dropped, BAD_TAG).
     */
    fun openMessage(
        groupId: ByteArray,
        blob: ByteArray,
        chains: GroupV2ChainState,
        pairKeysFor: (ByteArray) -> GroupV2PairKeyCache?,
        nowMs: Long,
    ): GroupV2OpenResult {
        val pruned = chains.prune(nowMs)
        fun drop(r: GroupV2DropReason, changed: Boolean = pruned) = GroupV2OpenResult.Drop(r, changed)
        if (groupId.size != W.GROUP_ID_BYTES) return drop(GroupV2DropReason.MALFORMED)
        val mb = W.decodeMessageBlob(blob) ?: return drop(GroupV2DropReason.MALFORMED)
        when (chains.classify(mb.version)) {
            GroupV2VersionClass.NEWER -> return GroupV2OpenResult.NeedRoster(mb.version, pruned)
            GroupV2VersionClass.NOT_HELD -> return drop(GroupV2DropReason.VERSION_NOT_HELD)
            GroupV2VersionClass.HELD -> Unit
        }
        if (mb.senderSlot == chains.ownSlot) return drop(GroupV2DropReason.OWN_SLOT)
        val senderPub = chains.memberPub(mb.version, mb.senderSlot) ?: return drop(GroupV2DropReason.NOT_MEMBER)
        // The tag list must name exactly the other members of that version.
        val expectedSlots = chains.memberSlots(mb.version).filter { it != mb.senderSlot }
        if (mb.tags.map { it.slot } != expectedSlots) return drop(GroupV2DropReason.BAD_TAG)
        val ownPub = chains.memberPub(mb.version, chains.ownSlot) ?: return drop(GroupV2DropReason.NOT_MEMBER)
        val pairKeys = pairKeysFor(ownPub) ?: return drop(GroupV2DropReason.BAD_TAG)
        val keys = pairKeys.get(senderPub) ?: return drop(GroupV2DropReason.BAD_TAG)
        val verified = GroupV2VerifiedMessage.verify(groupId, mb, chains.ownSlot, senderPub, keys.tagKey)
            ?: return drop(GroupV2DropReason.BAD_TAG)

        val aad = messageAad(groupId, mb.version, mb.senderSlot, mb.counter)
        val res = chains.receive(verified, nowMs) { mk ->
            val padded = try { aesGcmDecrypt(mb.ciphertext, mk, aad) } catch (_: Exception) { null }
            if (padded == null) null else try { unpadMessage(padded) } catch (_: Exception) { null } finally { padded.secureWipe() }
        }
        return when (res) {
            is GroupV2ChainReceive.Ok -> {
                val plain = res.plaintext
                val p = W.decodeMessagePlain(plain)
                plain.secureWipe()
                val opened = when {
                    p == null -> drop(GroupV2DropReason.BAD_PLAINTEXT, true)
                    p.kind == W.KIND_TEXT && !W.isValidUtf8(p.payload) -> drop(GroupV2DropReason.BAD_PLAINTEXT, true)
                    p.kind == W.KIND_ASK_TAGS && p.payload.isNotEmpty() -> drop(GroupV2DropReason.BAD_PLAINTEXT, true)
                    p.kind == W.KIND_CONTACT_TAGS && W.decodeContactTags(p.payload) == null -> drop(GroupV2DropReason.BAD_PLAINTEXT, true)
                    p.kind == W.KIND_NEXT_KEY && p.payload.size != W.PUB_BYTES -> drop(GroupV2DropReason.BAD_PLAINTEXT, true)
                    p.kind == W.KIND_TEXT || p.kind == W.KIND_SCREENSHOT || p.kind == W.KIND_LEAVING ||
                        p.kind == W.KIND_CONTACT_TAGS || p.kind == W.KIND_ASK_TAGS || p.kind == W.KIND_NEXT_KEY ->
                        GroupV2OpenResult.Message(mb.version, mb.senderSlot, mb.counter, p.kind, p.timestampMs, p.payload, true)
                    else -> drop(GroupV2DropReason.UNKNOWN_KIND, true)
                }
                if (opened !is GroupV2OpenResult.Message) p?.payload?.secureWipe()   // K-06: a dropped message too
                opened
            }
            GroupV2ChainReceive.VersionNotHeld -> drop(GroupV2DropReason.VERSION_NOT_HELD)
            GroupV2ChainReceive.Mismatch -> drop(GroupV2DropReason.NOT_MEMBER)
            GroupV2ChainReceive.Replay -> drop(GroupV2DropReason.REPLAY)
            GroupV2ChainReceive.GapTooLarge -> drop(GroupV2DropReason.GAP_TOO_LARGE)
            GroupV2ChainReceive.DecryptFailed -> drop(GroupV2DropReason.DECRYPT_FAILED)
        }
    }
}
