package com.vg.run

// ---------------------------------------------------------------------------
// GroupV3MemberChain — the per-member one-way key chains of "format 8" relay
// groups (build stage 3 of Rún 3.0, docs/build-spec-3.0.md section 4 as changed
// by 13.6), as PURE functions, codecs and tables. Nothing here touches the vault,
// the relay or a clock; GroupV2Manager does the wiring.
//
// What it buys: a roster's wraps can only be opened with a key derived from a
// chain value that every holder steps PAST the version at that version's
// install. Once a version is superseded and the holders have committed the
// step, neither a member's nor the admin's stored state can recompute that
// version's wrap key, even with the X25519 keys broken.
//
// One chain per member key, known to that member and the admin:
//   t(0) = HMAC(ps,     "RG3A" ‖ gid ‖ pub)
//   t(i) = HMAC(t(i-1), "RG3T" ‖ u32(i) ‖ gid ‖ pub)      i ≥ 1
//   s(i) = HMAC(t(i),   "RG3S")
//   wrap key of version v = HKDF(ikm = s(v) ‖ Kwrap, salt = gid, info = "run-grp3-wrap", 32)
// where Kwrap is today's pair wrap key of the author and the member. Stored form
// (pub, index, value) with value = t(index). After installing version v every
// held value with index ≤ v is stepped to index v+1 IN THE INSTALL COMMIT (never
// at seal time). At most MAX_STEPS steps in one catch-up. Nobody stores `ps`: it
// becomes (pub, 0, t(0)) at once and is wiped.
//
// House rules, as in GroupV2Crypto / GroupV2Chains: strict parsers that never
// throw, refusals as values, plain classes for key material (no data classes:
// toString() must never print a key), every intermediate chain value wiped on
// every path. Every function here returns NEW holders and leaves its inputs
// untouched (except the documented wipe of `ps`), so a caller can never commit
// a half-stepped value by accident.
// ---------------------------------------------------------------------------

/**
 * One chain value: the member key [pub] it belongs to, its [index] and [value] = `t(index)`.
 * Immutable: stepping returns a new holder. The constructor is private so every holder has
 * passed the size and range checks. Call [wipe] when done; a holder is never printed.
 */
internal class GroupV3MemberChainValue private constructor(
    pub: ByteArray,
    /** The index of [value]; 0 ..[GroupV3Chain.MAX_INDEX]. */
    val index: Long,
    value: ByteArray,
) {
    private val pubBytes: ByteArray = pub
    private val valueBytes: ByteArray = value

    /** A copy of the member key this chain belongs to. */
    val pub: ByteArray get() = pubBytes.copyOf()

    /** A copy of `t(index)`; the caller wipes it. */
    fun valueCopy(): ByteArray = valueBytes.copyOf()

    fun isFor(otherPub: ByteArray): Boolean = pubBytes.contentEquals(otherPub)

    /** True when [other] is the same key, index and value (the value compared in constant time). */
    fun sameAs(other: GroupV3MemberChainValue): Boolean =
        index == other.index && pubBytes.contentEquals(other.pubBytes) && constantTimeEquals(valueBytes, other.valueBytes)

    fun copy(): GroupV3MemberChainValue = GroupV3MemberChainValue(pubBytes.copyOf(), index, valueBytes.copyOf())

    fun wipe() = valueBytes.secureWipe()

    override fun toString(): String = "GroupV3MemberChainValue(index=$index)"

    /**
     * Steps a COPY of this value forward to [target]. This holder is unchanged. Refusals:
     * [GroupV3StepResult.Backward] (never backwards: `t` is one-way), [GroupV3StepResult.TooFar]
     * (more than [GroupV3Chain.MAX_STEPS] steps), [GroupV3StepResult.BadInput].
     * [target] == [index] answers a plain copy.
     */
    fun stepTo(groupId: ByteArray, target: Long): GroupV3StepResult {
        if (groupId.size != GroupV2Wire.GROUP_ID_BYTES || target < 0 || target > GroupV3Chain.MAX_INDEX) return GroupV3StepResult.BadInput
        if (target < index) return GroupV3StepResult.Backward
        if (target - index > GroupV3Chain.MAX_STEPS) return GroupV3StepResult.TooFar
        var t = valueBytes.copyOf()
        var i = index
        try {
            while (i < target) {
                val next = GroupV3Chain.step(groupId, pubBytes, t, i + 1)
                t.secureWipe()
                if (next == null) return GroupV3StepResult.BadInput
                t = next
                i++
            }
            val out = GroupV3MemberChainValue(pubBytes.copyOf(), i, t)
            t = ByteArray(0) // handed over to [out]; nothing left to wipe here
            return GroupV3StepResult.Stepped(out)
        } catch (_: Exception) {
            t.secureWipe()
            return GroupV3StepResult.BadInput
        }
    }

    /**
     * `s(v)`, only when this value IS at index [v]. A lower [v] is [GroupV3SecretResult.AlreadyPast]
     * (the whole point: a past version's secret cannot be made from a later value); a higher one is
     * [GroupV3SecretResult.NotStepped] (step a copy with [stepTo] first). The caller wipes the secret.
     */
    fun secretFor(v: Long): GroupV3SecretResult {
        if (v < 0 || v > GroupV3Chain.MAX_INDEX) return GroupV3SecretResult.BadInput
        if (v < index) return GroupV3SecretResult.AlreadyPast
        if (v > index) return GroupV3SecretResult.NotStepped
        val s = GroupV3Chain.secret(valueBytes) ?: return GroupV3SecretResult.BadInput
        return GroupV3SecretResult.Secret(s)
    }

    /**
     * The value to commit when roster version [v] is installed: index ≤ [v] is stepped to `v+1`;
     * an index already above [v] is returned unchanged (as a copy). This holder is unchanged.
     */
    fun afterInstall(groupId: ByteArray, v: Long): GroupV3StepResult {
        if (v < 1 || v > GroupV2Wire.MAX_VERSION.toLong()) return GroupV3StepResult.BadInput
        if (index > v) return GroupV3StepResult.Stepped(copy())
        return stepTo(groupId, v + 1)
    }

    /** Stored form (pub, index, value): `pub(32) | u32 index | value(32)`, [GroupV3Chain.STORED_BYTES] bytes. The caller wipes it. */
    fun encodeStored(): ByteArray {
        val w = GroupV2Wire.Writer()
        w.bytes(pubBytes); w.u32(index); w.bytes(valueBytes)
        return w.toByteArray()
    }

    /** The `(index, value)` wire form carried by `g2join` / `g2key`: `u32 index | value(32)` in b64url (48 characters). */
    fun encodeWire(): String {
        val w = GroupV2Wire.Writer()
        w.u32(index); w.bytes(valueBytes)
        val raw = w.toByteArray()
        return try { encodeBase64Url(raw) } finally { raw.secureWipe() }
    }

    companion object {
        /** A holder from parts, checked and copied. Null on a wrong size or an index out of range. */
        fun of(pub: ByteArray, index: Long, value: ByteArray): GroupV3MemberChainValue? {
            if (pub.size != GroupV2Wire.PUB_BYTES || value.size != GroupV3Chain.VALUE_BYTES) return null
            if (index < 0 || index > GroupV3Chain.MAX_INDEX) return null
            return GroupV3MemberChainValue(pub.copyOf(), index, value.copyOf())
        }

        /**
         * `(pub, 0, t(0))` from a fresh wrap secret [ps]. [ps] is WIPED here on every path (success,
         * refusal, exception): whoever gets `ps` keeps only the chain (spec 13.6).
         */
        fun fromPs(groupId: ByteArray, pub: ByteArray, ps: ByteArray): GroupV3MemberChainValue? {
            try {
                if (pub.size != GroupV2Wire.PUB_BYTES) return null
                val t0 = GroupV3Chain.start(groupId, pub, ps) ?: return null
                return GroupV3MemberChainValue(pub.copyOf(), 0L, t0)
            } catch (_: Exception) {
                return null
            } finally {
                ps.secureWipe()
            }
        }

        /** Strict inverse of [encodeStored]: exactly [GroupV3Chain.STORED_BYTES] bytes, index in range. Never throws. */
        fun decodeStored(bytes: ByteArray): GroupV3MemberChainValue? = try {
            if (bytes.size != GroupV3Chain.STORED_BYTES) null else {
                val r = GroupV2Wire.Reader(bytes)
                val pub = r.bytes(GroupV2Wire.PUB_BYTES)
                val index = r.u32()
                val value = r.bytes(GroupV3Chain.VALUE_BYTES)
                if (pub == null || index == null || value == null || r.remaining() != 0 || index > GroupV3Chain.MAX_INDEX) {
                    value?.secureWipe(); null
                } else GroupV3MemberChainValue(pub, index, value)
            }
        } catch (_: Exception) {
            null
        }

        /**
         * Strict inverse of [encodeWire], bound to the member key [pub] the message came for (the
         * wire form names no key). Canonical b64url of exactly 36 bytes, index in range. Never throws.
         */
        fun decodeWire(pub: ByteArray, s: String): GroupV3MemberChainValue? = try {
            if (pub.size != GroupV2Wire.PUB_BYTES) null else {
                val raw = GroupV2Wire.decodeBase64UrlStrict(s, GroupV3Chain.WIRE_BYTES)
                if (raw == null) null else try {
                    val r = GroupV2Wire.Reader(raw)
                    val index = r.u32()
                    val value = r.bytes(GroupV3Chain.VALUE_BYTES)
                    if (index == null || value == null || r.remaining() != 0 || index > GroupV3Chain.MAX_INDEX) {
                        value?.secureWipe(); null
                    } else GroupV3MemberChainValue(pub.copyOf(), index, value)
                } finally {
                    raw.secureWipe()
                }
            }
        } catch (_: Exception) {
            null
        }
    }
}

internal sealed class GroupV3StepResult {
    /** The new value (a fresh holder the caller owns and wipes). */
    class Stepped(val value: GroupV3MemberChainValue) : GroupV3StepResult()
    /** The target is below the held index: a one-way chain never goes back. */
    object Backward : GroupV3StepResult()
    /** More than [GroupV3Chain.MAX_STEPS] steps. */
    object TooFar : GroupV3StepResult()
    object BadInput : GroupV3StepResult()
}

internal sealed class GroupV3SecretResult {
    /** `s(v)`; the caller wipes it. */
    class Secret(val s: ByteArray) : GroupV3SecretResult()
    /** The value is already past this version: its secret cannot be made any more. */
    object AlreadyPast : GroupV3SecretResult()
    /** The value is below this version: step a copy first. */
    object NotStepped : GroupV3SecretResult()
    object BadInput : GroupV3SecretResult()
}

/** The chain arithmetic and the wrap of one roster's content key for one member. */
internal object GroupV3Chain {
    /** The most steps one catch-up may take (spec section 4 rule 3). */
    const val MAX_STEPS: Long = 65_536L
    /** The highest index: one past the highest roster version (a value stepped after installing it). */
    const val MAX_INDEX: Long = GroupV2Wire.MAX_VERSION.toLong() + 1L
    const val VALUE_BYTES: Int = 32
    /** Stored form `pub(32) | u32 index | value(32)`. */
    const val STORED_BYTES: Int = GroupV2Wire.PUB_BYTES + 4 + VALUE_BYTES // 68
    /** Wire form `u32 index | value(32)` for `g2join` / `g2key`. */
    const val WIRE_BYTES: Int = 4 + VALUE_BYTES // 36
    /** [WIRE_BYTES] in unpadded b64url. */
    const val WIRE_CHARS: Int = 48
    /** Suggested JSON field name of the wire form in `g2join` / `g2key` (replaces `"ps"`). */
    const val WIRE_FIELD: String = "pc"

    val LABEL_START: ByteArray = "RG3A".encodeToByteArray()
    val LABEL_STEP: ByteArray = "RG3T".encodeToByteArray()
    val LABEL_SECRET: ByteArray = "RG3S".encodeToByteArray()
    /** Associated-data label of a format-8 wrap (2.0's wrap used "RG2W"). */
    val LABEL_WRAP_AAD: ByteArray = "RG3W".encodeToByteArray()
    val LABEL_WRAP_KEY: ByteArray = "run-grp3-wrap".encodeToByteArray()

    private fun okGid(groupId: ByteArray) = groupId.size == GroupV2Wire.GROUP_ID_BYTES

    /** `t(0) = HMAC(ps, "RG3A" ‖ gid ‖ pub)`. Does NOT wipe [ps] (see [GroupV3MemberChainValue.fromPs]). */
    fun start(groupId: ByteArray, pub: ByteArray, ps: ByteArray): ByteArray? {
        if (!okGid(groupId) || pub.size != GroupV2Wire.PUB_BYTES || ps.size != GroupV2Wire.WRAP_SECRET_BYTES) return null
        return try { hmacSha256(ps, GroupV2Wire.concat(LABEL_START, groupId, pub)) } catch (_: Exception) { null }
    }

    /** `t(i) = HMAC(t(i-1), "RG3T" ‖ u32(i) ‖ gid ‖ pub)` for [i] in 1..[MAX_INDEX]. Does not wipe [prev]. */
    fun step(groupId: ByteArray, pub: ByteArray, prev: ByteArray, i: Long): ByteArray? {
        if (!okGid(groupId) || pub.size != GroupV2Wire.PUB_BYTES || prev.size != VALUE_BYTES || i < 1 || i > MAX_INDEX) return null
        return try { hmacSha256(prev, GroupV2Wire.concat(LABEL_STEP, GroupV2Wire.u32(i), groupId, pub)) } catch (_: Exception) { null }
    }

    /** `s(i) = HMAC(t(i), "RG3S")`. */
    fun secret(t: ByteArray): ByteArray? {
        if (t.size != VALUE_BYTES) return null
        return try { hmacSha256(t, LABEL_SECRET) } catch (_: Exception) { null }
    }

    /** `HKDF(ikm = s ‖ Kwrap, salt = gid, info = "run-grp3-wrap", 32)`. Wipes its own input copy, not [s] / [kwrap]. */
    fun wrapKey(groupId: ByteArray, s: ByteArray, kwrap: ByteArray): ByteArray? {
        if (!okGid(groupId) || s.size != VALUE_BYTES || kwrap.size != GroupV2Wire.KEY_BYTES) return null
        val ikm = GroupV2Wire.concat(s, kwrap)
        return try { hkdfSha256(ikm, groupId, LABEL_WRAP_KEY, 32) } catch (_: Exception) { null } finally { ikm.secureWipe() }
    }

    /**
     * The wrap key of roster [version] for the chain [atVersion] (which must be AT [version]):
     * `s(version)` then [wrapKey]. Null when the value is not at that index. The caller wipes the key.
     */
    fun wrapKeyAt(groupId: ByteArray, atVersion: GroupV3MemberChainValue, version: Long, kwrap: ByteArray): ByteArray? {
        val s = (atVersion.secretFor(version) as? GroupV3SecretResult.Secret)?.s ?: return null
        return try { wrapKey(groupId, s, kwrap) } finally { s.secureWipe() }
    }

    /** Associated data of a format-8 wrap: `"RG3W" ‖ gid ‖ H ‖ u8(slot) ‖ SHA-256(body ciphertext)`. */
    fun wrapAad(groupId: ByteArray, header: ByteArray, slot: Int, bodyHash: ByteArray): ByteArray =
        GroupV2Wire.concat(LABEL_WRAP_AAD, groupId, header, GroupV2Wire.u8(slot), bodyHash)

    private fun wrapInputsOk(groupId: ByteArray, wrapKey: ByteArray, header: ByteArray, slot: Int, bodyHash: ByteArray) =
        okGid(groupId) && wrapKey.size == GroupV2Wire.KEY_BYTES && header.isNotEmpty() && GroupV2Wire.isSlot(slot) && bodyHash.size == 32

    /**
     * Seals [contentKey] (32 bytes) for one member: AES-GCM, output `nonce(12) | ct(32) | tag(16)` =
     * [GroupV2Wire.WRAP_BYTES] (60) exactly like today's wrap; only the key and the AAD label differ.
     */
    fun sealWrap(groupId: ByteArray, wrapKey: ByteArray, contentKey: ByteArray, header: ByteArray, slot: Int, bodyHash: ByteArray): ByteArray? {
        if (!wrapInputsOk(groupId, wrapKey, header, slot, bodyHash) || contentKey.size != GroupV2Wire.KEY_BYTES) return null
        return try {
            aesGcmEncrypt(contentKey, wrapKey, wrapAad(groupId, header, slot, bodyHash)).takeIf { it.size == GroupV2Wire.WRAP_BYTES }
        } catch (_: Exception) {
            null
        }
    }

    /** Opens a wrap made by [sealWrap]; the content key (caller wipes) or null. */
    fun openWrap(groupId: ByteArray, wrapKey: ByteArray, wrap: ByteArray, header: ByteArray, slot: Int, bodyHash: ByteArray): ByteArray? {
        if (!wrapInputsOk(groupId, wrapKey, header, slot, bodyHash) || wrap.size != GroupV2Wire.WRAP_BYTES) return null
        val ck = try { aesGcmDecrypt(wrap, wrapKey, wrapAad(groupId, header, slot, bodyHash)) } catch (_: Exception) { null } ?: return null
        if (ck.size != GroupV2Wire.KEY_BYTES) { ck.secureWipe(); return null }
        return ck
    }
}

// ------------------------------------------------------------------ member side

internal sealed class GroupV3MemberOpenResult {
    /**
     * The own wrap opened. [contentKey] opens the roster body (and the group secret in it);
     * [commit] is the own chain at `version + 1`, to be written IN THE INSTALL COMMIT of this
     * version and only if the roster is accepted. Call [wipe] when done.
     */
    class Opened(val contentKey: ByteArray, val commit: GroupV3MemberChainValue) : GroupV3MemberOpenResult() {
        fun wipe() { contentKey.secureWipe(); commit.wipe() }
    }
    /** The held value is past this version (this phone installed it or a later one already). */
    object AlreadyPast : GroupV3MemberOpenResult()
    /** The roster is more than [GroupV3Chain.MAX_STEPS] versions ahead of the held value. */
    object TooFar : GroupV3MemberOpenResult()
    /** The wrap did not open under this chain (not this phone's key, a forgery, or another chain). */
    object WrapOpenFailed : GroupV3MemberOpenResult()
    object BadInput : GroupV3MemberOpenResult()
}

internal object GroupV3MemberSide {
    /**
     * Opens the own wrap of roster [version] with the held chain value [held] (index ≤ version):
     * steps a COPY to [version], derives the wrap key with [kwrap] (`Kwrap` of the author and this
     * member), opens [wrap] under the AAD of [header] / [slot] / [bodyHash]. [held] is not changed
     * and nothing is stepped for good here: a roster that does not open, or that the caller then
     * rejects, leaves the stored value exactly as it was. So a relay that serves a fake roster with
     * a high version costs at most [GroupV3Chain.MAX_STEPS] HMACs and moves nothing.
     *
     * [version] must be the version named by [header] (the AAD binds the header; a mismatch can
     * only fail to open).
     */
    fun open(
        groupId: ByteArray,
        held: GroupV3MemberChainValue,
        version: Int,
        kwrap: ByteArray,
        header: ByteArray,
        slot: Int,
        bodyHash: ByteArray,
        wrap: ByteArray,
    ): GroupV3MemberOpenResult {
        if (!GroupV2Wire.isVersion(version) || groupId.size != GroupV2Wire.GROUP_ID_BYTES || kwrap.size != GroupV2Wire.KEY_BYTES) {
            return GroupV3MemberOpenResult.BadInput
        }
        val v = version.toLong()
        if (held.index > v) return GroupV3MemberOpenResult.AlreadyPast
        val at = when (val r = held.stepTo(groupId, v)) {
            is GroupV3StepResult.Stepped -> r.value
            GroupV3StepResult.TooFar -> return GroupV3MemberOpenResult.TooFar
            GroupV3StepResult.Backward -> return GroupV3MemberOpenResult.AlreadyPast
            GroupV3StepResult.BadInput -> return GroupV3MemberOpenResult.BadInput
        }
        var key: ByteArray? = null
        var contentKey: ByteArray? = null
        try {
            key = GroupV3Chain.wrapKeyAt(groupId, at, v, kwrap) ?: return GroupV3MemberOpenResult.BadInput
            contentKey = GroupV3Chain.openWrap(groupId, key, wrap, header, slot, bodyHash) ?: return GroupV3MemberOpenResult.WrapOpenFailed
            val next = when (val r = at.stepTo(groupId, v + 1)) {
                is GroupV3StepResult.Stepped -> r.value
                else -> return GroupV3MemberOpenResult.BadInput
            }
            val out = GroupV3MemberOpenResult.Opened(contentKey, next)
            contentKey = null // handed over
            return out
        } finally {
            at.wipe()
            key?.secureWipe()
            contentKey?.secureWipe()
        }
    }
}

// ------------------------------------------------------------------- admin side

internal enum class GroupV3TakeOutcome {
    /** Recorded: a new chain for this key. */
    TAKEN,
    /** A chain for this key is already held and the report agrees with it (or cannot be compared): the first stays. */
    ALREADY_HELD,
    /** A chain for this key is already held and the report is on a DIFFERENT chain: the first stays. */
    CONFLICT,
    /** The report's index is above the version the admin will seal next: ignored (it could not seal for it). */
    AHEAD,
    /** The report did not parse. */
    MALFORMED,
    /** The table is full. */
    FULL,
    /**
     * The report is at or below the installed version and more than [GroupV3Chain.MAX_STEPS]
     * below `installed + 1`: it cannot be brought above the installed version, so it is not kept.
     */
    TOO_FAR_BEHIND,
}

internal enum class GroupV3ShutOutReason {
    /** The admin holds no chain for this key (no `g2join` / `g2key` value, or it was erased). */
    NO_CHAIN,
    /** The held chain is already past this version. */
    CHAIN_PAST_VERSION,
    /** The held chain is more than [GroupV3Chain.MAX_STEPS] below this version. */
    CHAIN_TOO_FAR,
    /** No pair wrap key for this key (degenerate key). */
    NO_PAIR_KEY,
}

/** A member the admin cannot wrap for at a version: owner decision, it is left out of the group. */
internal class GroupV3ShutOut(val slot: Int, val pub: ByteArray, val reason: GroupV3ShutOutReason)

internal sealed class GroupV3SealVersion {
    class Version(val version: Int) : GroupV3SealVersion()
    /** The relay reports a version more than [GroupV3AdminChains.MAX_RELAY_LEAD] above this phone's: not followed. */
    object RelayTooFarAhead : GroupV3SealVersion()
    /** No version is left ([GroupV2Wire.MAX_VERSION]). */
    object Exhausted : GroupV3SealVersion()
}

internal sealed class GroupV3AdminSealResult {
    /**
     * One wrap per member, ascending by slot as given. [nextValues] are the members' chains at
     * `version + 1`, for the install commit of this version (the same values
     * [GroupV3AdminChains.afterInstall] makes). Call [wipe] when done.
     */
    class Sealed(val wraps: List<GroupV2Wrap>, val nextValues: List<GroupV3MemberChainValue>) : GroupV3AdminSealResult() {
        fun wipe() { for (v in nextValues) v.wipe() }
    }
    /** At least one member cannot be wrapped for: no wraps are made. Leave them out and seal again (the body changes). */
    class ShutOut(val members: List<GroupV3ShutOut>) : GroupV3AdminSealResult()
    object BadInput : GroupV3AdminSealResult()
}

/** What an install did to the admin's table. */
internal class GroupV3InstallOutcome(
    /** Keys whose chains were erased because the caller no longer keeps them (removed, lapsed, replaced). */
    val erased: List<ByteArray>,
    /** Keys whose chains were erased because they could not reach `version + 1` within the bound. */
    val tooFar: List<ByteArray>,
)

/**
 * The admin's table of member chains, keyed by member public key: the members of the current
 * roster, answered invites and received next keys, and the admin's own key. RAM form of one
 * group record field; [encode] / [decode] are its stored form. Not thread-safe (the group lock
 * serialises access). Every replaced or erased value is wiped. Call [wipe] when done.
 *
 * THE INVARIANT (the owner's requirement on the admin phone): every index in this table is above
 * [installedVersion], the newest roster version this phone has installed. So the table can never
 * make the wrap key of an installed (and therefore of any superseded) version. Every way in keeps
 * it: [startOwn] and [take] step a new value to `installed + 1` before it is stored (a late report
 * that arrives after its key was erased or stepped past is stepped too, never stored as sent);
 * [afterInstall] raises [installedVersion] and steps the rest in the same change; [fromHandoff]
 * steps the handed values above the successor's installed version; [decode] refuses a stored
 * table that breaks it (it can only be corruption: [encode] writes the version with the values).
 */
internal class GroupV3AdminChains private constructor(
    private val entries: MutableList<GroupV3MemberChainValue>,
    installed: Int,
) {
    /** The newest roster version installed on this phone (0 before the first). Every stored index is above it. */
    var installedVersion: Int = installed
        private set

    val size: Int get() = entries.size

    /** The held chain for [pub] (a copy the caller wipes), or null. */
    fun get(pub: ByteArray): GroupV3MemberChainValue? = entries.firstOrNull { it.isFor(pub) }?.copy()

    fun holds(pub: ByteArray): Boolean = entries.any { it.isFor(pub) }

    /** The highest index held, 0 when empty. */
    fun maxIndex(): Long = entries.maxOfOrNull { it.index } ?: 0L

    /**
     * The admin's own key: `(pub, 0, t(0))` from its fresh [ps] (wiped on every path), stored stepped
     * to `installed + 1`. False if a chain for [pub] exists (the first stays) or the input is bad.
     */
    fun startOwn(groupId: ByteArray, pub: ByteArray, ps: ByteArray): Boolean {
        if (holds(pub) || entries.size >= MAX_ENTRIES) { ps.secureWipe(); return false }
        val v = GroupV3MemberChainValue.fromPs(groupId, pub, ps) ?: return false
        val above = aboveInstalled(groupId, v) ?: return false
        entries.add(above)
        return true
    }

    /**
     * [v] itself when its index is above [installedVersion], else a copy stepped to
     * `installed + 1` and [v] wiped; null (and [v] wiped) when that is beyond the step bound.
     */
    private fun aboveInstalled(groupId: ByteArray, v: GroupV3MemberChainValue): GroupV3MemberChainValue? {
        if (v.index > installedVersion) return v
        val r = v.stepTo(groupId, installedVersion + 1L)
        v.wipe()
        return (r as? GroupV3StepResult.Stepped)?.value
    }

    /**
     * Takes a member's reported `(index, value)` ([wire], the `g2join` / `g2key` field) for key
     * [pub], if its index is at most [nextSealVersion] (the version this phone will seal next: a
     * written-ahead roster's version while one exists, else [sealVersion]'s answer). A report at
     * or below [installedVersion] (a late copy, possibly for a key this table already erased or
     * stepped past) is stepped to `installed + 1` first and only that is kept: a stored value can
     * never open an installed version. A key already held keeps its first chain; the report is only
     * compared with it. Mutates this table; the caller commits it.
     */
    fun take(groupId: ByteArray, pub: ByteArray, wire: String, nextSealVersion: Long): GroupV3TakeOutcome {
        if (groupId.size != GroupV2Wire.GROUP_ID_BYTES) return GroupV3TakeOutcome.MALFORMED
        val reported = GroupV3MemberChainValue.decodeWire(pub, wire) ?: return GroupV3TakeOutcome.MALFORMED
        if (reported.index > nextSealVersion) { reported.wipe(); return GroupV3TakeOutcome.AHEAD }
        val incoming = aboveInstalled(groupId, reported) ?: return GroupV3TakeOutcome.TOO_FAR_BEHIND
        try {
            val held = entries.firstOrNull { it.isFor(pub) }
            if (held != null) {
                val (low, high) = if (held.index <= incoming.index) held to incoming else incoming to held
                val stepped = (low.stepTo(groupId, high.index) as? GroupV3StepResult.Stepped)?.value
                    ?: return GroupV3TakeOutcome.ALREADY_HELD // too far apart to compare; the first stays
                return try {
                    if (stepped.sameAs(high)) GroupV3TakeOutcome.ALREADY_HELD else GroupV3TakeOutcome.CONFLICT
                } finally {
                    stepped.wipe()
                }
            }
            if (entries.size >= MAX_ENTRIES) return GroupV3TakeOutcome.FULL
            entries.add(incoming.copy())
            return GroupV3TakeOutcome.TAKEN
        } finally {
            incoming.wipe()
        }
    }

    /** Erases the chain of [pub] (a withdrawn, lapsed or declined invite; a removed or replaced key). */
    fun forget(pub: ByteArray): Boolean {
        val i = entries.indexOfFirst { it.isFor(pub) }
        if (i < 0) return false
        entries.removeAt(i).wipe()
        return true
    }

    /**
     * The version to seal next: `max(installed + 1, relay + 1, highest chain index held)`.
     * The last term keeps every taken chain wrappable after a relay roll-back lowered the relay's
     * number below a version this phone already took a value for. A relay number more than
     * [MAX_RELAY_LEAD] above `installed + 1` is not followed (see there).
     */
    fun sealVersion(relayVersion: Int?): GroupV3SealVersion {
        val own = installedVersion.toLong() + 1
        val relay = (relayVersion ?: 0).toLong().coerceAtLeast(0L) + 1
        if (relay - own > MAX_RELAY_LEAD) return GroupV3SealVersion.RelayTooFarAhead
        val v = maxOf(own, relay, maxIndex())
        if (v > GroupV2Wire.MAX_VERSION.toLong()) return GroupV3SealVersion.Exhausted
        return GroupV3SealVersion.Version(v.toInt())
    }

    /** The members of [members] that could not be wrapped for at [version] (chain checks only; empty = all can). */
    fun shutOutFor(version: Int, members: List<GroupV2Member>): List<GroupV3ShutOut> {
        val out = ArrayList<GroupV3ShutOut>()
        for (m in members) {
            val reason = chainProblem(m.pub, version.toLong()) ?: continue
            out.add(GroupV3ShutOut(m.slot, m.pub.copyOf(), reason))
        }
        return out
    }

    private fun chainProblem(pub: ByteArray, v: Long): GroupV3ShutOutReason? {
        val held = entries.firstOrNull { it.isFor(pub) } ?: return GroupV3ShutOutReason.NO_CHAIN
        if (held.index > v) return GroupV3ShutOutReason.CHAIN_PAST_VERSION
        if (v - held.index > GroupV3Chain.MAX_STEPS) return GroupV3ShutOutReason.CHAIN_TOO_FAR
        return null
    }

    /**
     * Makes one wrap of [contentKey] per member of [members] (ascending by slot, the author
     * included) for roster [version], whose header is [header] and body ciphertext hash [bodyHash].
     * [kwrapOf] answers `Kwrap(author, member)` for a member key (not wiped here) or null.
     * Does NOT change this table (never step at seal time): the install commit does, through
     * [afterInstall]. If any member cannot be wrapped for, nothing is wrapped and every such member
     * is reported ([GroupV3AdminSealResult.ShutOut]).
     */
    fun seal(
        groupId: ByteArray,
        version: Int,
        header: ByteArray,
        bodyHash: ByteArray,
        contentKey: ByteArray,
        members: List<GroupV2Member>,
        kwrapOf: (ByteArray) -> ByteArray?,
    ): GroupV3AdminSealResult {
        if (groupId.size != GroupV2Wire.GROUP_ID_BYTES || !GroupV2Wire.isVersion(version) || contentKey.size != GroupV2Wire.KEY_BYTES) {
            return GroupV3AdminSealResult.BadInput
        }
        if (members.isEmpty() || members.size > GroupV2Wire.MAX_MEMBERS || !GroupV2Wire.slotsStrictlyAscending(members.map { it.slot })) {
            return GroupV3AdminSealResult.BadInput
        }
        val v = version.toLong()
        val known = shutOutFor(version, members)
        if (known.isNotEmpty()) return GroupV3AdminSealResult.ShutOut(known)
        val shut = ArrayList<GroupV3ShutOut>()
        val wraps = ArrayList<GroupV2Wrap>(members.size)
        val next = ArrayList<GroupV3MemberChainValue>(members.size)
        var ok = false
        try {
            for (m in members) {
                val kwrap = kwrapOf(m.pub)
                if (kwrap == null || kwrap.size != GroupV2Wire.KEY_BYTES) {
                    shut.add(GroupV3ShutOut(m.slot, m.pub.copyOf(), GroupV3ShutOutReason.NO_PAIR_KEY)); continue
                }
                val held = entries.first { it.isFor(m.pub) }
                val at = (held.stepTo(groupId, v) as? GroupV3StepResult.Stepped)?.value ?: return GroupV3AdminSealResult.BadInput
                var key: ByteArray? = null
                try {
                    key = GroupV3Chain.wrapKeyAt(groupId, at, v, kwrap) ?: return GroupV3AdminSealResult.BadInput
                    val w = GroupV3Chain.sealWrap(groupId, key, contentKey, header, m.slot, bodyHash) ?: return GroupV3AdminSealResult.BadInput
                    wraps.add(GroupV2Wrap(m.slot, w))
                    val n = (at.stepTo(groupId, v + 1) as? GroupV3StepResult.Stepped)?.value ?: return GroupV3AdminSealResult.BadInput
                    next.add(n)
                } finally {
                    at.wipe()
                    key?.secureWipe()
                }
            }
            if (shut.isNotEmpty()) return GroupV3AdminSealResult.ShutOut(shut.sortedBy { it.slot })
            ok = true
            return GroupV3AdminSealResult.Sealed(wraps, next)
        } finally {
            if (!ok) for (n in next) n.wipe()
        }
    }

    /**
     * The install commit of roster [version]: every chain with index ≤ [version] is stepped to
     * `version + 1`; chains for which [keep] answers false (keys the roster no longer lists and that
     * are not open invites or next keys) are erased; a chain that cannot reach `version + 1` within
     * the bound is erased too (it could never be wrapped for again). [installedVersion] becomes
     * [version]. Mutates this table on success only: on a refusal (bad input, or a version below the
     * installed one) nothing changes. The caller commits it in the same write as the install.
     */
    fun afterInstall(groupId: ByteArray, version: Int, keep: (ByteArray) -> Boolean): GroupV3InstallOutcome? {
        if (groupId.size != GroupV2Wire.GROUP_ID_BYTES || !GroupV2Wire.isVersion(version) || version < installedVersion) return null
        val v = version.toLong()
        val result = ArrayList<GroupV3MemberChainValue>(entries.size)
        val erased = ArrayList<ByteArray>()
        val tooFar = ArrayList<ByteArray>()
        var ok = false
        try {
            for (e in entries) {
                if (!keep(e.pub)) { erased.add(e.pub); continue }
                when (val r = e.afterInstall(groupId, v)) {
                    is GroupV3StepResult.Stepped -> result.add(r.value)
                    GroupV3StepResult.TooFar -> tooFar.add(e.pub)
                    else -> return null
                }
            }
            ok = true
        } finally {
            if (!ok) for (r in result) r.wipe()
        }
        for (e in entries) e.wipe()
        entries.clear()
        entries.addAll(result)
        installedVersion = version
        return GroupV3InstallOutcome(erased, tooFar)
    }

    /**
     * The hand-off values (spec 13.6 step 2) for the members [pubs] (the hand-off roster's members
     * except the successor), every chain stepped (as a copy) to [index] = held version + 1.
     * Null when a chain is missing or already past [index]. This table is unchanged.
     */
    fun handoffValues(groupId: ByteArray, nonce: ByteArray, index: Long, pubs: List<ByteArray>): GroupV3HandoffValues? {
        val out = ArrayList<GroupV3MemberChainValue>(pubs.size)
        var ok = false
        try {
            for (p in pubs) {
                val held = entries.firstOrNull { it.isFor(p) } ?: return null
                val s = (held.stepTo(groupId, index) as? GroupV3StepResult.Stepped)?.value ?: return null
                out.add(s)
            }
            val hv = GroupV3HandoffValues.of(nonce, index, out) ?: return null
            ok = true
            return hv
        } finally {
            if (!ok) for (v in out) v.wipe()
        }
    }

    fun copy(): GroupV3AdminChains = GroupV3AdminChains(entries.mapTo(ArrayList()) { it.copy() }, installedVersion)

    fun wipe() {
        for (e in entries) e.wipe()
        entries.clear()
    }

    /** Stored form: `"RG3L" | fmt 1 | u32 installed | count u8 | count × stored chain (68)`, keys ascending. The caller wipes it. */
    fun encode(): ByteArray {
        val w = GroupV2Wire.Writer()
        w.bytes(MAGIC); w.u8(FMT); w.u32(installedVersion); w.u8(entries.size)
        for (e in entries.sortedWith { a, b -> compareUnsigned(a.pub, b.pub) }) {
            val s = e.encodeStored()
            w.bytes(s)
            s.secureWipe()
        }
        return w.toByteArray()
    }

    override fun toString(): String = "GroupV3AdminChains(size=${entries.size})"

    companion object {
        /** Members, answered invites and next keys of one group (the same bound as today's wrap secrets). */
        const val MAX_ENTRIES: Int = 192
        /**
         * The most a relay-reported version is followed above this phone's own next version. The
         * only honest reasons for the relay to be ahead: this phone's own install commit of a roster
         * it put was lost (the write-ahead allows one roster in flight, so 1), and a hand-off roster
         * re-put after a refusal at the relay's next version (1 more); 4 leaves room for both twice.
         * The lead is per seal, so a lying relay gains at most 5 versions per roster this phone
         * seals; a member that last installed N versions ago passes [GroupV3Chain.MAX_STEPS] only
         * after (65 536 − N) / 5 such seals (over 13 000 for N = 32), which the admin's roster
         * cadence does not reach in years. 1 024 allowed that in 64 seals.
         */
        const val MAX_RELAY_LEAD: Long = 4L
        private val MAGIC = "RG3L".encodeToByteArray()
        private const val FMT = 1

        /** An empty table before the first roster (installed version 0). */
        fun empty(): GroupV3AdminChains = GroupV3AdminChains(ArrayList(), 0)

        /** An empty table for a group whose newest installed version is [installedVersion]; null if negative. */
        fun emptyAt(installedVersion: Int): GroupV3AdminChains? =
            if (installedVersion < 0) null else GroupV3AdminChains(ArrayList(), installedVersion)

        /**
         * The successor's table from received hand-off values (copies; [hv] is not wiped), for a
         * phone whose newest installed version is [installedVersion]: handed values at or below it
         * are stepped above it (the invariant). Null when one cannot be (beyond the step bound).
         */
        fun fromHandoff(groupId: ByteArray, hv: GroupV3HandoffValues, installedVersion: Int): GroupV3AdminChains? {
            val t = emptyAt(installedVersion) ?: return null
            for (v in hv.values) {
                val above = t.aboveInstalled(groupId, v.copy())
                if (above == null) { t.wipe(); return null }
                t.entries.add(above)
            }
            return t
        }

        /** Strict inverse of [encode]: keys strictly ascending (so distinct), no trailing bytes. Never throws. */
        fun decode(bytes: ByteArray): GroupV3AdminChains? {
            val got = ArrayList<GroupV3MemberChainValue>()
            var ok = false
            try {
                val r = GroupV2Wire.Reader(bytes)
                val magic = r.bytes(4) ?: return null
                if (!magic.contentEquals(MAGIC) || r.u8() != FMT) return null
                val installed = r.u32() ?: return null
                if (installed > GroupV2Wire.MAX_VERSION.toLong()) return null
                val n = r.u8()
                if (n < 0 || n > MAX_ENTRIES) return null
                var prev: ByteArray? = null
                repeat(n) {
                    val raw = r.bytes(GroupV3Chain.STORED_BYTES) ?: return null
                    val v = try { GroupV3MemberChainValue.decodeStored(raw) } finally { raw.secureWipe() } ?: return null
                    got.add(v)
                    if (v.index <= installed) return null // the invariant: never an index at or below the installed version
                    val p = v.pub
                    if (prev != null && compareUnsigned(prev, p) >= 0) return null
                    prev = p
                }
                if (r.remaining() != 0) return null
                ok = true
                return GroupV3AdminChains(got, installed.toInt())
            } catch (_: Exception) {
                return null
            } finally {
                if (!ok) for (v in got) v.wipe()
            }
        }

        internal fun compareUnsigned(a: ByteArray, b: ByteArray): Int {
            for (i in 0 until minOf(a.size, b.size)) {
                val d = (a[i].toInt() and 0xFF) - (b[i].toInt() and 0xFF)
                if (d != 0) return d
            }
            return a.size - b.size
        }
    }
}

// --------------------------------------------------------- hand-off (spec 13.6)

/**
 * `g2hv{nonce, index, values}`: the outgoing admin's chain values, all at [index], for the
 * successor. Encoded `"RG3V" | fmt 1 | nonce(16) | u32 index | count u8 (1..64) | count ×
 * (pub(32) | value(32))`, keys strictly ascending, at most [MAX_BYTES] bytes. Call [wipe].
 */
internal class GroupV3HandoffValues private constructor(
    nonce: ByteArray,
    val index: Long,
    /** At [index], keys strictly ascending. */
    val values: List<GroupV3MemberChainValue>,
) {
    private val nonceBytes = nonce
    val nonce: ByteArray get() = nonceBytes.copyOf()

    /** The exact bytes; the caller wipes them. */
    fun encode(): ByteArray {
        val w = GroupV2Wire.Writer()
        w.bytes(MAGIC); w.u8(FMT); w.bytes(nonceBytes); w.u32(index); w.u8(values.size)
        for (v in values) {
            w.bytes(v.pub)
            val t = v.valueCopy()
            w.bytes(t)
            t.secureWipe()
        }
        return w.toByteArray()
    }

    /** [encode] in unpadded b64url, for one string field of the `g2hv` body (at most [MAX_CHARS]). */
    fun encodeField(): String {
        val raw = encode()
        return try { encodeBase64Url(raw) } finally { raw.secureWipe() }
    }

    /** `SHA-256` of [encode]: what `g2hvack` carries back. */
    fun digest(): ByteArray {
        val raw = encode()
        return try { sha256(raw) } finally { raw.secureWipe() }
    }

    fun wipe() { for (v in values) v.wipe() }

    override fun toString(): String = "GroupV3HandoffValues(index=$index, count=${values.size})"

    companion object {
        const val NONCE_BYTES: Int = 16
        const val MAX_VALUES: Int = GroupV2Wire.MAX_MEMBERS
        const val ENTRY_BYTES: Int = GroupV2Wire.PUB_BYTES + GroupV3Chain.VALUE_BYTES // 64
        const val HEADER_BYTES: Int = 4 + 1 + NONCE_BYTES + 4 + 1 // 26
        const val MAX_BYTES: Int = HEADER_BYTES + MAX_VALUES * ENTRY_BYTES // 4 122
        /** Unpadded b64url length of [MAX_BYTES]: 5 496 characters, ABOVE today's 4 096-character control-body bound. */
        const val MAX_CHARS: Int = (MAX_BYTES * 4 + 2) / 3
        private val MAGIC = "RG3V".encodeToByteArray()
        private const val FMT = 1

        /**
         * Checked holder: [nonce] 16 bytes, 1..64 values all at [index], keys distinct. Takes OWNERSHIP
         * of [values] (sorted by key; wiped by [wipe]); copies [nonce]. Null (values untouched) otherwise.
         */
        fun of(nonce: ByteArray, index: Long, values: List<GroupV3MemberChainValue>): GroupV3HandoffValues? {
            if (nonce.size != NONCE_BYTES || index < 0 || index > GroupV3Chain.MAX_INDEX) return null
            if (values.isEmpty() || values.size > MAX_VALUES || values.any { it.index != index }) return null
            val sorted = values.sortedWith { a, b -> GroupV3AdminChains.compareUnsigned(a.pub, b.pub) }
            for (i in 1 until sorted.size) if (GroupV3AdminChains.compareUnsigned(sorted[i - 1].pub, sorted[i].pub) >= 0) return null
            return GroupV3HandoffValues(nonce.copyOf(), index, sorted)
        }

        /** Strict inverse of [encode]. Never throws; partial values are wiped on a refusal. */
        fun decode(bytes: ByteArray): GroupV3HandoffValues? {
            if (bytes.size < HEADER_BYTES + ENTRY_BYTES || bytes.size > MAX_BYTES) return null
            val got = ArrayList<GroupV3MemberChainValue>()
            var ok = false
            try {
                val r = GroupV2Wire.Reader(bytes)
                val magic = r.bytes(4) ?: return null
                if (!magic.contentEquals(MAGIC) || r.u8() != FMT) return null
                val nonce = r.bytes(NONCE_BYTES) ?: return null
                val index = r.u32() ?: return null
                if (index > GroupV3Chain.MAX_INDEX) return null
                val n = r.u8()
                if (n < 1 || n > MAX_VALUES || r.remaining() != n * ENTRY_BYTES) return null
                var prev: ByteArray? = null
                repeat(n) {
                    val pub = r.bytes(GroupV2Wire.PUB_BYTES) ?: return null
                    if (prev != null && GroupV3AdminChains.compareUnsigned(prev, pub) >= 0) return null
                    prev = pub
                    val t = r.bytes(GroupV3Chain.VALUE_BYTES) ?: return null
                    val v = GroupV3MemberChainValue.of(pub, index, t)
                    t.secureWipe()
                    got.add(v ?: return null)
                }
                if (r.remaining() != 0) return null
                ok = true
                return GroupV3HandoffValues(nonce, index, got)
            } catch (_: Exception) {
                return null
            } finally {
                if (!ok) for (v in got) v.wipe()
            }
        }

        /** [decode] of a `g2hv` field; strict b64url, at most [MAX_CHARS]. */
        fun decodeField(s: String): GroupV3HandoffValues? {
            if (s.isEmpty() || s.length > MAX_CHARS) return null
            val n = (s.length * 3) / 4
            if ((n * 4 + 2) / 3 != s.length) return null
            val raw = GroupV2Wire.decodeBase64UrlStrict(s, n) ?: return null
            return try { decode(raw) } finally { raw.secureWipe() }
        }
    }
}

/** `g2hvack{nonce, SHA-256(values)}`: `"RG3K" | fmt 1 | nonce(16) | digest(32)`, 53 bytes. */
internal class GroupV3HandoffAck(nonce: ByteArray, digest: ByteArray) {
    private val nonceBytes = nonce.copyOf()
    private val digestBytes = digest.copyOf()
    val nonce: ByteArray get() = nonceBytes.copyOf()
    val digest: ByteArray get() = digestBytes.copyOf()

    fun encode(): ByteArray = GroupV2Wire.concat(MAGIC, GroupV2Wire.u8(FMT), nonceBytes, digestBytes)

    fun encodeField(): String = encodeBase64Url(encode())

    /**
     * True when this acknowledgement is for exactly [sent]: the same nonce and the digest of the
     * same bytes (constant-time). The outgoing admin hands off only after this (spec 13.6 step 4).
     */
    fun matches(sent: GroupV3HandoffValues): Boolean {
        val d = sent.digest()
        val n = sent.nonce
        return constantTimeEquals(n, nonceBytes) and constantTimeEquals(d, digestBytes)
    }

    companion object {
        const val BYTES: Int = 4 + 1 + GroupV3HandoffValues.NONCE_BYTES + 32 // 53
        const val CHARS: Int = (BYTES * 4 + 2) / 3 // 71
        private val MAGIC = "RG3K".encodeToByteArray()
        private const val FMT = 1

        /** The successor's answer to [received]. */
        fun answer(received: GroupV3HandoffValues): GroupV3HandoffAck = GroupV3HandoffAck(received.nonce, received.digest())

        fun decode(bytes: ByteArray): GroupV3HandoffAck? = try {
            if (bytes.size != BYTES) null else {
                val r = GroupV2Wire.Reader(bytes)
                val magic = r.bytes(4)
                val fmt = r.u8()
                val nonce = r.bytes(GroupV3HandoffValues.NONCE_BYTES)
                val digest = r.bytes(32)
                if (magic == null || !magic.contentEquals(MAGIC) || fmt != FMT || nonce == null || digest == null || r.remaining() != 0) null
                else GroupV3HandoffAck(nonce, digest)
            }
        } catch (_: Exception) {
            null
        }

        fun decodeField(s: String): GroupV3HandoffAck? {
            val raw = GroupV2Wire.decodeBase64UrlStrict(s, BYTES) ?: return null
            return decode(raw)
        }
    }
}
