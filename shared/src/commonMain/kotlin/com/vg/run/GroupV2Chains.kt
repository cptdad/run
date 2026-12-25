package com.vg.run

// ---------------------------------------------------------------------------
// GroupV2Chains — per-group sender-chain state for relay groups ("groups v2"),
// as PURE logic (no I/O, no vault, no clock of its own).
//
// Contract: docs/relay-groups-wire.md 3 (sender chain), 3.1 step 4-5, 3.2
// "Sending" / "Receiving".
//
// One GroupV2ChainState holds, for one group:
//   * the CURRENT roster version: every member's slot + public key, a receive
//     chain per other member, and the own send chain;
//   * up to MAX_PREVIOUS_VERSIONS superseded versions (receive chains only, the
//     own send chain is erased on supersede), each erased 48 h after it was
//     superseded (3.1 step 5), measured on a caller-supplied clock.
//
// Safety shape of the API:
//   * receive() takes a GroupV2VerifiedMessage, which only the tag check in
//     GroupV2Crypto can construct: "tag verified before any state is touched"
//     is enforced by the type system, not by caller discipline;
//   * receive() takes the decryption as a function and commits the advanced
//     chain only when it returns a plaintext: a failed attempt cannot be
//     committed because the caller never holds an uncommitted next state;
//   * nextSend() advances the own chain BEFORE handing out the message key, so
//     a crash between "advance" and "send" only burns a counter (harmless). The
//     caller must persist serialize() BEFORE posting (3.2 "Sending").
//
// Not thread-safe: the next layer serialises access per group.
//
// Every superseded / consumed / evicted / expired key is secureWipe'd.
// ---------------------------------------------------------------------------

/** One stored skipped message key. [stampMs] is the caller clock when it was stored. */
internal class GroupV2SkippedKey(val counter: Long, var stampMs: Long, val mk: ByteArray)

/**
 * One member chain: [pos] is the next expected counter (receive) or the next counter to
 * use (send); [ck] is CK(pos). [skipped] is ascending by counter, every counter < [pos].
 */
internal class GroupV2MemberChain(var pos: Long, var ck: ByteArray, val skipped: MutableList<GroupV2SkippedKey>) {
    fun wipe() {
        ck.secureWipe()
        for (s in skipped) s.mk.secureWipe()
        skipped.clear()
    }
}

/** One member of a held version: public key plus its chain (null = own slot of a superseded version). */
internal class GroupV2ChainMember(val slot: Int, val pub: ByteArray, var chain: GroupV2MemberChain?)

/** All chains of one roster version. [supersededAtMs] is -1 for the current version. */
internal class GroupV2VersionChains(val version: Int, var supersededAtMs: Long, val members: List<GroupV2ChainMember>) {
    fun member(slot: Int): GroupV2ChainMember? = members.firstOrNull { it.slot == slot }
    fun wipe() { for (m in members) { m.chain?.wipe(); m.chain = null } }
}

/** The message key for one send. Call [wipe] once the message is sealed. */
internal class GroupV2SendKey(val version: Int, val counter: Long, val mk: ByteArray) {
    fun wipe() = mk.secureWipe()
}

/** How a message's roster version relates to the held state (3.2 Receiving step 1). */
internal enum class GroupV2VersionClass {
    /** Held (current or a kept previous version). */
    HELD,
    /** Newer than the current version: fetch and accept the roster first. */
    NEWER,
    /** Older than everything held, or a superseded version already erased: drop and acknowledge. */
    NOT_HELD,
}

/** Outcome of [GroupV2ChainState.receive]. Only [Ok] changed chain state (besides pruning). */
internal sealed class GroupV2ChainReceive {
    class Ok(val plaintext: ByteArray) : GroupV2ChainReceive()
    /** The message version is not (or no longer) held. */
    object VersionNotHeld : GroupV2ChainReceive()
    /** The verified message does not match this state (other own slot / sender key). */
    object Mismatch : GroupV2ChainReceive()
    /** Counter below the chain position with no stored key: a repeat. */
    object Replay : GroupV2ChainReceive()
    /** Counter more than MAX_GAP ahead of the chain position. */
    object GapTooLarge : GroupV2ChainReceive()
    /** The decrypt function returned null; state is unchanged. */
    object DecryptFailed : GroupV2ChainReceive()
}

internal class GroupV2ChainState private constructor(
    val ownSlot: Int,
    private val versions: MutableList<GroupV2VersionChains>, // ascending; last = current
) {
    companion object {
        /** Skipped keys stored per chain at most (and the largest gap whose keys are stored). */
        const val MAX_SKIP_STORE: Int = 256
        /** A gap above this is refused (3.2 Receiving step 3). */
        const val MAX_GAP: Long = 65_536L
        /** Superseded versions are erased this long after they were superseded (3.1 step 5). */
        const val PREVIOUS_KEEP_MS: Long = 48L * 60 * 60 * 1000
        /** Skipped keys are erased this long after they were stored. */
        const val SKIPPED_KEY_TTL_MS: Long = 48L * 60 * 60 * 1000
        /** At most this many superseded versions are kept (the oldest is erased early beyond it); the 48-hour rule still applies. */
        const val MAX_PREVIOUS_VERSIONS: Int = 32

        private val SER_MAGIC = "RG2S".encodeToByteArray()
        private const val SER_FMT = 1

        /** A state with no roster installed yet (version 0). */
        fun empty(ownSlot: Int): GroupV2ChainState? =
            if (GroupV2Wire.isSlot(ownSlot)) GroupV2ChainState(ownSlot, ArrayList()) else null

        /** Strict parse of [serialize] output; null on any violation. Never throws. */
        fun deserialize(bytes: ByteArray): GroupV2ChainState? = try {
            deserializeInner(bytes)
        } catch (_: Exception) {
            null
        }

        private fun deserializeInner(bytes: ByteArray): GroupV2ChainState? {
            val r = GroupV2Wire.Reader(bytes)
            val parsed = ArrayList<GroupV2VersionChains>()
            var ok = false
            try {
                val magic = r.bytes(4) ?: return null
                if (!magic.contentEquals(SER_MAGIC)) return null
                if (r.u8() != SER_FMT) return null
                val ownSlot = r.u8()
                if (!GroupV2Wire.isSlot(ownSlot)) return null
                val count = r.u8()
                if (count < 0 || count > MAX_PREVIOUS_VERSIONS + 1) return null
                var prevVersion = 0
                for (vi in 0 until count) {
                    val isCurrent = vi == count - 1
                    val v = r.u32() ?: return null
                    if (v < 1L || v > GroupV2Wire.MAX_VERSION.toLong() || v <= prevVersion.toLong()) return null
                    prevVersion = v.toInt()
                    val superseded = r.u64() ?: return null
                    if (isCurrent) { if (superseded != -1L) return null } else if (superseded < 0) return null
                    val mc = r.u8()
                    if (mc < 1 || mc > GroupV2Wire.MAX_MEMBERS) return null
                    val members = ArrayList<GroupV2ChainMember>(mc)
                    val vc = GroupV2VersionChains(v.toInt(), superseded, members)
                    parsed.add(vc) // added first so a failure below wipes what was read
                    var prevSlot = -1
                    var sawOwn = false
                    repeat(mc) {
                        val slot = r.u8()
                        if (!GroupV2Wire.isSlot(slot) || slot <= prevSlot) return null
                        prevSlot = slot
                        val pub = r.bytes(GroupV2Wire.PUB_BYTES) ?: return null
                        val isOwn = slot == ownSlot
                        if (isOwn) sawOwn = true
                        val has = r.u8()
                        val expectChain = !isOwn || isCurrent
                        if (has != (if (expectChain) 1 else 0)) return null
                        val member = GroupV2ChainMember(slot, pub, null)
                        members.add(member)
                        if (has == 1) {
                            val pos = r.u64() ?: return null
                            if (pos < 0 || pos > GroupV2Wire.MAX_COUNTER + 1) return null
                            val ck = r.bytes(GroupV2Wire.KEY_BYTES) ?: return null
                            val chain = GroupV2MemberChain(pos, ck, ArrayList())
                            member.chain = chain
                            val sc = r.u16()
                            if (sc < 0 || sc > MAX_SKIP_STORE) return null
                            if (isOwn && sc != 0) return null
                            var prevCounter = -1L
                            repeat(sc) {
                                val c = r.u32() ?: return null
                                if (c <= prevCounter || c >= pos) return null
                                prevCounter = c
                                val stamp = r.u64() ?: return null
                                if (stamp < 0) return null
                                val mk = r.bytes(GroupV2Wire.KEY_BYTES) ?: return null
                                chain.skipped.add(GroupV2SkippedKey(c, stamp, mk))
                            }
                        }
                    }
                    if (!sawOwn) return null
                }
                if (r.remaining() != 0) return null
                ok = true
                return GroupV2ChainState(ownSlot, parsed)
            } finally {
                if (!ok) for (vc in parsed) vc.wipe()
            }
        }

        private fun step(ck: ByteArray): ByteArray = GroupV2Crypto.nextChainKey(ck)
        private fun mkOf(ck: ByteArray): ByteArray = GroupV2Crypto.messageKey(ck)
    }

    /** The current roster version, 0 when none is installed. */
    val currentVersion: Int get() = versions.lastOrNull()?.version ?: 0

    /** Every held version, ascending (the last is current). */
    fun heldVersions(): List<Int> = versions.map { it.version }

    /** When held version [version] was superseded (ms); null when it is the current one or not held. */
    fun supersededAtOf(version: Int): Long? = versions.firstOrNull { it.version == version }?.supersededAtMs?.takeIf { it >= 0 }

    /** Classify a message's roster version (3.2 Receiving step 1). Call [prune] first. */
    fun classify(version: Int): GroupV2VersionClass = when {
        version > currentVersion -> GroupV2VersionClass.NEWER
        versions.any { it.version == version } -> GroupV2VersionClass.HELD
        else -> GroupV2VersionClass.NOT_HELD
    }

    /** Public key of [slot] in held [version], or null if the version is not held or the slot not a member. */
    fun memberPub(version: Int, slot: Int): ByteArray? =
        versions.firstOrNull { it.version == version }?.member(slot)?.pub?.copyOf()

    /** True when some held version (current or kept) lists a member with [pub]. */
    fun holdsPub(pub: ByteArray): Boolean = versions.any { v -> v.members.any { it.pub.contentEquals(pub) } }

    /** Slots of held [version], ascending; empty if not held. */
    fun memberSlots(version: Int): List<Int> =
        versions.firstOrNull { it.version == version }?.members?.map { it.slot } ?: emptyList()

    /** `(slot, pub)` of every member of the current version, ascending by slot. */
    fun currentMembers(): List<Pair<Int, ByteArray>> =
        versions.lastOrNull()?.members?.map { it.slot to it.pub.copyOf() } ?: emptyList()

    /**
     * Installs roster [version] (3.1 step 4). [members] are `(slot, pub)` ascending; [chainStarts]
     * maps every member slot to its CK0 (copied, the caller still owns and wipes its copies).
     * The previous current version becomes a kept previous version superseded at [nowMs].
     * Returns false (state unchanged) when the version is not newer, the own slot is missing, or
     * the inputs are inconsistent.
     */
    fun install(version: Int, members: List<Pair<Int, ByteArray>>, chainStarts: Map<Int, ByteArray>, nowMs: Long): Boolean {
        if (!GroupV2Wire.isVersion(version) || version <= currentVersion) return false
        if (members.isEmpty() || members.size > GroupV2Wire.MAX_MEMBERS) return false
        if (!GroupV2Wire.slotsStrictlyAscending(members.map { it.first })) return false
        if (members.none { it.first == ownSlot }) return false
        if (chainStarts.size != members.size) return false
        for ((slot, pub) in members) {
            if (pub.size != GroupV2Wire.PUB_BYTES) return false
            val ck = chainStarts[slot] ?: return false
            if (ck.size != GroupV2Wire.KEY_BYTES) return false
        }
        val list = members.map { (slot, pub) ->
            GroupV2ChainMember(slot, pub.copyOf(), GroupV2MemberChain(0L, chainStarts.getValue(slot).copyOf(), ArrayList()))
        }
        val old = versions.lastOrNull()
        if (old != null) {
            old.supersededAtMs = if (nowMs < 0) 0 else nowMs
            // The own send chain of a superseded version is never needed again.
            old.member(ownSlot)?.let { it.chain?.wipe(); it.chain = null }
        }
        versions.add(GroupV2VersionChains(version, -1L, list))
        while (versions.size > MAX_PREVIOUS_VERSIONS + 1) versions.removeAt(0).wipe()
        prune(nowMs)
        return true
    }

    /**
     * Erases superseded versions older than [PREVIOUS_KEEP_MS] and skipped keys older than
     * [SKIPPED_KEY_TTL_MS]. A stamp ahead of [nowMs] (written while the clock was ahead) is
     * brought back to [nowMs], so such an entry lives at most its window from the first prune
     * that sees it, never until the clock catches up with the stamp. Returns true if anything
     * was erased or re-stamped (the caller should persist).
     */
    fun prune(nowMs: Long): Boolean {
        var changed = false
        val t = if (nowMs < 0) 0L else nowMs
        var i = 0
        while (i < versions.size - 1) {
            val vc = versions[i]
            if (vc.supersededAtMs > t) { vc.supersededAtMs = t; changed = true }
            if (nowMs - vc.supersededAtMs >= PREVIOUS_KEEP_MS) {
                vc.wipe()
                versions.removeAt(i)
                changed = true
            } else i++
        }
        for (vc in versions) for (m in vc.members) {
            val c = m.chain ?: continue
            var j = 0
            while (j < c.skipped.size) {
                val s = c.skipped[j]
                if (s.stampMs > t) { s.stampMs = t; changed = true }
                if (nowMs - s.stampMs >= SKIPPED_KEY_TTL_MS) {
                    s.mk.secureWipe()
                    c.skipped.removeAt(j)
                    changed = true
                } else j++
            }
        }
        return changed
    }

    /**
     * Takes the next own message key of the current version and advances the send chain at once.
     * Null when no roster is installed or the 32-bit counter space is exhausted. Persist
     * [serialize] BEFORE posting the message sealed with it.
     */
    fun nextSend(): GroupV2SendKey? {
        val cur = versions.lastOrNull() ?: return null
        val chain = cur.member(ownSlot)?.chain ?: return null
        if (chain.pos > GroupV2Wire.MAX_COUNTER) return null
        val mk = mkOf(chain.ck)
        val next = step(chain.ck)
        chain.ck.secureWipe()
        chain.ck = next
        val counter = chain.pos
        chain.pos = counter + 1
        return GroupV2SendKey(cur.version, counter, mk)
    }

    /**
     * Receives one verified message (3.2 Receiving step 3). [decrypt] gets the candidate message
     * key (wiped after the call; do not keep it) and returns the plaintext or null. The chain is
     * committed only when it returns non-null. Skipped keys are stamped with [nowMs].
     */
    fun receive(msg: GroupV2VerifiedMessage, nowMs: Long, decrypt: (ByteArray) -> ByteArray?): GroupV2ChainReceive {
        if (msg.ownSlot != ownSlot) return GroupV2ChainReceive.Mismatch
        val blob = msg.blob
        val vc = versions.firstOrNull { it.version == blob.version } ?: return GroupV2ChainReceive.VersionNotHeld
        val member = vc.member(blob.senderSlot) ?: return GroupV2ChainReceive.Mismatch
        if (blob.senderSlot == ownSlot || !member.pub.contentEquals(msg.senderPub)) return GroupV2ChainReceive.Mismatch
        val chain = member.chain ?: return GroupV2ChainReceive.Mismatch
        val counter = blob.counter
        if (counter < 0 || counter > GroupV2Wire.MAX_COUNTER) return GroupV2ChainReceive.Mismatch

        if (counter < chain.pos) {
            val idx = chain.skipped.indexOfFirst { it.counter == counter }
            if (idx < 0) return GroupV2ChainReceive.Replay
            val sk = chain.skipped[idx]
            val plain = tryDecrypt(sk.mk, decrypt) ?: return GroupV2ChainReceive.DecryptFailed
            sk.mk.secureWipe()
            chain.skipped.removeAt(idx)
            return GroupV2ChainReceive.Ok(plain)
        }

        val gap = counter - chain.pos
        if (gap > MAX_GAP) return GroupV2ChainReceive.GapTooLarge
        val storeSkipped = gap <= MAX_SKIP_STORE
        val fresh = ArrayList<GroupV2SkippedKey>()
        var ck = chain.ck.copyOf()
        var mk: ByteArray? = null
        var committed = false
        try {
            var i = chain.pos
            while (i < counter) {
                if (storeSkipped) fresh.add(GroupV2SkippedKey(i, if (nowMs < 0) 0 else nowMs, mkOf(ck)))
                val n = step(ck)
                ck.secureWipe()
                ck = n
                i++
            }
            val key = mkOf(ck)
            mk = key
            val plain = tryDecrypt(key, decrypt) ?: return GroupV2ChainReceive.DecryptFailed
            // Commit.
            val next = step(ck)
            chain.ck.secureWipe()
            chain.ck = next
            chain.pos = counter + 1
            chain.skipped.addAll(fresh)
            while (chain.skipped.size > MAX_SKIP_STORE) chain.skipped.removeAt(0).mk.secureWipe()
            committed = true
            return GroupV2ChainReceive.Ok(plain)
        } finally {
            ck.secureWipe()
            mk?.secureWipe()
            if (!committed) for (s in fresh) s.mk.secureWipe()
        }
    }

    /** Runs [decrypt] on a throwaway copy of [key]; a throwing decrypt counts as a failure. */
    private fun tryDecrypt(key: ByteArray, decrypt: (ByteArray) -> ByteArray?): ByteArray? {
        val probe = key.copyOf()
        return try {
            decrypt(probe)
        } catch (_: Exception) {
            null
        } finally {
            probe.secureWipe()
        }
    }

    /**
     * Compact, versioned encoding of the whole state (for the vault). Layout:
     * `"RG2S" | fmt=1 | ownSlot u8 | versionCount u8` then per version ascending
     * `version u32 | supersededAtMs i64 (-1 = current) | memberCount u8` and per member ascending
     * `slot u8 | pub(32) | hasChain u8` and, if 1, `pos u64 | ck(32) | skippedCount u16 |
     * skippedCount × [counter u32 | stampMs i64 | mk(32)]`. The result holds key material.
     */
    fun serialize(): ByteArray {
        val w = GroupV2Wire.Writer()
        w.bytes(SER_MAGIC)
        w.u8(SER_FMT)
        w.u8(ownSlot)
        w.u8(versions.size)
        for (vc in versions) {
            w.u32(vc.version)
            w.u64(vc.supersededAtMs)
            w.u8(vc.members.size)
            for (m in vc.members) {
                w.u8(m.slot)
                w.bytes(m.pub)
                val c = m.chain
                if (c == null) { w.u8(0); continue }
                w.u8(1)
                w.u64(c.pos)
                w.bytes(c.ck)
                w.u16(c.skipped.size)
                for (s in c.skipped) { w.u32(s.counter); w.u64(s.stampMs); w.bytes(s.mk) }
            }
        }
        return w.toByteArray()
    }

    /**
     * An independent copy made through the wire form. The wire bytes hold every chain key and
     * every skipped message key, so they are wiped before this returns, on every path; the parser
     * copies what it reads, so the copy does not share them. Null only if the state does not
     * round-trip (never expected).
     */
    fun deepCopy(): GroupV2ChainState? {
        val wire = serialize()
        return try {
            deserialize(wire)
        } finally {
            wire.secureWipe()
        }
    }

    /** Erases every key held. The state is empty (version 0) afterwards. */
    fun wipe() {
        for (vc in versions) vc.wipe()
        versions.clear()
    }

    // --- read-only probes for tests and diagnostics (no key material leaves) ---

    /** Next expected counter of [slot]'s chain in [version], or -1. */
    fun chainPosition(version: Int, slot: Int): Long =
        versions.firstOrNull { it.version == version }?.member(slot)?.chain?.pos ?: -1L

    /** Number of stored skipped keys for [slot] in [version], or -1. */
    fun skippedCount(version: Int, slot: Int): Int =
        versions.firstOrNull { it.version == version }?.member(slot)?.chain?.skipped?.size ?: -1
}
