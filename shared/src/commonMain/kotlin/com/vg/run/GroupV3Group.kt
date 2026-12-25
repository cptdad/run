package com.vg.run

// ---------------------------------------------------------------------------
// GroupV3Group — the parts of a "format 8" relay group (Rún 3.0, build stage 3b,
// docs/build-spec-3.0.md sections 4, 13.6 and 14.3) that live in the group
// record, and the pure decisions the manager asks of them:
//   * [GroupV3Record]: the own chain value, the pending key's chain value, the
//     admin's chain table, the shut-out flag, the absence deadlines, the
//     outgoing admin's hand-off, the successor's handed-in values, and the
//     "every other member is due for a new key" mark. Stored as one block of
//     the group record (GroupV2Store, record format 8), never anywhere else.
//   * [GroupV3Absence]: when a member is removed for want of a sign of life.
//   * [groupV3DebugState]: the e2e debug string.
//
// Nothing here stores a wrap secret `ps`: whoever gets one turns it into a chain
// value at once (GroupV3MemberChainValue.fromPs, which wipes it).
// ---------------------------------------------------------------------------

/**
 * Admin: one absence deadline, per slot (carried across a key renewal at that slot). [graced]: this
 * deadline was moved by a check after a gap ([GroupV3Absence.postponed]) and not raised by a sign of
 * life since; such a deadline is not moved by a later gap again (an admin whose sessions are more
 * than a day apart would otherwise never remove anyone). Every path that raises [until] clears it.
 */
internal class GroupV3Deadline(val slot: Int, var until: Long, var graced: Boolean = false)

/**
 * Outgoing admin: an open hand-off (13.6 step 1). While it is set the membership is frozen and no
 * roster but the hand-off roster is published. [index] = the installed version + 1 when it began.
 * [startedAt] is lowered to now when it lies ahead of the clock, so a hand-off always lapses
 * [GroupV2Manager.HANDOFF_LIFE_MS] after it was first seen, acknowledged or not.
 */
internal class GroupV3Handoff(
    val toPub: ByteArray,
    val nonce: ByteArray,
    val index: Long,
    var startedAt: Long,
    var lastSentAt: Long,
    var acked: Boolean,
)

/**
 * Successor: the handed values (13.6 step 3) and when they came. A clock that went back below
 * [receivedAt] lowers it to now (the values are not erased for that); they are erased
 * [GroupV2Manager.HANDED_IN_LIFE_MS] after it, whatever the group's status.
 */
internal class GroupV3HandedIn(val values: GroupV3HandoffValues, var receivedAt: Long)

/**
 * The format-8 block of a group record. Mutable like [GroupV2State]; every replaced chain value
 * is wiped by the code that replaces it, and [wipe] wipes the rest.
 */
internal class GroupV3Record(
    /** This phone's chain of its own member key: index 0 before the first install, installed + 1 after. */
    var ownChain: GroupV3MemberChainValue? = null,
    /** The chain of the pending next key (a member's key renewal); null without one. */
    var pendingChain: GroupV3MemberChainValue? = null,
    /** Admin only: the members' chains (the own one included). */
    var table: GroupV3AdminChains? = null,
    /**
     * RAM only, never written: the newest roster this session met could not be opened with the own
     * chain (shown, composer off). Such a roster is unverifiable, so the state never outlasts the session.
     */
    var shutOut: Boolean = false,
    /** Admin only: one deadline per other member's slot. */
    val absence: MutableList<GroupV3Deadline> = ArrayList(),
    /** Outgoing admin: the open hand-off. */
    var handoff: GroupV3Handoff? = null,
    /**
     * Successor: values handed in, until its install as admin (or their erasure). Invariant, as for
     * the admin table: no handed value at or below the installed version is ever stored — a copy at
     * or below it is refused, and every install at or above their index erases them.
     */
    var handedIn: GroupV3HandedIn? = null,
    /** Admin: every other member's key is due for renewal (after a first install as admin, or a cancelled hand-off). */
    var renewDue: Boolean = false,
    /**
     * Admin: when the absence check last ran (wall clock, ms; 0 = never, e.g. a record written
     * before this field existed). [GroupV3Absence.gate] uses it to tell a clock that jumped, or an
     * app that did not run, from an ordinary check.
     */
    var absenceCheckedAt: Long = 0L,
) {
    fun wipe() {
        ownChain?.wipe(); pendingChain?.wipe(); table?.wipe(); handedIn?.values?.wipe()
    }

    companion object {
        const val MAX_DEADLINES = GroupV2Wire.MAX_MEMBERS
        private const val F_OWN = 1
        private const val F_PENDING = 2
        private const val F_TABLE = 4
        private const val F_SHUT = 8
        private const val F_HANDOFF = 16
        private const val F_HANDED = 32
        private const val F_RENEW = 64
        private const val F_CHECKED = 128
        private const val GRACED_BIT = 0x80
        /** The largest table: header 10 + 192 chains of 68 bytes. */
        private const val MAX_TABLE_BYTES = 10 + GroupV3AdminChains.MAX_ENTRIES * GroupV3Chain.STORED_BYTES

        /**
         * Stored form: `flags u8 | [own 68] | [pending 68] | [u32 len | table] | n u8 × (slot u8, its
         * top bit = [GroupV3Deadline.graced] | until u64) | [toPub 32 | nonce 16 | u32 index | u64 started | u64 lastSent | u8 acked] |
         * [u64 received | u16 len | g2hv bytes] | [u64 absence checked, > 0]`. The last part and its
         * flag came later: a record written before it has the flag clear and reads with
         * [absenceCheckedAt] = 0. The caller wipes the result.
         */
        fun encode(r: GroupV3Record): ByteArray {
            val w = GroupV2Wire.Writer()
            var f = 0
            if (r.ownChain != null) f = f or F_OWN
            if (r.pendingChain != null) f = f or F_PENDING
            if (r.table != null) f = f or F_TABLE
            if (r.handoff != null) f = f or F_HANDOFF
            if (r.handedIn != null) f = f or F_HANDED
            if (r.renewDue) f = f or F_RENEW
            if (r.absenceCheckedAt > 0L) f = f or F_CHECKED
            w.u8(f)
            r.ownChain?.let { val b = it.encodeStored(); w.bytes(b); b.secureWipe() }
            r.pendingChain?.let { val b = it.encodeStored(); w.bytes(b); b.secureWipe() }
            r.table?.let { val b = it.encode(); w.u32(b.size); w.bytes(b); b.secureWipe() }
            val dl = r.absence.takeLast(MAX_DEADLINES)
            w.u8(dl.size)
            for (d in dl) { w.u8(d.slot or (if (d.graced) GRACED_BIT else 0)); w.u64(d.until.coerceAtLeast(0L)) }
            r.handoff?.let { h ->
                w.bytes(h.toPub); w.bytes(h.nonce); w.u32(h.index); w.u64(h.startedAt.coerceAtLeast(0L))
                w.u64(h.lastSentAt.coerceAtLeast(0L)); w.u8(if (h.acked) 1 else 0)
            }
            r.handedIn?.let { hi ->
                val b = hi.values.encode()
                w.u64(hi.receivedAt.coerceAtLeast(0L)); w.u16(b.size); w.bytes(b); b.secureWipe()
            }
            if (r.absenceCheckedAt > 0L) w.u64(r.absenceCheckedAt)
            return w.toByteArray()
        }

        /** Strict inverse of [encode], reading from [r] (the record decoder's reader). Null on any violation. */
        fun decode(r: GroupV2Wire.Reader): GroupV3Record? {
            val out = GroupV3Record()
            var ok = false
            try {
                val f = r.u8()
                if (f < 0 || f > 255) return null
                fun chain(): GroupV3MemberChainValue? {
                    val b = r.bytes(GroupV3Chain.STORED_BYTES) ?: return null
                    return try { GroupV3MemberChainValue.decodeStored(b) } finally { b.secureWipe() }
                }
                if (f and F_OWN != 0) out.ownChain = chain() ?: return null
                if (f and F_PENDING != 0) out.pendingChain = chain() ?: return null
                if (f and F_TABLE != 0) {
                    val n = r.u32() ?: return null
                    if (n > MAX_TABLE_BYTES) return null
                    val b = r.bytes(n.toInt()) ?: return null
                    out.table = try { GroupV3AdminChains.decode(b) } finally { b.secureWipe() } ?: return null
                }
                // F_SHUT (an earlier build of this stage wrote it) is read and ignored: the state is RAM only.
                val dn = r.u8()
                if (dn < 0 || dn > MAX_DEADLINES) return null
                var prev = -1
                repeat(dn) {
                    val raw = r.u8()
                    if (raw < 0) return null
                    // The top bit came later (a record written before it never sets it).
                    val slot = raw and GRACED_BIT.inv() and 0xFF
                    if (!GroupV2Wire.isSlot(slot) || slot <= prev) return null
                    prev = slot
                    val until = r.u64() ?: return null
                    if (until < 0) return null
                    out.absence.add(GroupV3Deadline(slot, until, raw and GRACED_BIT != 0))
                }
                if (f and F_HANDOFF != 0) {
                    val to = r.bytes(GroupV2Wire.PUB_BYTES) ?: return null
                    val nonce = r.bytes(GroupV3HandoffValues.NONCE_BYTES) ?: return null
                    val index = r.u32() ?: return null
                    val started = r.u64() ?: return null
                    val sent = r.u64() ?: return null
                    val acked = r.u8()
                    if (index < 1 || index > GroupV3Chain.MAX_INDEX || started < 0 || sent < 0 || acked !in 0..1) return null
                    out.handoff = GroupV3Handoff(to, nonce, index, started, sent, acked == 1)
                }
                if (f and F_HANDED != 0) {
                    val at = r.u64() ?: return null
                    val n = r.u16()
                    if (at < 0 || n < 1 || n > GroupV3HandoffValues.MAX_BYTES) return null
                    val b = r.bytes(n) ?: return null
                    val hv = try { GroupV3HandoffValues.decode(b) } finally { b.secureWipe() } ?: return null
                    out.handedIn = GroupV3HandedIn(hv, at)
                }
                out.renewDue = f and F_RENEW != 0
                if (f and F_CHECKED != 0) {
                    val at = r.u64() ?: return null
                    if (at < 1) return null
                    out.absenceCheckedAt = at
                }
                ok = true
                return out
            } catch (_: Exception) {
                return null
            } finally {
                if (!ok) out.wipe()
            }
        }
    }
}

/**
 * Absence (spec 4 rule 10 as changed by 13.6): the admin removes a member whose deadline has
 * passed, checked only in an unlocked session. Pure.
 */
internal object GroupV3Absence {
    /** Owner decision 2026-12-22: 30 days without a sign of life. */
    const val LIMIT_MS: Long = 30L * 24 * 60 * 60 * 1000
    /** A message counts from at most this long after its version was installed (13.6). */
    const val GRACE_MS: Long = 48L * 60 * 60 * 1000

    /** The deadline a committed message of a version installed at [installedAt] gives: `min(now, installedAt + 48 h) + 30 d`. */
    fun afterMessage(now: Long, installedAt: Long): Long = minOf(now, installedAt + GRACE_MS) + LIMIT_MS

    /** The deadline a key answer with a valid proof, or a first listing, gives. */
    fun fresh(now: Long): Long = now + LIMIT_MS

    /**
     * A gap since the last absence check larger than this (the admin's app did not run, or the
     * clock jumped ahead) postpones removals: the app first gets a real chance to receive.
     */
    const val CHECK_GAP_MS: Long = 24L * 60 * 60 * 1000
    /** The stored check time is rewritten at most this often when nothing else changes (vault writes). */
    const val CHECK_STAMP_MS: Long = 60L * 60 * 1000

    /** What a check at a given moment may do ([gate]). */
    enum class Gate {
        /** An ordinary check: due members are removed. */
        RUN,
        /** The clock is behind the last check: no removal; the stored time becomes now. */
        CLOCK_BEHIND,
        /** First check, or more than [CHECK_GAP_MS] since the last: no removal; deadlines near now are postponed ([postponed]). */
        GAP,
    }

    /**
     * [lastCheck] = the stored time of the last check (0 = never). With a debug override
     * ([overrideFor]: always null in a release build) every check is [Gate.RUN], so the e2e
     * absence test does not wait for a second check.
     */
    fun gate(lastCheck: Long, now: Long, overrideMs: Long?): Gate = when {
        overrideMs != null -> Gate.RUN
        lastCheck <= 0L -> Gate.GAP
        now < lastCheck -> Gate.CLOCK_BEHIND
        now - lastCheck > CHECK_GAP_MS -> Gate.GAP
        else -> Gate.RUN
    }

    /**
     * [Gate.GAP]: every deadline of [slots] that is due or falls due within [GRACE_MS] moves to
     * `now + GRACE_MS` (slot → new value; the caller marks it [GroupV3Deadline.graced]). A deadline
     * already moved by an earlier gap and not raised by a sign of life since is not moved again: its
     * member had that grace, and the look before a removal still counts what waits in the inbox.
     */
    fun postponed(deadlines: List<GroupV3Deadline>, slots: Collection<Int>, now: Long): Map<Int, Long> {
        val floor = now + GRACE_MS
        val out = LinkedHashMap<Int, Long>()
        for (d in deadlines) if (d.slot in slots && !d.graced && d.until < floor) out[d.slot] = floor
        return out
    }

    /**
     * The deadline a check uses: [stored], or `min(stored, now + overrideMs)` while a debug
     * override is set (e2e: `--test-group-absence-ms` / `TEST_GROUP_ABSENCE_MS`). The caller
     * stores a lowered value, so the override shortens the wait once and does not keep moving.
     */
    /** The override in force: the knob in a debug build, never in a release build. */
    fun overrideFor(debugBuild: Boolean, knob: Long?): Long? = if (debugBuild) knob else null

    fun effective(stored: Long, now: Long, overrideMs: Long?): Long =
        if (overrideMs != null && overrideMs >= 0) minOf(stored, now + overrideMs) else stored

    /** Result of [check]: deadlines to store lowered (slot → value), and the slots whose deadline passed. */
    class Check(val lowered: Map<Int, Long>, val due: List<Int>)

    /** The members at [slots] whose deadline passed at [now] (a slot without a deadline is never due). */
    fun check(deadlines: List<GroupV3Deadline>, slots: Collection<Int>, now: Long, overrideMs: Long?): Check {
        val lowered = LinkedHashMap<Int, Long>()
        val due = ArrayList<Int>()
        for (d in deadlines) {
            if (d.slot !in slots) continue
            val e = effective(d.until, now, overrideMs)
            if (e < d.until) lowered[d.slot] = e
            if (e <= now) due.add(d.slot)
        }
        return Check(lowered, due)
    }
}

/**
 * Debug-build knobs of format-8 groups, set by the platform at launch (never in a release build;
 * [GroupV2Manager] honours them only when [isDebugBuild]). [absenceOverrideMs]: the e2e launch
 * argument `--test-group-absence-ms=<ms>` (iOS) / intent extra `TEST_GROUP_ABSENCE_MS` (Android).
 */
internal object GroupV3DebugKnobs {
    @kotlin.concurrent.Volatile
    var absenceOverrideMs: Long? = null
}

/**
 * The e2e debug hook `debug_v3_group_state` (e2e-tests/helpers/V3Contract.ts): exactly
 * `format=8;role=admin|member;chain=1|0;members=<n>` for a format-8 group record, null for any
 * other. `chain=1`: this phone holds a usable chain of its own key (and, as admin, the table holds
 * it too) and is not shut out.
 */
internal fun groupV3DebugState(st: GroupV2State): String? {
    val v3 = st.v3 ?: return null
    val role = if (st.isAdmin) "admin" else "member"
    val own = v3.ownChain
    val usable = own != null && own.isFor(st.ownPub) && !v3.shutOut && (!st.isAdmin || v3.table?.holds(st.ownPub) == true)
    return "format=8;role=$role;chain=${if (usable) 1 else 0};members=${st.members.size}"
}
