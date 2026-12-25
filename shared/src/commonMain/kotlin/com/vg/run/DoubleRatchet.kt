package com.vg.run

// ---------------------------------------------------------------------------
// DoubleRatchet — forward secrecy + post-compromise security for 1:1 messages.
//
// WHY A SYMMETRIC RATCHET ALONE IS NOT ENOUGH HERE
// ------------------------------------------------
// Forward secrecy means a device compromised at time T cannot decrypt messages
// from before T. A pure hash ratchet (CK_{n+1} = KDF(CK_n)) only delivers that
// if the chain ORIGIN is unrecoverable. In Rún the per-pairing `sharedSecret`
// is retained in the vault (it seeds the message epoch, group pair-tags, and the
// referral bootstrap), so an attacker who seizes the vault could recompute
// CK_0 = KDF(sharedSecret) and ratchet forward to EVERY past key. A symmetric
// ratchet seeded from a retained secret is therefore security theatre.
//
// The Double Ratchet fixes this by mixing fresh X25519 entropy into the root on
// every direction change. The ephemeral DH PRIVATE keys are wiped after use and
// never persisted, so once the chain has moved past a DH step the keys from
// before it cannot be reconstructed from `sharedSecret` (or from any later
// state). This gives:
//   * forward secrecy   — past message keys are gone after the chain advances;
//   * post-compromise   — a future DH step the attacker didn't observe heals
//                         the channel (Signal's "break-in recovery").
// How a state is born. The old (pre-v3) bootstrap derived rk0 and Bob's first
// ratchet key from `sharedSecret`, so the messages before the first DH step opened
// with the stored secret. That bootstrap is gone from this file: 3.0 has no code that
// births a state from the stored secret. Every 3.0 state is a RAT2 state born from
// the one-time key exchange of the pairing ([initV3AsAlice] / [initV3AsBob] over
// RatchetBootstrapV3.kt, whose one-time keys are never stored, then the RAT2 adopt)
// or from the in-place upgrade of a 2.0 v3 state ([upgradeToRat2]). Contacts made
// with the old bootstrap are removed at the first 3.0 unlock.
//
// This file is the PURE, transport-agnostic ratchet primitive. It performs no
// I/O and touches no vault — it is exercised end to end by DoubleRatchetTest.
// It is wired into the live path via RatchetManager (MessageManager envelope
// + per-contact `dr/{id}/{channel}` persistence); the text channel gains forward
// secrecy once the ratchet engages.
//
// Algorithm: Signal's Double Ratchet (Perrin/Marlinspike), with HKDF-SHA256 for
// KDF_RK and HMAC-SHA256 for KDF_CK, AES-256-GCM for the message AEAD, and the
// header (sender ratchet pubkey ‖ PN ‖ N) bound as additional authenticated data.
//
// RAT2 (the "RAT2" section of the class, and DoubleRatchetRat2.kt): the same
// ratchet with an ML-KEM-768 encapsulation in every DH step, after PQ3 and the
// KEM-based continuous key agreement of Alwen, Coretti and Dodis. A state carries
// the RAT2 fields only once a RAT2 birth or [DoubleRatchet.upgradeToRat2] put them
// there; a state without them serializes exactly as before (SER_VERSION 3) and the
// RAT1 encrypt / decrypt below are unchanged for it.
// ---------------------------------------------------------------------------

private fun writeIntBE(buf: ByteArray, off: Int, v: Int) {
    buf[off] = (v ushr 24).toByte(); buf[off + 1] = (v ushr 16).toByte()
    buf[off + 2] = (v ushr 8).toByte(); buf[off + 3] = v.toByte()
}

private fun readIntBE(buf: ByteArray, off: Int): Int =
    ((buf[off].toInt() and 0xFF) shl 24) or ((buf[off + 1].toInt() and 0xFF) shl 16) or
        ((buf[off + 2].toInt() and 0xFF) shl 8) or (buf[off + 3].toInt() and 0xFF)

private fun int4(v: Int): ByteArray = ByteArray(4).also { writeIntBE(it, 0, v) }

private fun writeLongBE(buf: ByteArray, off: Int, v: Long) {
    for (i in 0 until 8) buf[off + i] = (v ushr (56 - 8 * i)).toByte()
}

private fun readLongBE(buf: ByteArray, off: Int): Long {
    var v = 0L
    for (i in 0 until 8) v = (v shl 8) or (buf[off + i].toLong() and 0xFF)
    return v
}

private fun long8(v: Long): ByteArray = ByteArray(8).also { writeLongBE(it, 0, v) }

private fun hexToBytes(s: String): ByteArray {
    val out = ByteArray(s.length / 2)
    for (i in out.indices) out[i] = s.substring(i * 2, i * 2 + 2).toInt(16).toByte()
    return out
}

/** A ratchet message header, sent in the clear alongside the ciphertext (and bound as AAD). */
internal data class RatchetHeader(
    val dhPub: ByteArray,   // sender's current ratchet public key (32 bytes)
    val pn: Int,            // number of messages in the sender's PREVIOUS sending chain
    val n: Int,             // message index in the sender's CURRENT sending chain
) {
    /** Canonical wire/AAD encoding: dhPub(32) ‖ pn(4, big-endian) ‖ n(4, big-endian). */
    fun encode(): ByteArray {
        require(dhPub.size == 32) { "ratchet pubkey must be 32 bytes" }
        val out = ByteArray(40)
        dhPub.copyInto(out, 0)
        writeIntBE(out, 32, pn)
        writeIntBE(out, 36, n)
        return out
    }

    companion object {
        fun decode(bytes: ByteArray): RatchetHeader {
            require(bytes.size == 40) { "ratchet header must be 40 bytes" }
            return RatchetHeader(bytes.copyOfRange(0, 32), readIntBE(bytes, 32), readIntBE(bytes, 36))
        }
    }
}

/** HKDF info for the v2 role parity bit. Part of the wire contract: both
 *  devices must derive the same bit from the same pairing secret. */
private val INFO_ROLE = "run-dr-role-v1".encodeToByteArray()

/**
 * The wire field and value by which a build announces
 * that it runs the v2 (secret-order) role rule. Optional everywhere it appears —
 * the QR pairing payload, the in-band `inbox` announce body and the referral
 * accept body — and every parser predates it, so an old peer simply omits it and
 * the pairing keeps the id-order rule on BOTH sides. Carried as a JSON STRING
 * because all three of those parsers (`parseTopLevelJson` + `isString`,
 * `firstStringFieldAnywhere`) only ever read string values; a numeric `2` would read as
 * absent, which is the safe direction but would make the marker inert.
 */
internal const val ROLE_RULE_FIELD = "rv"
internal const val ROLE_RULE_V2 = "2"

/**
 * The IMMUTABLE half of the v2 role rule — "does MY pairing
 * contribution sort before the peer's?".
 *
 * Fed with the two 32-byte pairing-secret halves on the QR/paste path, and with
 * the two ephemeral X25519 PUBLIC keys on the referral path (which has no
 * symmetric halves at all). Both are fixed at pairing and can never be moved
 * afterwards by an inbox announce, an inbox rotation or a re-init — which is the
 * entire point: [ratchetSelfIsBob]'s inputs can be.
 *
 * The comparison is over the SHA-256 of each input, exactly like
 * [deriveSharedSecret]'s canonical ordering, so (a) the pairing code has one
 * notion of "order" rather than two, and (b) the order is not a direct statement
 * about the raw bytes. Any total order works as long as both devices compute the
 * same one; they do, because each sees the same unordered pair.
 *
 * Returns **null** when the two inputs are identical — no ordering exists, so
 * there is nothing to persist and the pairing must keep the id-order rule.
 * (`PairingPayload.parse` already rejects a reflected copy of our own secret and
 * two X25519 keypairs never collide, so this is a can't-happen guarded anyway:
 * silently answering `false` on both devices would hand them the SAME role, i.e.
 * manufacture the very collision this change exists to remove.)
 */
internal fun ratchetRoleOrderBit(mine: ByteArray, peer: ByteArray): Boolean? {
    val hm = sha256(mine)
    val hp = sha256(peer)
    try {
        for (i in hm.indices) {
            val d = (hm[i].toInt() and 0xFF) - (hp[i].toInt() and 0xFF)
            if (d != 0) return d < 0
        }
        return null
    } finally {
        // Not reversible, but they are one-way images of pairing material and the
        // callers hand us the real thing — leave nothing behind, same discipline as
        // every other derived buffer in this file.
        hm.secureWipe(); hp.secureWipe()
    }
}

/**
 * The v2 role — `parity(HKDF(sharedSecret, "run-dr-role-v1", 1)) XOR
 * mineSortsFirst`. Returns true if THIS device is Bob.
 *
 * Both devices derive the SAME parity bit from the SAME pairing secret, so the
 * parity alone would give both of them the same role; [mineSortsFirst] is what
 * breaks the tie, and it is the one input that is genuinely opposite on the two
 * devices. The parity is not security — it exists so the role is not a pure,
 * publicly-computable function of the two halves.
 *
 * The role is decided once, at the birth of the state ([RatchetBootstrapV3]),
 * and is never moved afterwards. It is not unchoosable — a modified client can
 * regenerate its own half and grind the bit in ~2 tries (known limitation).
 */
internal fun ratchetSelfIsBobFromRoleOrder(sharedSecret: ByteArray, mineSortsFirst: Boolean): Boolean {
    val out = hkdfSha256(ikm = sharedSecret, salt = ByteArray(32), info = INFO_ROLE, length = 1)
    val parityIsOne = (out[0].toInt() and 1) == 1
    out.secureWipe()
    return parityIsOne xor mineSortsFirst
}

/** Raised when a message cannot be decrypted (bad key, tampered, or beyond the skip bound). */
internal class RatchetException(message: String) : Exception(message)

/**
 * An AGGREGATE ceiling on the ratchet work ONE
 * drain may spend on blobs that never authenticate.
 *
 * WHY THIS SHAPE, AND NOT "CHECK THE TAG FIRST". [DoubleRatchet.decrypt] cannot
 * verify the AEAD tag before deriving a key — in the Signal design the message key
 * is what the skip loop and the DH step PRODUCE, so the derivation is unavoidably
 * paid before the rejection. [DoubleRatchet.MAX_SKIP] bounds ONE decrypt (up to
 * 2 x 256 chain-key derivations = 1024 HMAC, plus 2 ECDH + 1 keygen when the
 * header carries a new ratchet key); nothing bounded the SUM across a drain, while
 * `RatchetManager.decryptBatch` rolls the state back after every failure — so each
 * of up to `MessageManager.MAX_BLOBS_PER_POLL` forged 72-byte blobs repeated the
 * full price. This is the same shape of aggregate guard as
 * `MessageManager.MINT_TOTAL_POW_BUDGET_MS` for the PoW path.
 *
 * WHY CHARGES ARE REFUNDED ON SUCCESS — and why that is not a loophole. The budget
 * has to be INVISIBLE to honest traffic: a week-long backlog is hundreds of real
 * messages that all authenticate, and a drain contains at most one receiving DH
 * step. So [beginAttempt]/[refundAttempt] make the ceiling apply to
 * WASTED work only — a decrypt that produced a verified plaintext hands its charges
 * back. Nothing is given away by that: work that ends in a valid GCM tag required
 * the genuine message keys, i.e. it is work an attacker cannot ask for. What stays
 * charged is exactly the work that ended in a rejection.
 *
 * Not thread-safe, and deliberately so — it is constructed per drain and used under
 * the [RatchetManager] lock that already serializes the drain.
 */
internal class RatchetWorkBudget(
    private val maxDhSteps: Int = MAX_FAILED_DH_STEPS,
    private val maxChainDerivations: Int = MAX_FAILED_CHAIN_DERIVATIONS,
) {
    companion object {
        /**
         * A real drain contains AT MOST ONE receiving DH step, and that is a
         * structural property, not an estimate: the peer's ratchet key only changes
         * when the peer RECEIVES from us, and our own key only changes when we
         * decrypt a new peer key — so while we are not draining, the peer can ratchet
         * exactly once. 8 leaves a wide margin for re-pairing / recovery oddities.
         */
        const val MAX_FAILED_DH_STEPS = 8

        /**
         * 2048 wasted chain-key derivations = 4096 HMAC-SHA256, i.e. single-digit
         * milliseconds even on the slowest supported handset, against the ~2.1 M HMAC
         * a full `MAX_BLOBS_PER_POLL` junk drain used to cost. Sized as 8 x MAX_SKIP:
         * enough that a rejected blob at the per-decrypt ceiling is still processed
         * several times over before the drain stops paying.
         */
        const val MAX_FAILED_CHAIN_DERIVATIONS = 8 * DoubleRatchet.MAX_SKIP
    }

    private var dhSteps = 0
    private var chainDerivations = 0
    // Retrieve-ack: how many charges this budget REFUSED. A blob refused by the
    // budget (not by the AEAD) was not really processed — the caller leaves it for
    // the next drain instead of acking it (RatchetManager.decryptBatch).
    private var refused = 0

    /** Retrieve-ack: refusals so far (monotonic). */
    fun refusals(): Int = refused
    private var attemptDhSteps = 0
    private var attemptChainDerivations = 0

    /** Mark the start of one decrypt attempt, so [refundAttempt] can undo its charges. */
    fun beginAttempt() {
        attemptDhSteps = dhSteps
        attemptChainDerivations = chainDerivations
    }

    /** The attempt authenticated: give its charges back (see the class note). */
    fun refundAttempt() {
        dhSteps = attemptDhSteps
        chainDerivations = attemptChainDerivations
    }

    /**
     * Charge one DH ratchet step (2 ECDH + 1 keypair generation).
     *
     * Refuses BEFORE incrementing, so the counters never run past their ceiling: an
     * exhausted budget must make every further blob cost nothing, not keep tallying.
     */
    fun chargeDhStep() {
        if (dhSteps >= maxDhSteps) {
            refused += 1
            throw RatchetException("ratchet work budget: $maxDhSteps failed DH steps in one drain")
        }
        dhSteps += 1
    }

    /** Charge [count] chain-key derivations (2 HMAC-SHA256 each). Same refuse-first rule. */
    fun chargeChainDerivations(count: Int) {
        if (count <= 0) return
        if (chainDerivations + count > maxChainDerivations) {
            refused += 1
            throw RatchetException("ratchet work budget: $maxChainDerivations failed chain derivations in one drain")
        }
        chainDerivations += count
    }

    /** Diagnostics only (logging / tests): what this drain has spent on rejected blobs. */
    fun spentDhSteps(): Int = dhSteps
    fun spentChainDerivations(): Int = chainDerivations
}

internal class DoubleRatchet private constructor(
    private var rootKey: ByteArray,
    private var dhSelfPriv: ByteArray,
    private var dhSelfPub: ByteArray,
    private var dhRemotePub: ByteArray?,
    private var sendChain: ByteArray?,
    private var recvChain: ByteArray?,
    private var sendN: Int,
    private var recvN: Int,
    private var prevSendN: Int,
    // Skipped message keys: (remoteRatchetPubHex, n) -> messageKey + creation
    // stamp, for out-of-order delivery. The stamp exists
    // because these are the ONE place the ratchet keeps a key capable of opening a
    // message it has already ratcheted past — a hostile relay picks which ones by
    // choosing what to withhold — so they age out (see [SKIPPED_KEY_TTL_MS]).
    private val skipped: MutableMap<SkippedKeyId, SkippedKey>,
    // Count of RECEIVING DH ratchet steps (serialized). Read by the RAT2 birth and
    // opening-key freshness checks and reported per decrypted wire as the chain
    // ordinal ([receivingStepCount]).
    private var dhRecvSteps: Int = 0,
    // Injectable wall clock, ONLY for skipped-key stamping + age-out. Production
    // never passes anything but the real clock; the seam exists so a 24 h TTL can be
    // driven in a unit test without real waits (same shape/rationale as
    // ReferralManager.clockMs / MessageManager.relayLostClockMs). RatchetManager
    // forwards its own [RatchetManager.clockMs] here on every load/init.
    private val nowMs: () -> Long = { currentTimeMillis() },
) {
    private data class SkippedKeyId(val dhPubHex: String, val n: Int)

    /**
     * A cached skipped message key plus the wall-clock ms it was DERIVED at.
     * The stamp is what makes the cache expirable; it is persisted alongside the key
     * (SER_VERSION 3) so the window survives a lock/relaunch, and entries restored
     * from a pre-v3 blob are stamped at LOAD time (see [deserialize]) — tolerant, so
     * an existing vault keeps working and simply starts its window now.
     */
    private class SkippedKey(val mk: ByteArray, val createdAtMs: Long, val contentReady: Boolean = false)

    /**
     * The RAT2 fields; null for a RAT1 / v3 state. See [SER_VERSION_RAT2] for how they
     * are stored and the RAT2 section of this class for how they move.
     */
    private class KemState(
        /** How this RAT2 state was born. Set once, never changed (see [Rat2Birth]). */
        val birth: Rat2Birth,
        /** This side's current ML-KEM private key, seed form (64 bytes). Secret. */
        var ownSeed: ByteArray,
        /** Its encapsulation key, sent in every header of this side. */
        var ownPk: ByteArray,
        /** The peer's current encapsulation key: the one that came with [dhRemotePub]. */
        var peerPk: ByteArray?,
        /** A send half has encapsulated to [peerPk], so a chain that brings the peer's NEXT key is vouched for. */
        var peerPkEncapsulated: Boolean,
        /** The kemCt of the current sending chain, repeated in each of its messages. */
        var pendingCt: ByteArray?,
        /** SHA-256 of the first peer kemPk (QR code, or the key from an introduction's accept body). */
        var expectedPeerHash: ByteArray?,
        /**
         * The dhPub of the latest peer chain made without a KEM step: Bob's pre-chain (at
         * Alice, from birth), Alice's bootstrap chain (at Bob, from his first receive), or the
         * peer's RAT1 chain of an upgraded contact. Null exactly while [dhRemotePub] is null.
         * Headers of this chain carry no kemCt; see the no-kemCt rule in the RAT2 section.
         */
        var noKemChainPub: ByteArray?,
        /** The stored hello wire bytes of an upgraded contact (opaque here). */
        var helloWire: ByteArray?,
        var selfMixed: Boolean,
        var peerMixed: Boolean,
        var sendReady: Boolean,
        var recvReady: Boolean,
        /** Upgraded, and no peer kemPk is known yet (no RAT2 message of the peer has opened). */
        var unmarked: Boolean,
        var pendingKeyMessage: Boolean,
    )

    private var kem: KemState? = null

    /** Unwinds a RAT2 decrypt on its working copy with the refusal to report. */
    private class Rat2Abort(val reason: Rat2Refusal) : Exception(reason.name)

    /**
     * Set by [deserialize] when the load-time age-out (or the legacy-cap trim)
     * actually dropped entries, so [RatchetManager] can re-persist the pruned state
     * and take those keys OFF DISK instead of only out of RAM. Transient — never
     * serialized, never part of the wire.
     */
    private var droppedSkippedAtLoad = false

    /** See [droppedSkippedAtLoad]: true iff this load dropped expired/over-cap keys. */
    fun droppedExpiredSkippedOnLoad(): Boolean = droppedSkippedAtLoad

    /**
     * Optional per-DRAIN work meter (see
     * [RatchetWorkBudget]). Null — the default, and what every single-message path
     * uses — means "no aggregate ceiling", which is exactly the original behaviour
     * and is safe there because [MAX_SKIP] already bounds ONE decrypt.
     *
     * It is a settable field rather than a constructor argument on purpose:
     * [RatchetManager.decryptBatch] decrypts on working copies, and the ceiling must
     * survive those re-creations — a constructor parameter would have to be threaded
     * through [deserialize] and every init for one caller. NEVER serialized: it is a
     * property of the drain, not of the ratchet.
     */
    internal var workBudget: RatchetWorkBudget? = null

    /**
     * Zero the transient SECRET key material this
     * ratchet holds — used on a DISCARD path (e.g. a rolled-back poisoned state
     * in RatchetManager.decryptBatch). After this the object MUST NOT be used
     * again. Public halves (dhSelfPub/dhRemotePub/header pub) are not secret and
     * are left. Overwrites in place so the bytes leave RAM without waiting for GC.
     */
    fun wipe() {
        rootKey.secureWipe()
        dhSelfPriv.secureWipe()
        sendChain?.secureWipe()
        recvChain?.secureWipe()
        skipped.values.forEach { it.mk.secureWipe() }
        skipped.clear()
        kem?.ownSeed?.secureWipe()
    }

    companion object {
        // Defence-in-depth bounds. A hostile/buggy peer claiming a huge N must not
        // make us grind unbounded HMACs or hold unbounded keys in memory.
        const val MAX_SKIP = 256              // most messages skippable within one chain per decrypt
        // Lowered 1024 -> 128. Every cached entry is a key
        // that reopens a message the chain has already ratcheted past, and a hostile
        // relay chooses which ones exist by choosing what to withhold, so the worst
        // case AT REST must be small. 128 still covers any realistic Tor reordering
        // burst (MAX_SKIP, the per-decrypt bound, is deliberately unchanged at 256).
        const val MAX_SKIPPED_STORE = 128     // most cached skipped keys before least-needed are evicted
        // …but a blob written by a PREVIOUS build may legitimately carry up to the old
        // bound. Read up to this many (then trim to MAX_SKIPPED_STORE and re-persist on
        // the next write) — rejecting them instead would fail deserialize on a real
        // vault, which RatchetManager turns into a full ratchet re-init.
        const val MAX_SKIPPED_STORE_LEGACY = 1024
        /**
         * How long a skipped (out-of-order) message key may live. Evaluated on
         * every load and on every decrypt; expired keys are zeroed and dropped, so a
         * blob the relay withheld past the window is simply undecryptable — exactly
         * what forward secrecy is supposed to mean. 24 h is deliberately generous
         * against Tor reordering and an offline peer (minutes would cover real
         * delivery); the point is that "forever" becomes "bounded".
         */
        const val SKIPPED_KEY_TTL_MS = 24L * 60L * 60L * 1000L
        const val SER_VERSION: Byte = 3       // persisted-state format version (2 adds dhRecvSteps, 3 adds skipped-key stamps)

        /**
         * The format of a state that carries the RAT2 fields. Written ONLY for such a state;
         * a state without them is still written as [SER_VERSION] byte for byte. Layout:
         * the v3 layout with one content-ready byte (0 or 1) after each skipped entry's
         * stamp, then after dhRecvSteps:
         *   kemFlags(2, big-endian) ‖ birth(1) ‖ ownSeed(64) ‖ ownPk(1184) ‖ [peerPk(1184)] ‖
         *   [pendingCt(1088)] ‖ [expectedPeerHash(32)] ‖ [noKemChainPub(32)] ‖ [helloLen(4) ‖ hello]
         */
        const val SER_VERSION_RAT2: Byte = 4

        /**
         * The large-gap budget of an upgraded, not yet marked state (build spec 13.4, rule 4):
         * the most keys one RAT2 message may skip, across pn and n together.
         */
        const val LARGE_GAP_BUDGET = 65_536

        /** The largest stored hello (the relay's blob limit). */
        const val MAX_HELLO_BYTES = 65_536

        private const val KF_PEER_PK = 0x001
        private const val KF_PENDING_CT = 0x002
        private const val KF_EXPECTED_HASH = 0x004
        private const val KF_HELLO = 0x008
        private const val KF_SELF_MIXED = 0x010
        private const val KF_PEER_MIXED = 0x020
        private const val KF_SEND_READY = 0x040
        private const val KF_RECV_READY = 0x080
        private const val KF_UNMARKED = 0x100
        private const val KF_PENDING_KEY_MESSAGE = 0x200
        private const val KF_PEER_PK_ENCAPSULATED = 0x400
        private const val KF_NO_KEM_CHAIN = 0x800
        private const val KF_KNOWN = 0xFFF

        // The serialized flags byte: which optional 32-byte fields follow the
        // three fixed keys. Every other bit is rejected on read.
        private const val FLAG_HAS_REMOTE = 0x1
        private const val FLAG_HAS_SEND_CHAIN = 0x2
        private const val FLAG_HAS_RECV_CHAIN = 0x4
        private const val KNOWN_FLAGS = FLAG_HAS_REMOTE or FLAG_HAS_SEND_CHAIN or FLAG_HAS_RECV_CHAIN
        // One skipped-key entry: 32 (pub) + 4 (n) + 32 (mk), plus the 8-byte
        // creation stamp from SER_VERSION 3 onward.
        private const val SKIPPED_ENTRY_BYTES_V1V2 = 32 + 4 + 32
        private const val SKIPPED_ENTRY_STAMP_BYTES = 8

        /**
         * Restore a ratchet persisted by [serialize]. Throws IllegalArgumentException on a
         * malformed/old blob; every secret copied out of [bytes] before the failure is wiped.
         * [secretsSeen] is for tests only: it receives every secret array the parse copies, so
         * a test can check they were wiped after a failure. Production passes nothing.
         */
        fun deserialize(
            bytes: ByteArray,
            nowMs: () -> Long = { currentTimeMillis() },
            secretsSeen: MutableList<ByteArray>? = null,
        ): DoubleRatchet {
            val secrets = secretsSeen ?: ArrayList()
            try {
                return deserializeTracking(bytes, nowMs, secrets)
            } catch (e: Exception) {
                for (s in secrets) s.secureWipe()
                throw e
            }
        }

        /** [deserialize]'s body; adds every secret it copies to [secrets] so a failure can wipe them. */
        private fun deserializeTracking(
            bytes: ByteArray, nowMs: () -> Long, secrets: MutableList<ByteArray>,
        ): DoubleRatchet {
            // Accept v1 (no dhRecvSteps) AND v2 (with it) so the
            // SER_VERSION bump doesn't force every existing ratchet to re-bootstrap.
            // v3 additionally stamps each skipped key; v1/v2
            // entries carry no stamp and are stamped at LOAD time below, so an existing
            // vault reads back unchanged and simply starts its age-out window now.
            // v4 is a state with the RAT2 fields (SER_VERSION_RAT2).
            val ver = if (bytes.isNotEmpty()) bytes[0].toInt() else -1
            require(bytes.size >= 2 && ver >= 1 && ver <= SER_VERSION_RAT2.toInt()) { "bad ratchet blob version" }
            val flags = bytes[1].toInt() and 0xFF
            // Reject UNKNOWN flag bits — only 0x1/0x2/0x4 are defined — so a
            // malformed or forward-versioned record fails loudly instead of being
            // silently reinterpreted.
            require(flags and KNOWN_FLAGS.inv() == 0) { "unknown ratchet flags: $flags" }
            var o = 2
            // Bounds-check EVERY read: a corrupt/truncated vault record must fail
            // as a clean IllegalArgumentException (caught + re-inited by
            // RatchetManager) rather than an IndexOutOfBounds — the latter is an
            // uncaught Kotlin exception that SIGABRTs iOS. Also reject negative
            // counters and trailing garbage so a malformed record can't yield
            // nonsensical-but-accepted state.
            fun need(n: Int) = require(n >= 0 && o + n <= bytes.size) {
                "ratchet blob truncated (need $n at $o of ${bytes.size})"
            }
            fun take(n: Int): ByteArray { need(n); val r = bytes.copyOfRange(o, o + n); o += n; return r }
            fun takeSecret(n: Int): ByteArray = take(n).also { secrets.add(it) }
            fun int(): Int { need(4); val v = readIntBE(bytes, o); o += 4; return v }
            fun long(): Long { need(8); val v = readLongBE(bytes, o); o += 8; return v }
            val root = takeSecret(32); val selfPriv = takeSecret(32); val selfPub = take(32)
            val remote = if (flags and FLAG_HAS_REMOTE != 0) take(32) else null
            val sendCk = if (flags and FLAG_HAS_SEND_CHAIN != 0) takeSecret(32) else null
            val recvCk = if (flags and FLAG_HAS_RECV_CHAIN != 0) takeSecret(32) else null
            val sN = int(); val rN = int(); val pN = int()
            require(sN >= 0 && rN >= 0 && pN >= 0) { "negative ratchet counter" }
            val skCount = int()
            // Read bound = the LEGACY cap (a blob written by an older build may hold
            // up to 1024); the CURRENT cap is enforced right after, by trimming.
            require(skCount in 0..MAX_SKIPPED_STORE_LEGACY) { "skipped count out of range" }
            // 32 (pub) + 4 (n) + 32 (mk) [+ 8 (createdAt), v3 onward] per entry.
            val skEntryBytes = when {
                ver >= 4 -> SKIPPED_ENTRY_BYTES_V1V2 + SKIPPED_ENTRY_STAMP_BYTES + 1
                ver == 3 -> SKIPPED_ENTRY_BYTES_V1V2 + SKIPPED_ENTRY_STAMP_BYTES
                else -> SKIPPED_ENTRY_BYTES_V1V2
            }
            need(skCount * skEntryBytes)   // all must fit
            val loadedAt = nowMs()
            val sk = mutableMapOf<SkippedKeyId, SkippedKey>()
            repeat(skCount) {
                val pub = take(32); val n = int(); val mk = takeSecret(32)
                // v1/v2 entries predate the stamp: give them "now", so they age out from
                // this load rather than being dropped (or kept forever) on upgrade.
                val createdAt = if (ver >= 3) long() else loadedAt
                // v4: whether the chain the key belongs to was content-ready.
                val ready = if (ver >= 4) {
                    need(1)
                    val b = bytes[o].toInt(); o += 1
                    require(b == 0 || b == 1) { "bad skipped-key ready byte" }
                    b == 1
                } else false
                require(n >= 0) { "negative skipped-key index" }
                sk[SkippedKeyId(bytesToHex(pub), n)] = SkippedKey(mk, createdAt, ready)
            }
            // v2 appends the receiving-DH-step counter. A v1 blob
            // predates it — default to 2 (an already-persisted ratchet was an
            // established, past-bootstrap conversation), so existing pairings keep
            // arming semantics rather than being treated as mid-bootstrap.
            val dhRecvSteps = if (ver >= 2) int().also { require(it >= 0) { "negative dhRecvSteps" } } else 2

            // v4: the RAT2 block. Every field and every combination is checked; a state this
            // code writes always passes (each rule below holds by construction).
            val kemState = if (ver >= 4) {
                need(3)
                val kf = ((bytes[o].toInt() and 0xFF) shl 8) or (bytes[o + 1].toInt() and 0xFF); o += 2
                require(kf and KF_KNOWN.inv() == 0) { "unknown RAT2 flags: $kf" }
                val birth = Rat2Birth.fromCode(bytes[o]) ?: throw IllegalArgumentException("unknown RAT2 birth"); o += 1
                fun has(bit: Int) = kf and bit != 0
                val ownSeed = takeSecret(ML_KEM_768_SEED_BYTES)
                val ownPk = take(ML_KEM_768_ENCAPSULATION_KEY_BYTES)
                require(mlKem768EncapsulationKeyCheck(ownPk)) { "own kemPk fails the modulus check" }
                // The stored key must be the seed's key. A platform that cannot answer (null)
                // proves nothing either way, so the load goes on: an unreadable state would be
                // counted toward "proven corrupt" by RatchetManager and lose the contact, while
                // a broken platform shows up as refusals of the next operation instead.
                mlKem768EncapsulationKeyFromSeed(ownSeed)?.let { derived ->
                    require(derived.contentEquals(ownPk)) { "own kemPk does not match its seed" }
                }
                val peerPk = if (has(KF_PEER_PK)) take(ML_KEM_768_ENCAPSULATION_KEY_BYTES) else null
                require(peerPk == null || mlKem768EncapsulationKeyCheck(peerPk)) { "peer kemPk fails the modulus check" }
                val pendingCt = if (has(KF_PENDING_CT)) take(ML_KEM_768_CIPHERTEXT_BYTES) else null
                val expected = if (has(KF_EXPECTED_HASH)) take(32) else null
                val noKemChain = if (has(KF_NO_KEM_CHAIN)) take(32) else null
                val hello = if (has(KF_HELLO)) {
                    val len = int()
                    require(len in 1..MAX_HELLO_BYTES) { "hello length out of range: $len" }
                    take(len)
                } else null
                val self = has(KF_SELF_MIXED); val peer = has(KF_PEER_MIXED)
                val sendReady = has(KF_SEND_READY); val recvReady = has(KF_RECV_READY)
                val unmarked = has(KF_UNMARKED)
                val pendingKey = has(KF_PENDING_KEY_MESSAGE); val encapsulated = has(KF_PEER_PK_ENCAPSULATED)
                if (birth == Rat2Birth.UPGRADE) {
                    require(expected == null) { "an upgraded state has no expected peer key" }
                    require(unmarked == (peerPk == null)) { "unmarked flag disagrees with the peer kemPk" }
                    require(!unmarked || (!self && !peer)) { "an unmarked state has mixed" }
                } else {
                    require(sendCk != null) { "a paired RAT2 state without a sending chain" }
                    require(!unmarked && hello == null) { "upgrade fields on a paired state" }
                    require((peerPk == null) != (expected == null)) { "exactly one of peer kemPk and its expected hash" }
                }
                require((noKemChain == null) == (remote == null)) { "no-KEM chain key and remote key disagree" }
                require(sendReady == (self && peer)) { "send-ready flag disagrees with the mixes" }
                require(!recvReady || (recvCk != null && self && peer)) { "receive-ready without a chain or both mixes" }
                require(self == (pendingCt != null)) { "own encapsulation flag disagrees with the kemCt" }
                require(pendingCt == null || sendCk != null) { "a kemCt without a sending chain" }
                require(!pendingKey || sendCk != null) { "a key message owed without a sending chain" }
                require(!peer || peerPk != null) { "peer encapsulation mixed without a peer kemPk" }
                require(!encapsulated || (peerPk != null && self)) { "encapsulation flag without a peer kemPk" }
                KemState(
                    birth = birth, ownSeed = ownSeed, ownPk = ownPk, peerPk = peerPk, peerPkEncapsulated = encapsulated,
                    pendingCt = pendingCt, expectedPeerHash = expected, noKemChainPub = noKemChain, helloWire = hello,
                    selfMixed = self, peerMixed = peer, sendReady = sendReady, recvReady = recvReady,
                    unmarked = unmarked, pendingKeyMessage = pendingKey,
                )
            } else null
            require(o == bytes.size) { "trailing bytes in ratchet blob (${bytes.size - o} extra)" }
            return DoubleRatchet(
                root, selfPriv, selfPub, remote, sendCk, recvCk, sN, rN, pN, sk, dhRecvSteps, nowMs,
            ).also {
                it.kem = kemState
                // The age-out is evaluated on EVERY load (this is the only place
                // persisted state enters the process, so it costs no extra I/O), and an
                // over-cap legacy store is trimmed to the current bound here. Both zero
                // the keys they drop. Neither can fail a load: a dropped skipped key
                // only makes one withheld message undecryptable — never a brick.
                val before = it.skipped.size
                it.pruneExpiredSkipped()
                it.enforceSkippedCap()
                it.droppedSkippedAtLoad = it.skipped.size != before
            }
        }

        private val INFO_ROOT = "run-dr-root-v1".encodeToByteArray()
        private val INFO_MSG = "run-dr-msg-v1".encodeToByteArray()
        private val ZERO_SALT = ByteArray(32)
        private val BASEPOINT = ByteArray(32).also { it[0] = 9 }   // X25519 generator u=9

        /**
         * The v3 initiator ("Alice") state — docs/ratchet-bootstrap-plan.md §3.2. Built ONLY by
         * [RatchetBootstrapV3.bootstrap], which derives the inputs from a one-time pairing DH.
         *
         * `{root = rk1, self = a1, remote = rB_pub, sendChain = CKs, recvChain = CK_pre}` after
         * `(rk1, CKs) = KDF_RK(rk0, X25519(a1, rB_pub))`. Unlike the legacy state Alice also
         * holds a RECEIVING chain from birth (Bob's pre-chain), so Bob can send at once and
         * his first messages land here with no DH step.
         *
         * Ownership: [preChain] becomes the receiving chain (not copied, not wiped here);
         * [rootKey0] stays the CALLER's to wipe; [bobPub] is public and copied.
         */
        internal fun initV3AsAlice(
            rootKey0: ByteArray, bobPub: ByteArray, preChain: ByteArray,
            nowMs: () -> Long = { currentTimeMillis() },
        ): DoubleRatchet {
            require(rootKey0.size == 32 && bobPub.size == 32 && preChain.size == 32) { "v3 init keys must be 32 bytes" }
            val self = x25519GenerateKeypair()
            val (rk1, ck) = try {
                kdfRk(rootKey0, x25519EcdhChecked(self.privateKey, bobPub))
            } catch (e: Exception) {
                self.privateKey.secureWipe()
                throw e
            }
            return DoubleRatchet(
                rootKey = rk1, dhSelfPriv = self.privateKey, dhSelfPub = self.publicKey,
                dhRemotePub = bobPub.copyOf(), sendChain = ck, recvChain = preChain,
                sendN = 0, recvN = 0, prevSendN = 0, skipped = mutableMapOf(), nowMs = nowMs,
            )
        }

        /**
         * The v3 responder ("Bob") state — docs/ratchet-bootstrap-plan.md §3.2:
         * `{root = rk0, self = rB_seed/rB_pub, remote = null, sendChain = CK_pre, recvChain = null}`.
         * Bob can send at once on the pre-chain (headers `(rB_pub, pn = 0, n)`); his first
         * receive is an ordinary [dhRatchet] that overwrites (and wipes) rk0, rB_seed and the
         * pre-chain key.
         *
         * Ownership: all three secrets become fields of the state (not copied, not wiped here).
         */
        internal fun initV3AsBob(
            rootKey0: ByteArray, bobPriv: ByteArray, bobPub: ByteArray, preChain: ByteArray,
            nowMs: () -> Long = { currentTimeMillis() },
        ): DoubleRatchet {
            require(rootKey0.size == 32 && bobPriv.size == 32 && bobPub.size == 32 && preChain.size == 32) {
                "v3 init keys must be 32 bytes"
            }
            return DoubleRatchet(
                rootKey = rootKey0, dhSelfPriv = bobPriv, dhSelfPub = bobPub, dhRemotePub = null,
                sendChain = preChain, recvChain = null, sendN = 0, recvN = 0, prevSendN = 0,
                skipped = mutableMapOf(), nowMs = nowMs,
            )
        }

        // KDF_RK: HKDF(salt=rootKey, ikm=dhOut) -> new 32-byte root key + 32-byte chain key.
        // `internal` (not private) purely so DoubleRatchetTest can assert the dhOut wipe
        // below directly — still module-scoped, not public API.
        internal fun kdfRk(rootKey: ByteArray, dhOut: ByteArray): Pair<ByteArray, ByteArray> {
            try {
                val out = hkdfSha256(ikm = dhOut, salt = rootKey, info = INFO_ROOT, length = 64)
                val newRoot = out.copyOfRange(0, 32)
                val chain = out.copyOfRange(32, 64)
                out.secureWipe()
                return newRoot to chain
            } finally {
                // Zero the raw X25519 ECDH shared output.
                // Every caller passes a FRESH transient — x25519EcdhChecked(...) computed
                // inline at the call site (the v3 init + both DH steps of a ratchet) — that is
                // retained nowhere else, so wiping the consumed ikm here removes the last
                // live copy of the DH secret from RAM without disturbing any alias. In
                // `finally` so it runs even if hkdfSha256 throws; strictly AFTER the HKDF
                // read, so the derivation is unaffected. (rootKey, the salt, is NOT wiped
                // here — every caller reuses/rewrites it right after and owns its teardown.)
                dhOut.secureWipe()
            }
        }

        // KDF_CK: ratchet a chain key, yielding the next chain key + this message key.
        private fun kdfCk(chainKey: ByteArray): Pair<ByteArray, ByteArray> {
            val mk = hmacSha256(chainKey, byteArrayOf(0x01))
            val nextCk = hmacSha256(chainKey, byteArrayOf(0x02))
            return nextCk to mk
        }

    }

    /** Cache message keys for indices [recvN, until) in the current receiving chain. */
    private fun skipMessageKeys(until: Int) {
        val ck = recvChain ?: return
        if (until - recvN > MAX_SKIP) throw RatchetException("skip $recvN→$until exceeds MAX_SKIP")
        val remote = dhRemotePub ?: return
        // Charge the whole burst BEFORE deriving any of it, so a drain whose
        // budget is already spent costs nothing further. The MAX_SKIP check above
        // bounds the charge, so it cannot overflow.
        workBudget?.chargeChainDerivations(until - recvN)
        val remoteHex = bytesToHex(remote)
        val stamp = nowMs()   // one clock read for the whole burst
        var cur = ck
        while (recvN < until) {
            val (nextCk, mk) = kdfCk(cur)
            cur.secureWipe()
            cur = nextCk
            // Bound the cache before inserting (see [enforceSkippedCap] for the
            // least-likely-needed order). Keys are one-shot and wiped on eviction.
            if (skipped.size >= MAX_SKIPPED_STORE) enforceSkippedCap(MAX_SKIPPED_STORE - 1)
            skipped[SkippedKeyId(remoteHex, recvN)] = SkippedKey(mk, stamp, kem?.recvReady ?: false)
            recvN += 1
        }
        recvChain = cur
    }

    /**
     * Drop (and ZERO) every skipped key older than [SKIPPED_KEY_TTL_MS].
     * A stamp in the FUTURE (the user's clock stepped backwards) is never treated as
     * expired — the age-out is a hygiene bound, so it must fail toward keeping a key
     * the peer may still legitimately deliver rather than toward silent message loss.
     */
    private fun pruneExpiredSkipped() {
        if (skipped.isEmpty()) return
        val now = nowMs()
        val stale = skipped.entries
            .filter { now - it.value.createdAtMs >= SKIPPED_KEY_TTL_MS }
            .map { it.key }
        for (id in stale) skipped.remove(id)?.mk?.secureWipe()
    }

    /**
     * Evict (and ZERO) skipped keys until at most [target] remain. Prefers a key from
     * a PRIOR DH chain (dhPubHex != the current remote) — those follow a completed
     * ratchet step and are least likely to still arrive — and within that the lowest
     * message number. Better than insertion-order FIFO, which could drop a still-needed
     * current-chain key ahead of a stale prior-chain one.
     */
    private fun enforceSkippedCap(target: Int = MAX_SKIPPED_STORE) {
        if (skipped.size <= target) return
        val remoteHex = dhRemotePub?.let { bytesToHex(it) }
        while (skipped.size > target) {
            val victim = skipped.keys.minWithOrNull(
                compareBy({ it.dhPubHex == remoteHex }, { it.n })
            ) ?: return
            skipped.remove(victim)?.mk?.secureWipe()
        }
    }

    /** How many skipped message keys are cached (no key material leaves). */
    internal fun skippedKeyCount(): Int = skipped.size

    /** How many RECEIVING DH steps this ratchet has taken — a monotonic ordinal of
     *  the peer's sending chains as we first received them (serialized since v2). */
    internal fun receivingStepCount(): Int = dhRecvSteps

    /** Would [header] open an already-cached skipped key (an out-of-order /
     *  withheld message) rather than the current in-order path? */
    internal fun hasSkippedKeyFor(header: RatchetHeader): Boolean =
        skipped.containsKey(SkippedKeyId(bytesToHex(header.dhPub), header.n))

    /** Why [wouldDamageSkippedKeys] wants a wire deferred. */
    internal enum class SkipDamage {
        /** Fine to decrypt. */
        NONE,
        /** A skip AHEAD in the current chain past MAX_SKIP / the skipped-key cap:
         *  the positions it would cache or evict are messages not yet received. */
        BACKLOG,
        /** A receiving DH step that would flush cached keys of an OLDER chain. */
        OLD_CHAIN,
    }

    /**
     * READ-ONLY prediction of whether decrypting a message with
     * [header] would DESTROY or REFUSE something the receive path still needs —
     * used to DEFER a ratchet-sealed control blob drained by the background control
     * sweep ahead of an undrained text backlog on the same chain. [SkipDamage.BACKLOG]
     * when the decrypt would be refused for skipping more than [MAX_SKIP] or would
     * push the skipped-key cache past [MAX_SKIPPED_STORE] (evicting the oldest cached
     * keys); [SkipDamage.OLD_CHAIN] when it would perform a receiving DH step while
     * skipped keys from a chain OLDER than the current remote one exist ([dhRatchet]
     * flushes those). NONE for a header that opens an existing skipped key, and for a
     * header [decrypt] would reject outright anyway (out-of-range `n` on a new key):
     * deferring a blob that can never decrypt would only park junk. Mutates nothing.
     */
    internal fun wouldDamageSkippedKeys(header: RatchetHeader): SkipDamage {
        if (hasSkippedKeyFor(header)) return SkipDamage.NONE
        val remote = dhRemotePub
        if (remote != null && header.dhPub.contentEquals(remote)) {
            if (recvChain == null) return SkipDamage.NONE
            val add = header.n - recvN
            if (add > MAX_SKIP) return SkipDamage.BACKLOG
            return if (add > 0 && skipped.size + add > MAX_SKIPPED_STORE) SkipDamage.BACKLOG else SkipDamage.NONE
        }
        // A NEW remote ratchet key → pn-skip in the current chain, then a DH step.
        if (header.n < 0 || header.n > MAX_SKIP) return SkipDamage.NONE
        val addOld = if (remote != null && recvChain != null) maxOf(0, header.pn - recvN) else 0
        if (addOld > MAX_SKIP) return SkipDamage.BACKLOG
        val remoteHex = remote?.let { bytesToHex(it) }
        val incomingHex = bytesToHex(header.dhPub)
        if (skipped.keys.any { it.dhPubHex != remoteHex && it.dhPubHex != incomingHex }) return SkipDamage.OLD_CHAIN
        return if (skipped.size + addOld + header.n > MAX_SKIPPED_STORE) SkipDamage.BACKLOG else SkipDamage.NONE
    }

    /**
     * The RAT2 form of [hasSkippedKeyFor]. Skipped keys are keyed by (dhPub, n) in both
     * forms, so the RAT2 header's kemPk / kemCt play no part. Read only.
     */
    internal fun hasSkippedKeyForRat2(header: Rat2Header): Boolean =
        hasSkippedKeyFor(RatchetHeader(header.dhPub, header.pn, header.n))

    /**
     * The RAT2 form of [wouldDamageSkippedKeys], for the control-inbox deferral. What a
     * RAT2 decrypt does to the skipped-key cache depends only on (dhPub, pn, n), exactly as
     * for RAT1: the same skip, the same cache cap, the same flush of chains two steps back.
     * The large-gap path of an unmarked state is not predicted here (it caches only the
     * last [MAX_SKIP] keys and is spent at most once per drain). Read only.
     */
    internal fun wouldDamageSkippedKeysRat2(header: Rat2Header): SkipDamage =
        wouldDamageSkippedKeys(RatchetHeader(header.dhPub, header.pn, header.n))

    // =====================================================================================
    // RAT2: the state machine (build spec 13.1, 13.2, 13.4, 13.9). Wire codec, combiner and
    // result values are in DoubleRatchetRat2.kt. A state becomes RAT2 by a QR pairing (the
    // peer's key hash from its code), an introduction (the peer's key from its accept body)
    // or an upgrade of an existing v3 state; [Rat2Birth] records which, for good.
    //
    // Who sends what:
    //  - Every RAT2 header carries the sender's current kemPk. A chain derived by a RAT2 send
    //    half also carries that half's kemCt, repeated in every message of the chain.
    //  - The no-kemCt rule. A header without a kemCt is accepted only (a) when this side holds
    //    a skipped key for its (dhPub, n) (the AEAD then decides; the header is its AAD),
    //    (b) on the peer's latest chain made without a KEM step while it is the current
    //    receiving chain ([KemState.noKemChainPub]: Bob's pre-chain at Alice, Alice's
    //    bootstrap chain at Bob, the peer's RAT1 chain of an upgraded contact), or (c) as a
    //    new dhPub when this side has no peer dhPub yet (Bob's first receive) or is an
    //    unmarked upgraded state (the peer's chain from before its own upgrade). Every other
    //    header without a kemCt is refused before any crypto, as is a kemCt on a chain made
    //    without a KEM step or on Bob's first receive.
    //  - Receive half (a header with a new dhPub): with a kemCt, decapsulate with the own
    //    current seed and mix DH ‖ K with "run-rat2-step"; without one, the chain was derived
    //    by the peer with the RAT1 combiner and is re-derived with it. Then the send half: a
    //    fresh X25519 key, an encapsulation to the peer's kemPk, "run-rat2-step".
    //  - This side's KEM key is replaced in a send half only when the receive half just
    //    before it decapsulated with it. Until the peer has encapsulated to it, it rides on
    //    the new dhPub. This is what lets Bob's QR-committed key reach Alice when Alice
    //    speaks first (Bob's pre-chain, the only chain that carried it, may never be used).
    //  - A new peer kemPk is believed only (a) the first one, checked against the pairing's
    //    hash, or taken as is by an unmarked upgraded state, or (b) after this side has
    //    encapsulated to the previous one: then the chain that brings it was derived from a
    //    root holding that encapsulation, which only the holder of the previous key can do.
    //  - Content-ready: a chain is content-ready iff, when it was derived, the root had mixed
    //    both this side's encapsulation to the peer (kemSelfMixed) and the peer's to this
    //    side (kemPeerMixed). Both bits only ever go from false to true.
    //  - Key messages: the caller owes one empty KEY message (pendingKeyMessage) when a send
    //    half sets kemSelfMixed for the first time, when an authenticated message arrives
    //    while this side's current sending chain is not content-ready, and when a KEY message
    //    opens on a receiving chain that is not content-ready. The second trigger moves a
    //    pairing in which Bob's pre-chain speaks first and restarts an exchange whose first
    //    key message was lost; the third restarts one whose LAST key message was lost (this
    //    side is ready, the peer still waits and says so with a KEY). All stop once both
    //    sides are on content-ready chains: an answer always goes out on this side's current
    //    sending chain, which the peer has not stepped onto yet, so the peer's receive of it
    //    is a step onto a newer chain, never an in-chain reply to a reply.
    //  - A decrypt runs on a working copy and is adopted only when the AEAD opened, so a
    //    refusal at any point (including after a decapsulation, which never refuses a
    //    well-formed ciphertext) leaves this state exactly as it was.
    // =====================================================================================

    /** True when this state carries the RAT2 fields. */
    fun isRat2(): Boolean = kem != null

    /** The RAT2 flags, or null for a RAT1 / v3 state. */
    fun rat2Status(): Rat2Status? = kem?.let {
        Rat2Status(
            birth = it.birth, unmarked = it.unmarked, kemSelfMixed = it.selfMixed, kemPeerMixed = it.peerMixed,
            sendChainContentReady = it.sendReady, recvChainContentReady = it.recvReady,
            pendingKeyMessage = it.pendingKeyMessage, hasStoredHello = it.helloWire != null,
        )
    }

    /**
     * True for a RAT2 state born by QR pairing or introduction that has neither sent nor
     * received anything yet, on the Alice side (the side that holds the peer's chain key
     * from birth). Such a pairing has no traffic of its own when both codes were scanned in
     * full (no announce is due), so nothing would start the key exchange before the first
     * user message, and that message would be refused for readiness. The caller sends one
     * KEY message then; Alice only, so two fresh sides never open at the same moment
     * (that would still end content-ready, but costs two more messages). Read only.
     */
    fun rat2OpeningKeyDue(): Boolean {
        val k = kem ?: return false
        if (k.birth == Rat2Birth.UPGRADE) return false
        return dhRemotePub != null && sendN == 0 && prevSendN == 0 && recvN == 0 && dhRecvSteps == 0 &&
            skipped.isEmpty() && !k.selfMixed && !k.peerMixed
    }

    /**
     * RAT2 birth of a QR pairing: [RatchetBootstrapV3.bootstrap]'s fresh state plus this
     * side's KEM key (the one whose hash this side's code carried) and [peerKemPkHash], the
     * `h` of the peer's code. The bootstrap-v3 derivation is unchanged: Alice keeps her
     * first chain from the RAT1 combiner, Bob keeps his pre-chain; both first chains carry
     * the own kemPk and no kemCt.
     *
     * On [Rat2BirthResult.Done] the state owns [ownKemSeed] (not copied; do not wipe it).
     * On a refusal nothing changed and the caller still owns it.
     */
    fun adoptRat2Pairing(ownKemSeed: ByteArray, ownKemPk: ByteArray, peerKemPkHash: ByteArray): Rat2BirthResult {
        if (peerKemPkHash.size != 32) return Rat2BirthResult.Refused(Rat2BirthRefusal.MALFORMED_INPUT)
        return adoptRat2Birth(Rat2Birth.QR_PAIRING, ownKemSeed, ownKemPk, peerKemPkHash.copyOf())
    }

    /**
     * RAT2 birth of an introduction: as [adoptRat2Pairing], but the peer's first kemPk is
     * known in full (from its accept body); the first one its messages show must equal it.
     */
    fun adoptRat2Introduction(ownKemSeed: ByteArray, ownKemPk: ByteArray, peerKemPk: ByteArray): Rat2BirthResult {
        if (!mlKem768EncapsulationKeyCheck(peerKemPk)) return Rat2BirthResult.Refused(Rat2BirthRefusal.MALFORMED_INPUT)
        return adoptRat2Birth(Rat2Birth.INTRODUCTION, ownKemSeed, ownKemPk, sha256(peerKemPk))
    }

    private fun adoptRat2Birth(birth: Rat2Birth, ownKemSeed: ByteArray, ownKemPk: ByteArray, expectedHash: ByteArray): Rat2BirthResult {
        if (kem != null) return Rat2BirthResult.Refused(Rat2BirthRefusal.ALREADY_RAT2)
        if (ownKemSeed.size != ML_KEM_768_SEED_BYTES || !mlKem768EncapsulationKeyCheck(ownKemPk)) {
            return Rat2BirthResult.Refused(Rat2BirthRefusal.MALFORMED_INPUT)
        }
        val fresh = sendChain != null && sendN == 0 && recvN == 0 && prevSendN == 0 &&
            skipped.isEmpty() && dhRecvSteps == 0
        if (!fresh) return Rat2BirthResult.Refused(Rat2BirthRefusal.NOT_FRESH)
        kem = KemState(
            birth = birth, ownSeed = ownKemSeed, ownPk = ownKemPk.copyOf(), peerPk = null, peerPkEncapsulated = false,
            pendingCt = null, expectedPeerHash = expectedHash,
            // Alice holds Bob's pre-chain from birth; Bob learns Alice's chain at his first receive.
            noKemChainPub = dhRemotePub?.copyOf(), helloWire = null,
            selfMixed = false, peerMixed = false, sendReady = false, recvReady = false,
            unmarked = false, pendingKeyMessage = false,
        )
        return Rat2BirthResult.Done
    }

    /**
     * Turns an existing v3 state into an upgrade-ready RAT2 state (build spec 13.4 a/b): a
     * fresh KEM key paired with the current dhSelf, the unmarked flag, and the birth
     * [Rat2Birth.UPGRADE] for the life of this state. Nothing else changes. While unmarked, a
     * new-dhPub header without a kemCt is accepted (the peer's chain from before its own
     * upgrade) and the first peer kemPk is taken from the first RAT2 message that opens; that
     * message also clears the flag for good.
     *
     * Why the birth is kept and shown: the first peer KEM key of an upgraded contact is
     * vouched for by the old X25519 chain only. Someone who can already break X25519 (or
     * holds a current copy of a phone's ratchet state) while the upgrade is open can put in
     * a key of its own and so sit in the middle from then on. What the upgrade does give:
     * traffic recorded now stays closed to a quantum computer that comes later, since every
     * step after the upgrade mixes an ML-KEM secret. Only a new pairing in person (a QR
     * birth) gives the full protection, which is what the notice on such contacts says.
     */
    fun upgradeToRat2(): Rat2BirthResult {
        if (kem != null) return Rat2BirthResult.Refused(Rat2BirthRefusal.ALREADY_RAT2)
        val generated = mlKem768KeyGen() as? MlKem768KeyGenResult.Generated
            ?: return Rat2BirthResult.Refused(Rat2BirthRefusal.PLATFORM_FAILURE)
        kem = KemState(
            birth = Rat2Birth.UPGRADE, ownSeed = generated.seed, ownPk = generated.encapsulationKey,
            peerPk = null, peerPkEncapsulated = false, pendingCt = null, expectedPeerHash = null,
            noKemChainPub = dhRemotePub?.copyOf(), helloWire = null,
            selfMixed = false, peerMixed = false, sendReady = false, recvReady = false,
            unmarked = true, pendingKeyMessage = false,
        )
        return Rat2BirthResult.Done
    }

    /** Keeps [wire] (an upgraded contact's hello, opaque here) in the state. False if not an upgraded state or out of bounds. */
    fun storeRat2Hello(wire: ByteArray): Boolean {
        val k = kem ?: return false
        if (k.birth != Rat2Birth.UPGRADE) return false
        if (wire.isEmpty() || wire.size > MAX_HELLO_BYTES) return false
        k.helloWire = wire.copyOf()
        return true
    }

    /** A copy of the stored hello, or null. */
    fun rat2Hello(): ByteArray? = kem?.helloWire?.copyOf()

    fun clearRat2Hello() {
        kem?.helloWire = null
    }

    /**
     * Encrypts one RAT2 message of [messageClass] on the current sending chain. CONTENT is
     * refused unless the chain is content-ready; a KEY payload must be zero fill only (it
     * pads the message to its bucket and can never carry content on a chain that is not
     * content-ready). Any sealed message clears the owed key message (every message of the
     * chain carries its kemPk / kemCt).
     */
    fun encryptRat2(messageClass: Rat2MessageClass, payload: ByteArray): Rat2EncryptResult {
        val k = kem ?: return Rat2EncryptResult.Refused(Rat2SendRefusal.NOT_RAT2_STATE)
        val ck = sendChain ?: return Rat2EncryptResult.Refused(Rat2SendRefusal.NO_SENDING_CHAIN)
        if (messageClass == Rat2MessageClass.KEY &&
            (payload.size >= Rat2Sizes.MAX_PLAINTEXT_BYTES || payload.any { it.toInt() != 0 })
        ) {
            return Rat2EncryptResult.Refused(Rat2SendRefusal.KEY_MESSAGE_NOT_EMPTY)
        }
        if (messageClass == Rat2MessageClass.CONTENT && !k.sendReady) {
            return Rat2EncryptResult.Refused(Rat2SendRefusal.NOT_CONTENT_READY)
        }
        val header = Rat2Header(dhSelfPub.copyOf(), k.ownPk.copyOf(), k.pendingCt?.copyOf(), prevSendN, sendN)
        val (nextCk, mk) = kdfCk(ck)
        val encKey = hkdfSha256(mk, ZERO_SALT, INFO_MSG, 32)
        mk.secureWipe()
        val plain = ByteArray(1 + payload.size)
        plain[0] = messageClass.code
        payload.copyInto(plain, 1)
        val ct = try {
            aesGcmEncrypt(plaintext = plain, key = encKey, associatedData = header.encode())
        } catch (_: Exception) {
            nextCk.secureWipe()
            return Rat2EncryptResult.Refused(Rat2SendRefusal.PLATFORM_FAILURE)
        } finally {
            encKey.secureWipe()
            plain.secureWipe()
        }
        ck.secureWipe()
        sendChain = nextCk
        sendN += 1
        k.pendingKeyMessage = false
        return Rat2EncryptResult.Sealed(Rat2Message(header, ct))
    }

    /**
     * Decrypts one RAT2 message. The state moves only on [Rat2DecryptResult.Opened] and
     * [Rat2DecryptResult.NotContentReady]; every refusal leaves it byte for byte as it was.
     * [allowLargeGap]: the caller grants the large-gap skip of an unmarked state for this
     * message (at most once per contact per drain; spend it only when [needsLargeGap] says
     * this message takes that path). Ignored for a marked state.
     *
     * Work budget: a RAT2 step is charged as ONE DH step of [RatchetWorkBudget], like a RAT1
     * step, so the drain tolerates the same 8 forged steps as before. One forged RAT2 step
     * costs two ECDH, two key generations, a decapsulation and an encapsulation: about a
     * millisecond on a slow phone, so 8 stay negligible. A refusal for [Rat2Refusal.WORK_BUDGET]
     * (and [Rat2Refusal.PLATFORM_FAILURE]) says nothing about the blob: the caller must not
     * acknowledge it, and leaves it for the next drain; the same for
     * [Rat2Refusal.LARGE_GAP_NOT_ALLOWED]. Every other refusal is final for that blob.
     */
    fun decryptRat2(message: Rat2Message, allowLargeGap: Boolean = false): Rat2DecryptResult {
        if (kem == null) return Rat2DecryptResult.Refused(Rat2Refusal.NOT_RAT2_STATE)
        val budget = workBudget
        val refusalsBefore = budget?.refusals() ?: 0
        val work = try {
            workingCopy()
        } catch (_: Exception) {
            return Rat2DecryptResult.Refused(Rat2Refusal.PLATFORM_FAILURE)
        }
        var adopted = false
        try {
            val result = work.rat2DecryptOnWorkingCopy(message.header, message.ciphertext, allowLargeGap)
            if (result is Rat2DecryptResult.Opened || result === Rat2DecryptResult.NotContentReady) {
                adoptFrom(work)
                adopted = true
            }
            return result
        } catch (e: Rat2Abort) {
            return Rat2DecryptResult.Refused(e.reason)
        } catch (_: Exception) {
            if ((budget?.refusals() ?: 0) > refusalsBefore) return Rat2DecryptResult.Refused(Rat2Refusal.WORK_BUDGET)
            return Rat2DecryptResult.Refused(Rat2Refusal.PLATFORM_FAILURE)
        } finally {
            if (!adopted) work.wipe()
        }
    }

    /** An independent copy of this state (no shared arrays), carrying the same work budget. */
    private fun workingCopy(): DoubleRatchet {
        val blob = serialize()
        try {
            return deserialize(blob, nowMs).also { it.workBudget = workBudget }
        } finally {
            blob.secureWipe()
        }
    }

    /** Takes over every field of [w] (which shares no array with this state) and wipes what it replaces. */
    private fun adoptFrom(w: DoubleRatchet) {
        rootKey.secureWipe()
        dhSelfPriv.secureWipe()
        sendChain?.secureWipe()
        recvChain?.secureWipe()
        kem?.ownSeed?.secureWipe()
        skipped.values.forEach { it.mk.secureWipe() }
        skipped.clear()
        skipped.putAll(w.skipped)
        rootKey = w.rootKey
        dhSelfPriv = w.dhSelfPriv
        dhSelfPub = w.dhSelfPub
        dhRemotePub = w.dhRemotePub
        sendChain = w.sendChain
        recvChain = w.recvChain
        sendN = w.sendN
        recvN = w.recvN
        prevSendN = w.prevSendN
        dhRecvSteps = w.dhRecvSteps
        kem = w.kem
    }

    /**
     * True when [header] would take the large-gap path of an unmarked state: it passes every
     * check that needs no crypto, no skipped key is held for it, and its gap is above
     * [MAX_SKIP] and within [LARGE_GAP_BUDGET]. Read only. The caller spends its once-per-drain
     * allowance only on such a message, and then passes allowLargeGap = true.
     */
    fun needsLargeGap(header: Rat2Header): Boolean {
        if (kem == null) return false
        return try {
            rat2Plan(header).large
        } catch (_: Rat2Abort) {
            false
        }
    }

    /** What a decrypt of a header will do, decided without crypto. */
    private class Rat2Plan(val held: Boolean, val isNew: Boolean, val large: Boolean)

    /**
     * Every rule that needs no crypto, in order; throws [Rat2Abort] with the refusal. Reads the
     * state and changes nothing (an expired skipped key counts as absent).
     */
    private fun rat2Plan(h: Rat2Header): Rat2Plan {
        val k = kem!!
        val firstPeerKey = k.peerPk == null
        // The first peer kemPk must match the pairing's hash, on every path. Without a hash
        // (only an unmarked upgraded state, by the parse rules) it is taken as is.
        //
        // Residual: someone who filmed both codes and has a quantum computer can derive the
        // first chains, and so can step this side onto a forged first stepped chain that
        // carries the GENUINE committed kemPk (the hash check passes). The genuine peer's
        // later step is then refused (unvouched key) or fails the AEAD: a denial only, the
        // pairing must be done again. It never lets anyone read or forge content: this side's
        // send half encapsulates to the genuine committed key, whose secret the attacker
        // lacks, so every chain after the forged one is out of reach.
        fun checkFirstPeerKey() {
            if (!firstPeerKey) return
            val expected = k.expectedPeerHash
            if (expected != null) {
                if (!constantTimeEquals(sha256(h.kemPk), expected)) throw Rat2Abort(Rat2Refusal.PEER_KEY_MISMATCH)
            } else if (!k.unmarked) {
                throw Rat2Abort(Rat2Refusal.PEER_KEY_MISMATCH)
            }
        }

        val held = skipped[SkippedKeyId(bytesToHex(h.dhPub), h.n)]
        if (held != null && nowMs() - held.createdAtMs < SKIPPED_KEY_TTL_MS) {
            checkFirstPeerKey()
            return Rat2Plan(held = true, isNew = false, large = false)
        }

        // The no-kemCt rule (see the section comment).
        val remote = dhRemotePub
        val isNew = remote == null || !h.dhPub.contentEquals(remote)
        val onNoKemChain = k.noKemChainPub?.let { h.dhPub.contentEquals(it) } ?: false
        if (h.kemCt != null) {
            if (onNoKemChain || remote == null) throw Rat2Abort(Rat2Refusal.UNEXPECTED_KEM_CT)
        } else if (isNew) {
            // A chain made without a KEM step that this side has already stepped past, with no
            // key held: a duplicate, or a message whose key expired.
            if (onNoKemChain) throw Rat2Abort(Rat2Refusal.DUPLICATE_OR_EXPIRED)
            if (remote != null && !k.unmarked) throw Rat2Abort(Rat2Refusal.STEP_WITHOUT_KEM)
        } else if (!onNoKemChain) {
            throw Rat2Abort(Rat2Refusal.STEP_WITHOUT_KEM)
        }

        if (isNew) {
            // A low-order or zero key would make the DH output predictable: rejected as
            // input, before any work is charged.
            if (RatchetBootstrapV3.isLowOrderPublicKey(h.dhPub)) throw Rat2Abort(Rat2Refusal.INVALID_PEER_KEY)
        } else if (h.n < recvN) {
            throw Rat2Abort(Rat2Refusal.DUPLICATE_OR_EXPIRED)
        }
        val oldSkip = if (isNew && remote != null && recvChain != null) maxOf(0, h.pn - recvN) else 0
        val newSkip = if (isNew) h.n else h.n - recvN
        val large = oldSkip > MAX_SKIP || newSkip > MAX_SKIP
        if (large) {
            if (!k.unmarked) throw Rat2Abort(Rat2Refusal.GAP_TOO_LARGE)
            if (oldSkip.toLong() + newSkip.toLong() > LARGE_GAP_BUDGET) throw Rat2Abort(Rat2Refusal.LARGE_GAP_BEYOND_BUDGET)
        }
        checkFirstPeerKey()
        if (!firstPeerKey && isNew && !h.kemPk.contentEquals(k.peerPk!!) && !k.peerPkEncapsulated) {
            throw Rat2Abort(Rat2Refusal.PEER_KEY_UNVOUCHED)
        }
        return Rat2Plan(held = false, isNew = isNew, large = large)
    }

    /** The decrypt proper. Runs on a working copy only: it mutates as it goes and may throw. */
    private fun rat2DecryptOnWorkingCopy(h: Rat2Header, ciphertext: ByteArray, allowLargeGap: Boolean): Rat2DecryptResult {
        val k = kem!!
        pruneExpiredSkipped()
        val plan = rat2Plan(h)
        val firstPeerKey = k.peerPk == null

        // An out-of-order message we hold a key for. Its kemPk / kemCt are only AAD. If no
        // peer kemPk is known yet (an upgraded state whose peer's hello lands on an index of
        // a chain from before the upgrade), the header's key becomes it, as on the other paths.
        if (plan.held) {
            val entry = skipped.remove(SkippedKeyId(bytesToHex(h.dhPub), h.n)) ?: throw Rat2Abort(Rat2Refusal.AEAD_FAILED)
            val plain = openRat2(entry.mk, h, ciphertext)
            if (firstPeerKey) {
                k.peerPk = h.kemPk.copyOf()
                k.peerPkEncapsulated = false
            }
            return afterRat2Open(k, plain, entry.contentReady, fromSkippedKey = true)
        }
        if (plan.large && !allowLargeGap) return Rat2DecryptResult.Refused(Rat2Refusal.LARGE_GAP_NOT_ALLOWED)

        // The work: skip in the old chain, step, skip in the (new) chain, derive.
        if (plan.isNew) {
            skipRat2(h.pn, plan.large)
            rat2DhRatchet(h)
        }
        skipRat2(h.n, plan.large)
        val ck = recvChain ?: throw Rat2Abort(Rat2Refusal.AEAD_FAILED)
        val (nextCk, mk) = kdfCk(ck)
        ck.secureWipe()
        recvChain = nextCk
        recvN += 1
        val plain = openRat2(mk, h, ciphertext)
        // An in-chain message that brings the first peer kemPk (Bob's pre-chain at Alice,
        // an upgraded peer's hello on a chain this side already knows).
        if (firstPeerKey && !plan.isNew) {
            k.peerPk = h.kemPk.copyOf()
            k.peerPkEncapsulated = false
        }
        return afterRat2Open(k, plain, k.recvReady, fromSkippedKey = false)
    }

    /** What every authenticated RAT2 message does to the flags, then its class check. Wipes [plain]. */
    private fun afterRat2Open(k: KemState, plain: ByteArray, chainReady: Boolean, fromSkippedKey: Boolean): Rat2DecryptResult {
        try {
            // Only the class byte is read; a KEY's fill is ignored (not checked for zeros),
            // within the bound no genuine message exceeds.
            val cls = if (plain.isEmpty()) null else Rat2MessageClass.fromCode(plain[0])
            if (cls == null || plain.size > Rat2Sizes.MAX_PLAINTEXT_BYTES) {
                throw Rat2Abort(Rat2Refusal.BAD_MESSAGE_CLASS)
            }
            // Every open path sets the peer kemPk when none was known, so these are never
            // cleared without one (a cleared flag with no key would refuse every later message).
            if (k.peerPk != null) {
                k.expectedPeerHash = null
                k.unmarked = false
            }
            // A key message is owed when this side's sending chain is not content-ready yet,
            // and when a KEY message opens on a receiving chain that is not content-ready:
            // the peer is saying it still waits for this side's step (its answer to our step
            // may have been lost while we are already ready). The answer goes out on this
            // side's current sending chain; once the peer has stepped onto a ready chain, no
            // further KEY arrives on a not-ready one, so this cannot answer itself forever.
            if (sendChain != null && (!k.sendReady || (cls == Rat2MessageClass.KEY && !chainReady))) {
                k.pendingKeyMessage = true
            }
            if (cls == Rat2MessageClass.CONTENT && !chainReady) return Rat2DecryptResult.NotContentReady
            return Rat2DecryptResult.Opened(cls, plain.copyOfRange(1, plain.size), fromSkippedKey, chainReady)
        } finally {
            plain.secureWipe()
        }
    }

    /** AES-GCM open with AAD = the whole RAT2 header. Wipes [mk]. */
    private fun openRat2(mk: ByteArray, h: Rat2Header, ciphertext: ByteArray): ByteArray {
        val encKey = hkdfSha256(mk, ZERO_SALT, INFO_MSG, 32)
        mk.secureWipe()
        try {
            return aesGcmDecrypt(ciphertext = ciphertext, key = encKey, associatedData = h.encode())
        } catch (_: Exception) {
            throw Rat2Abort(Rat2Refusal.AEAD_FAILED)
        } finally {
            encKey.secureWipe()
        }
    }

    /**
     * Skip to [until] in the current receiving chain. Normally [skipMessageKeys] (MAX_SKIP,
     * the work budget, every key cached). [large]: the gap was checked against
     * [LARGE_GAP_BUDGET] by [rat2Plan] and allowed by the caller; it is not charged to the
     * work budget (the caller's once-per-drain allowance bounds it), and only the last
     * [MAX_SKIP] keys below [until] are cached (then the usual store cap applies).
     */
    private fun skipRat2(until: Int, large: Boolean) {
        if (!large) {
            skipMessageKeys(until)
            return
        }
        val ck = recvChain ?: return
        val remote = dhRemotePub ?: return
        val remoteHex = bytesToHex(remote)
        val stamp = nowMs()
        val ready = kem?.recvReady ?: false
        val cacheFrom = until - MAX_SKIP
        var cur = ck
        while (recvN < until) {
            val (nextCk, mk) = kdfCk(cur)
            cur.secureWipe()
            cur = nextCk
            if (recvN >= cacheFrom) {
                if (skipped.size >= MAX_SKIPPED_STORE) enforceSkippedCap(MAX_SKIPPED_STORE - 1)
                skipped[SkippedKeyId(remoteHex, recvN)] = SkippedKey(mk, stamp, ready)
            } else {
                mk.secureWipe()
            }
            recvN += 1
        }
        recvChain = cur
    }

    /**
     * X25519 against the peer's key. An all-zero output (a low-order key the list in
     * [RatchetBootstrapV3.isLowOrderPublicKey] missed) is the input's fault: INVALID_PEER_KEY,
     * which the caller acknowledges and drops. A throw from the platform says nothing about
     * the input: PLATFORM_FAILURE, which the caller leaves for the next drain.
     */
    private fun peerDh(priv: ByteArray, peerPub: ByteArray): ByteArray {
        val shared = try {
            x25519Ecdh(priv, peerPub)
        } catch (_: Exception) {
            throw Rat2Abort(Rat2Refusal.PLATFORM_FAILURE)
        }
        var acc = 0
        for (b in shared) acc = acc or b.toInt()
        if (acc == 0) {
            shared.secureWipe()
            throw Rat2Abort(Rat2Refusal.INVALID_PEER_KEY)
        }
        return shared
    }

    /** The RAT2 DH step on a header with a new dhPub. Runs on a working copy only. */
    private fun rat2DhRatchet(h: Rat2Header) {
        val k = kem!!
        // One charge per step, as for RAT1 (see decryptRat2).
        workBudget?.chargeDhStep()
        val retiringHex = dhRemotePub?.let { bytesToHex(it) }
        val incomingHex = bytesToHex(h.dhPub)
        val twoStepsBack = skipped.keys.filter { it.dhPubHex != retiringHex && it.dhPubHex != incomingHex }
        for (id in twoStepsBack) skipped.remove(id)?.mk?.secureWipe()

        dhRecvSteps += 1
        prevSendN = sendN
        sendN = 0
        recvN = 0
        val remote = h.dhPub.copyOf()
        dhRemotePub = remote

        // Receive half: the chain the peer derived when it stepped against our dhSelfPub.
        val ct = h.kemCt
        val consumedOwnKey: Boolean
        val (rk1, recvCk) = if (ct != null) {
            val kIn = (mlKem768Decaps(k.ownSeed, ct) as? MlKem768DecapsResult.Decapsulated)?.sharedSecret
                ?: throw Rat2Abort(Rat2Refusal.PLATFORM_FAILURE)
            val dh = try { peerDh(dhSelfPriv, remote) } catch (e: Exception) { kIn.secureWipe(); throw e }
            consumedOwnKey = true
            Rat2Kdf.step(
                rootKey, dh, kIn,
                chainSenderPub = remote, chainReceiverPub = dhSelfPub, kemPkTarget = k.ownPk, kemCt = ct,
            ).also { k.peerMixed = true }
        } else {
            // A chain the peer made without a KEM step (Alice's bootstrap chain at Bob's first
            // receive, or an upgraded peer's chain from before its upgrade): the RAT1 combiner.
            consumedOwnKey = false
            k.noKemChainPub = remote.copyOf()
            kdfRk(rootKey, peerDh(dhSelfPriv, remote))
        }
        rootKey.secureWipe(); rootKey = rk1
        recvChain?.secureWipe(); recvChain = recvCk
        k.recvReady = k.selfMixed && k.peerMixed
        if (k.peerPk?.contentEquals(h.kemPk) != true) {
            k.peerPk = h.kemPk.copyOf()
            k.peerPkEncapsulated = false
        }

        // Send half: a new dhSelf, and a new KEM key only if the old one was just used.
        dhSelfPriv.secureWipe()
        val fresh = x25519GenerateKeypair()
        dhSelfPriv = fresh.privateKey
        dhSelfPub = fresh.publicKey
        if (consumedOwnKey) {
            val generated = mlKem768KeyGen() as? MlKem768KeyGenResult.Generated
                ?: throw Rat2Abort(Rat2Refusal.PLATFORM_FAILURE)
            k.ownSeed.secureWipe()
            k.ownSeed = generated.seed
            k.ownPk = generated.encapsulationKey
        }
        val peerPk = k.peerPk!!
        val enc = mlKem768Encaps(peerPk) as? MlKem768EncapsResult.Encapsulated
            ?: throw Rat2Abort(Rat2Refusal.PLATFORM_FAILURE)
        val dhOut = try { peerDh(dhSelfPriv, remote) } catch (e: Exception) { enc.sharedSecret.secureWipe(); throw e }
        val (rk2, sendCk) = Rat2Kdf.step(
            rootKey, dhOut, enc.sharedSecret,
            chainSenderPub = dhSelfPub, chainReceiverPub = remote, kemPkTarget = peerPk, kemCt = enc.ciphertext,
        )
        rootKey.secureWipe(); rootKey = rk2
        sendChain?.secureWipe(); sendChain = sendCk
        k.pendingCt = enc.ciphertext
        k.peerPkEncapsulated = true
        if (!k.selfMixed) {
            k.selfMixed = true
            k.pendingKeyMessage = true
        }
        k.sendReady = k.selfMixed && k.peerMixed
    }

    /**
     * Serialize the full ratchet state for vault persistence (binary, versioned).
     * Holds key material — the caller must store it only inside the encrypted vault
     * and [secureWipe] the returned array after writing it.
     */
    fun serialize(): ByteArray {
        val k = kem
        var flags = 0
        if (dhRemotePub != null) flags = flags or FLAG_HAS_REMOTE
        if (sendChain != null) flags = flags or FLAG_HAS_SEND_CHAIN
        if (recvChain != null) flags = flags or FLAG_HAS_RECV_CHAIN
        val parts = ArrayList<ByteArray>()
        // A state without the RAT2 fields is written exactly as before (v3).
        parts.add(byteArrayOf(if (k == null) SER_VERSION else SER_VERSION_RAT2, flags.toByte()))
        parts.add(rootKey); parts.add(dhSelfPriv); parts.add(dhSelfPub)
        dhRemotePub?.let { parts.add(it) }
        sendChain?.let { parts.add(it) }
        recvChain?.let { parts.add(it) }
        parts.add(int4(sendN)); parts.add(int4(recvN)); parts.add(int4(prevSendN))
        parts.add(int4(skipped.size))
        for ((id, sk) in skipped) {
            // SER_VERSION 3 appends the 8-byte creation stamp per entry, so the
            // age-out window survives a lock/relaunch instead of restarting on every
            // load. A v1/v2 blob has no stamps and is read tolerantly (see deserialize);
            // this write is the migrate-on-write half.
            parts.add(hexToBytes(id.dhPubHex)); parts.add(int4(id.n)); parts.add(sk.mk)
            parts.add(long8(sk.createdAtMs))
            if (k != null) parts.add(byteArrayOf(if (sk.contentReady) 1 else 0))
        }
        // SER_VERSION 2 appends the receiving-DH-step counter after
        // the skipped-key block. A v1 blob (no counter) deserializes with a safe
        // default (see deserialize) so existing ratchets aren't force-re-bootstrapped.
        parts.add(int4(dhRecvSteps))
        if (k != null) {
            var kf = 0
            if (k.peerPk != null) kf = kf or KF_PEER_PK
            if (k.pendingCt != null) kf = kf or KF_PENDING_CT
            if (k.expectedPeerHash != null) kf = kf or KF_EXPECTED_HASH
            if (k.noKemChainPub != null) kf = kf or KF_NO_KEM_CHAIN
            if (k.helloWire != null) kf = kf or KF_HELLO
            if (k.selfMixed) kf = kf or KF_SELF_MIXED
            if (k.peerMixed) kf = kf or KF_PEER_MIXED
            if (k.sendReady) kf = kf or KF_SEND_READY
            if (k.recvReady) kf = kf or KF_RECV_READY
            if (k.unmarked) kf = kf or KF_UNMARKED
            if (k.pendingKeyMessage) kf = kf or KF_PENDING_KEY_MESSAGE
            if (k.peerPkEncapsulated) kf = kf or KF_PEER_PK_ENCAPSULATED
            parts.add(byteArrayOf((kf ushr 8).toByte(), kf.toByte(), k.birth.code))
            parts.add(k.ownSeed); parts.add(k.ownPk)
            k.peerPk?.let { parts.add(it) }
            k.pendingCt?.let { parts.add(it) }
            k.expectedPeerHash?.let { parts.add(it) }
            k.noKemChainPub?.let { parts.add(it) }
            k.helloWire?.let { parts.add(int4(it.size)); parts.add(it) }
        }
        val total = parts.sumOf { it.size }
        val out = ByteArray(total)
        var o = 0
        for (p in parts) { p.copyInto(out, o); o += p.size }
        return out
    }
}
