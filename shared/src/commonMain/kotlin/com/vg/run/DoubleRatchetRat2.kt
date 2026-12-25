package com.vg.run

// ---------------------------------------------------------------------------
// RAT2: the 1:1 Double Ratchet with an ML-KEM-768 step in every DH step.
//
// This file holds the parts of RAT2 that need no ratchet state: the header codec,
// the root-key combiner, the message classes and the result values. The state
// machine itself lives in [DoubleRatchet] (it needs the private state fields).
// New QR pairings are born on it (PairingVault), and RatchetManager / MessageManager
// seal and open their traffic with it; MlKem768SeamSourceGuardTest lists every file
// that may name it.
//
// Wire form of one message:
//   header = "RAT2" ‖ flags(1) ‖ dhPub(32) ‖ kemPk(1184) ‖ [kemCt(1088)] ‖ pn(4) ‖ n(4)
//   wire   = header ‖ AES-256-GCM(IV 12 ‖ ct ‖ tag 16), AAD = the whole header
// flags bit 0 = kemCt present; every other bit must be 0. pn and n are big-endian,
// as in the RAT1 header, and never negative.
// ---------------------------------------------------------------------------

/** Byte lengths of the RAT2 header. */
internal object Rat2Sizes {
    const val MAGIC_BYTES = 4
    const val DH_PUB_BYTES = 32
    /** magic ‖ flags ‖ dhPub ‖ kemPk ‖ pn ‖ n. */
    const val HEADER_WITHOUT_CT = MAGIC_BYTES + 1 + DH_PUB_BYTES + ML_KEM_768_ENCAPSULATION_KEY_BYTES + 4 + 4
    /** The same plus the 1088-byte ML-KEM ciphertext. */
    const val HEADER_WITH_CT = HEADER_WITHOUT_CT + ML_KEM_768_CIPHERTEXT_BYTES
    /** The smallest AEAD payload: IV 12 + tag 16. */
    const val MIN_AEAD_BYTES = 28
    /**
     * The largest plaintext (class byte included) either side seals or accepts: a whole wire
     * can be no longer than the relay's 64 KiB body limit, so nothing genuine is longer.
     */
    const val MAX_PLAINTEXT_BYTES = 65_536
}

/**
 * What a RAT2 message is, sealed INSIDE the AEAD as the first plaintext byte. The
 * receiver learns the class only from a plaintext that authenticated under the
 * message key, so nobody without that key can turn a key message into content or
 * back; a header bit would only be bound as AAD, which is the same strength, but a
 * class in the plaintext is also hidden from the relay.
 */
internal enum class Rat2MessageClass(val code: Byte) {
    /**
     * A message whose only job is to carry the chain's kemPk / kemCt. Allowed on any chain.
     * Its plaintext after the class byte is zero fill, so it is padded to a RAT2 bucket like
     * every other message and cannot be told apart by size; the receiver reads only the class.
     */
    KEY(0),
    /** The inbox announce. Allowed on any chain (it is what lets a pairing start). */
    ANNOUNCE(1),
    /** Everything else. Sent and accepted only on a content-ready chain. */
    CONTENT(2);

    companion object {
        fun fromCode(code: Byte): Rat2MessageClass? = entries.firstOrNull { it.code == code }
    }
}

/** A RAT2 message header. Construct only with valid lengths; [decode] is the strict parser. */
internal class Rat2Header(
    val dhPub: ByteArray,
    val kemPk: ByteArray,
    /** Null on a chain that carries no encapsulation (flags bit 0 clear). */
    val kemCt: ByteArray?,
    val pn: Int,
    val n: Int,
) {
    init {
        require(dhPub.size == Rat2Sizes.DH_PUB_BYTES) { "RAT2 dhPub must be 32 bytes" }
        require(kemPk.size == ML_KEM_768_ENCAPSULATION_KEY_BYTES) { "RAT2 kemPk must be 1184 bytes" }
        require(kemCt == null || kemCt.size == ML_KEM_768_CIPHERTEXT_BYTES) { "RAT2 kemCt must be 1088 bytes" }
        require(pn >= 0 && n >= 0) { "RAT2 counters must not be negative" }
    }

    fun encodedSize(): Int = if (kemCt != null) Rat2Sizes.HEADER_WITH_CT else Rat2Sizes.HEADER_WITHOUT_CT

    /** The canonical encoding; also the AAD of the message. */
    fun encode(): ByteArray {
        val out = ByteArray(encodedSize())
        MAGIC.copyInto(out, 0)
        out[4] = (if (kemCt != null) FLAG_KEM_CT else 0).toByte()
        var o = 5
        dhPub.copyInto(out, o); o += Rat2Sizes.DH_PUB_BYTES
        kemPk.copyInto(out, o); o += ML_KEM_768_ENCAPSULATION_KEY_BYTES
        if (kemCt != null) { kemCt.copyInto(out, o); o += ML_KEM_768_CIPHERTEXT_BYTES }
        putInt(out, o, pn); putInt(out, o + 4, n)
        return out
    }

    companion object {
        val MAGIC: ByteArray = "RAT2".encodeToByteArray()
        const val FLAG_KEM_CT = 0x01

        /**
         * Strict parse of exactly one header: the magic, no flag bit but bit 0, the exact
         * length those flags give (no trailing byte), an encapsulation key that passes the
         * FIPS 203 modulus check, and counters that are not negative. Null on any
         * violation; never throws.
         */
        fun decode(bytes: ByteArray): Rat2Header? {
            val len = headerLengthFor(bytes) ?: return null
            if (bytes.size != len) return null
            return parseKnownLength(bytes)
        }

        /** The header length the magic and flags of [bytes] announce, or null if they are not a RAT2 start. */
        internal fun headerLengthFor(bytes: ByteArray): Int? {
            if (bytes.size < Rat2Sizes.MAGIC_BYTES + 1) return null
            for (i in 0 until Rat2Sizes.MAGIC_BYTES) if (bytes[i] != MAGIC[i]) return null
            val flags = bytes[4].toInt() and 0xFF
            if (flags and FLAG_KEM_CT.inv() != 0) return null
            return if (flags and FLAG_KEM_CT != 0) Rat2Sizes.HEADER_WITH_CT else Rat2Sizes.HEADER_WITHOUT_CT
        }

        /** [bytes] holds at least the header length [headerLengthFor] gave. */
        private fun parseKnownLength(bytes: ByteArray): Rat2Header? {
            val hasCt = (bytes[4].toInt() and FLAG_KEM_CT) != 0
            var o = 5
            val dhPub = bytes.copyOfRange(o, o + Rat2Sizes.DH_PUB_BYTES); o += Rat2Sizes.DH_PUB_BYTES
            val kemPk = bytes.copyOfRange(o, o + ML_KEM_768_ENCAPSULATION_KEY_BYTES); o += ML_KEM_768_ENCAPSULATION_KEY_BYTES
            if (!mlKem768EncapsulationKeyCheck(kemPk)) return null
            val kemCt = if (hasCt) bytes.copyOfRange(o, o + ML_KEM_768_CIPHERTEXT_BYTES).also { o += ML_KEM_768_CIPHERTEXT_BYTES } else null
            val pn = getInt(bytes, o); val n = getInt(bytes, o + 4)
            if (pn < 0 || n < 0) return null
            return Rat2Header(dhPub, kemPk, kemCt, pn, n)
        }

        private fun putInt(buf: ByteArray, off: Int, v: Int) {
            buf[off] = (v ushr 24).toByte(); buf[off + 1] = (v ushr 16).toByte()
            buf[off + 2] = (v ushr 8).toByte(); buf[off + 3] = v.toByte()
        }

        private fun getInt(buf: ByteArray, off: Int): Int =
            ((buf[off].toInt() and 0xFF) shl 24) or ((buf[off + 1].toInt() and 0xFF) shl 16) or
                ((buf[off + 2].toInt() and 0xFF) shl 8) or (buf[off + 3].toInt() and 0xFF)
    }
}

/** One RAT2 message: header plus AEAD ciphertext (IV ‖ ct ‖ tag). */
internal class Rat2Message(val header: Rat2Header, val ciphertext: ByteArray) {
    fun encodeWire(): ByteArray = header.encode() + ciphertext

    companion object {
        /** Split a wire blob. Null unless it is a valid header followed by at least an IV and a tag. */
        fun decodeWire(bytes: ByteArray): Rat2Message? {
            val len = Rat2Header.headerLengthFor(bytes) ?: return null
            if (bytes.size < len + Rat2Sizes.MIN_AEAD_BYTES) return null
            val header = Rat2Header.decode(bytes.copyOfRange(0, len)) ?: return null
            return Rat2Message(header, bytes.copyOfRange(len, bytes.size))
        }
    }
}

/**
 * The RAT2 root-key combiner (build spec 13.2):
 *
 *   (rk', ck) = HKDF(salt = rk, ikm = DH ‖ K,
 *                    info = "run-rat2-step" ‖ dhPub_chainSender ‖ dhPub_chainReceiver
 *                           ‖ SHA-256(kemPk_target) ‖ SHA-256(kemCt), 64)
 *
 * and for a half step with no encapsulation
 *
 *   (rk', ck) = HKDF(salt = rk, ikm = DH,
 *                    info = "run-rat2-nokem" ‖ dhPub_chainSender ‖ dhPub_chainReceiver, 64)
 *
 * The public keys are ordered by the direction of the chain being derived (who sends
 * on it, who receives on it), never by which side computes, so both sides feed the same
 * bytes. The two infos cannot collide with each other or with RAT1's "run-dr-root-v1":
 * the three labels differ within their first ten bytes ("run-rat2-s", "run-rat2-n",
 * "run-dr-roo"), no label is a prefix of another, and the infos have fixed, different
 * lengths (141 and 78 bytes). None starts with "RG3".
 *
 * The no-encapsulation form is defined and pinned by vectors, but the state machine in
 * [DoubleRatchet] never needs it: every RAT2 header carries the sender's kemPk, so every
 * RAT2 send half has a key to encapsulate to and always carries a kemCt. The only chains
 * without one are chains the peer derived with the RAT1 combiner (Alice's bootstrap step,
 * Bob's pre-chain, a chain derived before an upgrade), and those must be re-derived with
 * the RAT1 combiner to match.
 */
internal object Rat2Kdf {
    private val LABEL_STEP = "run-rat2-step".encodeToByteArray()
    private val LABEL_NO_KEM = "run-rat2-nokem".encodeToByteArray()

    /**
     * The KEM step. Wipes [dhOut] and [kemSecret] (and the joined input) on every path;
     * [rootKey] is the caller's.
     */
    fun step(
        rootKey: ByteArray, dhOut: ByteArray, kemSecret: ByteArray,
        chainSenderPub: ByteArray, chainReceiverPub: ByteArray, kemPkTarget: ByteArray, kemCt: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        var ikm: ByteArray? = null
        try {
            ikm = dhOut + kemSecret
            val info = LABEL_STEP + chainSenderPub + chainReceiverPub + sha256(kemPkTarget) + sha256(kemCt)
            return split(hkdfSha256(ikm = ikm, salt = rootKey, info = info, length = 64))
        } finally {
            ikm?.secureWipe()
            dhOut.secureWipe()
            kemSecret.secureWipe()
        }
    }

    /** The half step with no encapsulation. Wipes [dhOut] on every path. */
    fun noKem(
        rootKey: ByteArray, dhOut: ByteArray, chainSenderPub: ByteArray, chainReceiverPub: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        try {
            val info = LABEL_NO_KEM + chainSenderPub + chainReceiverPub
            return split(hkdfSha256(ikm = dhOut, salt = rootKey, info = info, length = 64))
        } finally {
            dhOut.secureWipe()
        }
    }

    private fun split(out: ByteArray): Pair<ByteArray, ByteArray> {
        val root = out.copyOfRange(0, 32)
        val chain = out.copyOfRange(32, 64)
        out.secureWipe()
        return root to chain
    }
}

/** Why a RAT2 decrypt refused. In every case the ratchet state is exactly as before the call. */
internal enum class Rat2Refusal {
    /** The state carries no KEM fields (a RAT1 / v3 state): RAT2 messages need a RAT2 birth or [DoubleRatchet.upgradeToRat2]. */
    NOT_RAT2_STATE,
    /** A header without a kemCt where the no-kemCt rule does not allow one (see the RAT2 section). Refused before any crypto. */
    STEP_WITHOUT_KEM,
    /** A kemCt on a chain the peer made without a KEM step (such a chain never carries one). Refused before any crypto. */
    UNEXPECTED_KEM_CT,
    /** The first peer kemPk does not match the pairing's hash (QR) or the key from the accept body (introduction). */
    PEER_KEY_MISMATCH,
    /** A new peer kemPk arrived before this side had encapsulated to the previous one, so nothing vouches for it. */
    PEER_KEY_UNVOUCHED,
    /** A message index this side has already passed and holds no skipped key for: a duplicate, or one whose key expired. */
    DUPLICATE_OR_EXPIRED,
    /** The skip exceeds [DoubleRatchet.MAX_SKIP] on a marked state. */
    GAP_TOO_LARGE,
    /**
     * An unmarked (upgraded) state met a gap above [DoubleRatchet.MAX_SKIP] and within the
     * large-gap budget, but the caller did not allow the large skip for this message. NOT
     * final: leave the blob for a drain whose allowance is unspent ([DoubleRatchet.needsLargeGap]).
     */
    LARGE_GAP_NOT_ALLOWED,
    /**
     * An unmarked (upgraded) state met a gap above [DoubleRatchet.LARGE_GAP_BUDGET].
     * UNAUTHENTICATED: decided from the header alone, so one forged header is enough to cause
     * it. The caller acknowledges and drops the blob and shows the contact as waiting; it
     * must never show "pair again" from this alone.
     */
    LARGE_GAP_BEYOND_BUDGET,
    /** The header's dhPub is a low-order or otherwise invalid X25519 key. Final: the blob is junk. */
    INVALID_PEER_KEY,
    /** The drain's [RatchetWorkBudget] refused the work. NOT final: leave the blob for the next drain. */
    WORK_BUDGET,
    /** The AEAD did not open (wrong key, tampered header or body, a swapped kemPk / kemCt). */
    AEAD_FAILED,
    /** The AEAD opened but the plaintext is not a valid class byte, or a KEY message is not empty. */
    BAD_MESSAGE_CLASS,
    /** An ML-KEM or X25519 operation failed in the platform. NOT final: leave the blob for the next drain. */
    PLATFORM_FAILURE,
}

internal sealed class Rat2DecryptResult {
    /**
     * The message authenticated and the state moved. [payload] is owned by the caller
     * (wipe it when done). [fromSkippedKey] is true for an out-of-order message.
     *
     * [chainContentReady] is false when the message came on a chain that is not
     * content-ready, which is every first chain (the bootstrap-v3 chains and the chains
     * of the key exchange). Those chains are keyed only by X25519 plus the QR material,
     * so someone who filmed both codes and has a quantum computer can derive them and
     * forge a message at an index the peer has not used yet, an ANNOUNCE included. The
     * caller treats an ANNOUNCE from such a chain as provisional (CONTENT from one never
     * reaches the caller: it is [NotContentReady]).
     */
    class Opened(
        val messageClass: Rat2MessageClass,
        val payload: ByteArray,
        val fromSkippedKey: Boolean,
        val chainContentReady: Boolean,
    ) : Rat2DecryptResult()

    /**
     * A CONTENT message authenticated on a chain that is not content-ready. The state
     * moved (the key is used up, as for any authenticated message); the plaintext was
     * wiped and must be dropped.
     */
    object NotContentReady : Rat2DecryptResult()

    class Refused(val reason: Rat2Refusal) : Rat2DecryptResult()
}

/** Why a RAT2 encrypt refused. The state did not move. */
internal enum class Rat2SendRefusal {
    NOT_RAT2_STATE,
    NO_SENDING_CHAIN,
    /** CONTENT on a sending chain that is not content-ready. */
    NOT_CONTENT_READY,
    /** A KEY message's payload must be zero fill only (no byte set), at most [Rat2Sizes.MAX_PLAINTEXT_BYTES] - 1 long. */
    KEY_MESSAGE_NOT_EMPTY,
    PLATFORM_FAILURE,
}

internal sealed class Rat2EncryptResult {
    class Sealed(val message: Rat2Message) : Rat2EncryptResult()
    class Refused(val reason: Rat2SendRefusal) : Rat2EncryptResult()
}

/**
 * How a RAT2 state was born. Stored in the state, set once and never changed: an upgraded
 * contact stays [UPGRADE] for the life of its state, also after marking and any number of
 * steps; only a new pairing (a new state) replaces it. The caller shows a notice on such
 * contacts (pair again in person for the highest security); see [DoubleRatchet.upgradeToRat2].
 */
internal enum class Rat2Birth(val code: Byte) {
    QR_PAIRING(1),
    INTRODUCTION(2),
    UPGRADE(3);

    companion object {
        fun fromCode(code: Byte): Rat2Birth? = entries.firstOrNull { it.code == code }
    }
}

/** Why a RAT2 birth or upgrade refused. The state did not change; the caller still owns what it passed. */
internal enum class Rat2BirthRefusal {
    /** The state already carries KEM fields. */
    ALREADY_RAT2,
    /** The state is not a fresh bootstrap-v3 state (it has sent, received or skipped). */
    NOT_FRESH,
    /** A seed, key or hash has the wrong length, or a kemPk fails the modulus check. */
    MALFORMED_INPUT,
    /** ML-KEM key generation failed (upgrade only). */
    PLATFORM_FAILURE,
}

internal sealed class Rat2BirthResult {
    object Done : Rat2BirthResult()
    class Refused(val reason: Rat2BirthRefusal) : Rat2BirthResult()
}

/** A read-only view of the RAT2 flags, for the caller and the tests. No key material. */
internal data class Rat2Status(
    val birth: Rat2Birth,
    /** Upgraded, and no RAT2 message of the peer has opened yet. */
    val unmarked: Boolean,
    val kemSelfMixed: Boolean,
    val kemPeerMixed: Boolean,
    val sendChainContentReady: Boolean,
    val recvChainContentReady: Boolean,
    /** The caller owes one empty KEY message on the current sending chain. */
    val pendingKeyMessage: Boolean,
    val hasStoredHello: Boolean,
)
