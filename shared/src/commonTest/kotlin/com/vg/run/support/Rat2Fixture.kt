package com.vg.run

/**
 * RAT2 test support: pairings born the paired ways (QR, introduction),
 * a synchronous two-party network that answers owed key messages at once, and an independent
 * reader of the serialized v4 layout (offsets for the strict-parse tests, chain keys for a
 * peer that ignores the content gate, and the key material the healing model starts from).
 */
internal class Rat2Pair(val alice: DoubleRatchet, val bob: DoubleRatchet, val alicePk: ByteArray, val bobPk: ByteArray)

internal object Rat2Fixture {

    fun kemKey(): MlKem768KeyGenResult.Generated =
        mlKem768KeyGen() as? MlKem768KeyGenResult.Generated ?: error("ML-KEM key generation refused")

    /** A fresh bootstrap-v3 pairing with RAT2 adopted on both sides; [wrongHashAtBob] gives Bob a wrong `h`. */
    fun qr(wrongHashAtBob: Boolean = false): Rat2Pair {
        val p = V3PairingFixture.pair()
        val alice = p.alice.ratchet
        val bob = p.bob.ratchet
        val ka = kemKey(); val kb = kemKey()
        val hA = if (wrongHashAtBob) sha256(kemKey().encapsulationKey) else sha256(ka.encapsulationKey)
        check(alice.adoptRat2Pairing(ka.seed, ka.encapsulationKey, sha256(kb.encapsulationKey)) === Rat2BirthResult.Done)
        check(bob.adoptRat2Pairing(kb.seed, kb.encapsulationKey, hA) === Rat2BirthResult.Done)
        return Rat2Pair(alice, bob, ka.encapsulationKey, kb.encapsulationKey)
    }

    /** As [qr] but in introduction form: each side holds the other's first kemPk itself. */
    fun introduction(wrongKeyAtBob: Boolean = false): Rat2Pair {
        val p = V3PairingFixture.pair()
        val ka = kemKey(); val kb = kemKey()
        val aKeyAtBob = if (wrongKeyAtBob) kemKey().encapsulationKey else ka.encapsulationKey
        check(p.alice.ratchet.adoptRat2Introduction(ka.seed, ka.encapsulationKey, kb.encapsulationKey) === Rat2BirthResult.Done)
        check(p.bob.ratchet.adoptRat2Introduction(kb.seed, kb.encapsulationKey, aKeyAtBob) === Rat2BirthResult.Done)
        return Rat2Pair(p.alice.ratchet, p.bob.ratchet, ka.encapsulationKey, kb.encapsulationKey)
    }

    /** Through the wire codec, so every delivered message has passed the strict parser. */
    fun viaWire(m: Rat2Message): Rat2Message = Rat2Message.decodeWire(m.encodeWire()) ?: error("own wire did not parse")

    fun seal(from: DoubleRatchet, cls: Rat2MessageClass, text: String = ""): Rat2Message {
        val r = from.encryptRat2(cls, text.encodeToByteArray())
        return (r as? Rat2EncryptResult.Sealed)?.message ?: error("refused: ${(r as Rat2EncryptResult.Refused).reason}")
    }
}

/** Two parties delivering in order; [settle] answers owed key messages until none is owed. */
internal class Rat2Net(val x: DoubleRatchet, val y: DoubleRatchet) {
    var messages = 0
        private set
    val keyMessages = mutableListOf<String>()

    fun other(d: DoubleRatchet) = if (d === x) y else x

    fun send(from: DoubleRatchet, cls: Rat2MessageClass, text: String = ""): Rat2Message {
        messages += 1
        return Rat2Fixture.seal(from, cls, text)
    }

    fun deliver(to: DoubleRatchet, m: Rat2Message): Rat2DecryptResult =
        to.decryptRat2(Rat2Fixture.viaWire(m))

    /** Sends and delivers in one go; fails unless the receiver opened it. */
    fun pass(from: DoubleRatchet, cls: Rat2MessageClass, text: String = ""): Rat2DecryptResult {
        val r = deliver(other(from), send(from, cls, text))
        check(r is Rat2DecryptResult.Opened || r === Rat2DecryptResult.NotContentReady) { "not opened: $r" }
        return r
    }

    /** While a side owes a key message, it sends one and the other receives it. Returns how many were sent. */
    fun settle(limit: Int = 16): Int {
        var n = 0
        while (true) {
            val owing = listOf(x, y).firstOrNull { it.rat2Status()!!.pendingKeyMessage } ?: return n
            check(++n <= limit) { "key messages do not stop" }
            keyMessages += if (owing === x) "x" else "y"
            pass(owing, Rat2MessageClass.KEY)
        }
    }

    fun contentReadyBothWays(): Boolean =
        x.rat2Status()!!.sendChainContentReady && y.rat2Status()!!.sendChainContentReady
}

/** An independent reader of the v4 state layout (DoubleRatchet.SER_VERSION_RAT2). */
internal class Rat2StateView private constructor(val bytes: ByteArray) {
    class Skipped(val pub: ByteArray, val n: Int, val mk: ByteArray, val ready: Boolean, val readyOffset: Int)

    lateinit var root: ByteArray; lateinit var selfPriv: ByteArray; lateinit var selfPub: ByteArray
    var remote: ByteArray? = null; var sendCk: ByteArray? = null; var recvCk: ByteArray? = null
    var sendN = 0; var recvN = 0; var prevSendN = 0
    val skipped = mutableListOf<Skipped>()
    var kemFlagsOffset = 0; var kemFlags = 0
    lateinit var ownSeed: ByteArray; lateinit var ownPk: ByteArray; var ownPkOffset = 0
    var peerPk: ByteArray? = null; var pendingCt: ByteArray? = null; var expectedHash: ByteArray? = null
    var birthOffset = 0; var noKemChain: ByteArray? = null
    var helloOffset = -1; var hello: ByteArray? = null

    companion object {
        fun parse(bytes: ByteArray): Rat2StateView {
            require(bytes[0].toInt() == 4) { "not a v4 state" }
            val v = Rat2StateView(bytes)
            var o = 2
            fun take(n: Int) = bytes.copyOfRange(o, o + n).also { o += n }
            fun int(): Int = (((bytes[o].toInt() and 0xFF) shl 24) or ((bytes[o + 1].toInt() and 0xFF) shl 16) or
                ((bytes[o + 2].toInt() and 0xFF) shl 8) or (bytes[o + 3].toInt() and 0xFF)).also { o += 4 }
            val flags = bytes[1].toInt()
            v.root = take(32); v.selfPriv = take(32); v.selfPub = take(32)
            if (flags and 1 != 0) v.remote = take(32)
            if (flags and 2 != 0) v.sendCk = take(32)
            if (flags and 4 != 0) v.recvCk = take(32)
            v.sendN = int(); v.recvN = int(); v.prevSendN = int()
            repeat(int()) {
                val pub = take(32); val n = int(); val mk = take(32); o += 8
                v.skipped += Skipped(pub, n, mk, bytes[o].toInt() == 1, o); o += 1
            }
            o += 4   // dhRecvSteps
            v.kemFlagsOffset = o
            v.kemFlags = ((bytes[o].toInt() and 0xFF) shl 8) or (bytes[o + 1].toInt() and 0xFF); o += 2
            v.birthOffset = o; o += 1
            v.ownSeed = take(64); v.ownPkOffset = o; v.ownPk = take(1184)
            if (v.kemFlags and 0x001 != 0) v.peerPk = take(1184)
            if (v.kemFlags and 0x002 != 0) v.pendingCt = take(1088)
            if (v.kemFlags and 0x004 != 0) v.expectedHash = take(32)
            if (v.kemFlags and 0x800 != 0) v.noKemChain = take(32)
            if (v.kemFlags and 0x008 != 0) { v.helloOffset = o; v.hello = take(int()) }
            check(o == bytes.size) { "view did not consume the state" }
            return v
        }
    }
}

/** The ratchet's chain and message-key steps, rebuilt in the test from the published rules. */
internal object Rat2Math {
    private val INFO_MSG = "run-dr-msg-v1".encodeToByteArray()

    /** The message key at index [n] of a chain whose key at index [base] is [ck]. */
    fun messageKey(ck: ByteArray, base: Int, n: Int): ByteArray {
        require(n >= base)
        var cur = ck
        repeat(n - base) { cur = hmacSha256(cur, byteArrayOf(0x02)) }
        return hmacSha256(cur, byteArrayOf(0x01))
    }

    fun open(mk: ByteArray, m: Rat2Message): ByteArray? = try {
        aesGcmDecrypt(m.ciphertext, hkdfSha256(mk, ByteArray(32), INFO_MSG, 32), m.header.encode())
    } catch (_: Exception) { null }

    /**
     * A message the sender of [senderState] could produce at index [n] of its current
     * sending chain, of any class: what a peer that ignores the content gate sends.
     */
    fun forge(senderState: ByteArray, cls: Rat2MessageClass, text: String, n: Int): Rat2Message =
        forgeRaw(senderState, byteArrayOf(cls.code) + text.encodeToByteArray(), n)

    /** As [forge] with the whole plaintext (class byte included) given as is. */
    fun forgeRaw(senderState: ByteArray, plain: ByteArray, n: Int): Rat2Message {
        val v = Rat2StateView.parse(senderState)
        val header = Rat2Header(v.selfPub, v.ownPk, v.pendingCt, v.prevSendN, n)
        val mk = messageKey(v.sendCk!!, v.sendN, n)
        return Rat2Message(header, aesGcmEncrypt(plain, hkdfSha256(mk, ByteArray(32), INFO_MSG, 32), header.encode()))
    }
}
