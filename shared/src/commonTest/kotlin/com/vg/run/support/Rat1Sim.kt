package com.vg.run

/**
 * Test-only: the 2.0 ratchet (RAT1, serialized state version 3) that 3.0 no longer runs.
 * 3.0 still READS a v1-v3 state (the upgrade in place, a 2.0 move bundle), so the upgrade
 * tests need v3 states with real history: chains in both directions, skipped keys, gaps.
 * This drives such a state the way a 2.0 app did and hands back a [DoubleRatchet]
 * deserialized from the bytes it wrote. Same KDFs, header and serialized form as the
 * removed engine; nothing here is reachable from production code.
 */
internal class Rat1Sim(state: DoubleRatchet) {
    /** The current state, re-read from the v3 bytes after every operation. */
    var state: DoubleRatchet = state
        private set

    class Message(val header: RatchetHeader, val ciphertext: ByteArray) {
        fun encodeWire(): ByteArray = header.encode() + ciphertext
    }

    private class Fields(
        var root: ByteArray, var selfPriv: ByteArray, var selfPub: ByteArray, var remote: ByteArray?,
        var sendCk: ByteArray?, var recvCk: ByteArray?, var sendN: Int, var recvN: Int, var prevSendN: Int,
        val skipped: LinkedHashMap<Pair<String, Int>, Pair<ByteArray, Long>>, var dhRecvSteps: Int,
    )

    fun encrypt(plaintext: ByteArray): Message {
        val f = parse()
        val ck = f.sendCk ?: throw RatchetException("no sending chain (responder must receive first)")
        val (nextCk, mk) = kdfCk(ck)
        f.sendCk = nextCk
        val header = RatchetHeader(f.selfPub.copyOf(), f.prevSendN, f.sendN)
        f.sendN += 1
        val encKey = hkdfSha256(mk, ByteArray(32), INFO_MSG, 32)
        val ct = aesGcmEncrypt(plaintext = plaintext, key = encKey, associatedData = header.encode())
        write(f)
        return Message(header, ct)
    }

    fun decrypt(header: RatchetHeader, ciphertext: ByteArray): ByteArray {
        val f = parse()
        f.skipped.remove(bytesToHex(header.dhPub) to header.n)?.let { (mk, _) ->
            val plain = open(mk, header, ciphertext)
            write(f)
            return plain
        }
        if (f.remote == null || !header.dhPub.contentEquals(f.remote)) {
            if (header.n < 0 || header.n > DoubleRatchet.MAX_SKIP) throw RatchetException("ratchet n out of range for a new chain")
            skip(f, header.pn)
            val retiringHex = f.remote?.let { bytesToHex(it) }
            val incomingHex = bytesToHex(header.dhPub)
            f.skipped.keys.filter { it.first != retiringHex && it.first != incomingHex }.forEach { f.skipped.remove(it) }
            f.dhRecvSteps += 1
            f.prevSendN = f.sendN; f.sendN = 0; f.recvN = 0
            f.remote = header.dhPub.copyOf()
            val (rk1, recvCk) = DoubleRatchet.kdfRk(f.root, x25519EcdhChecked(f.selfPriv, f.remote!!))
            f.root = rk1; f.recvCk = recvCk
            val fresh = x25519GenerateKeypair()
            f.selfPriv = fresh.privateKey; f.selfPub = fresh.publicKey
            val (rk2, sendCk) = DoubleRatchet.kdfRk(f.root, x25519EcdhChecked(f.selfPriv, f.remote!!))
            f.root = rk2; f.sendCk = sendCk
        }
        skip(f, header.n)
        val ck = f.recvCk ?: throw RatchetException("no receiving chain")
        val (nextCk, mk) = kdfCk(ck)
        f.recvCk = nextCk
        f.recvN += 1
        val plain = open(mk, header, ciphertext)
        write(f)
        return plain
    }

    fun receive(m: Message): ByteArray = decrypt(m.header, m.ciphertext)

    private fun skip(f: Fields, until: Int) {
        val ck = f.recvCk ?: return
        if (until - f.recvN > DoubleRatchet.MAX_SKIP) throw RatchetException("skip exceeds MAX_SKIP")
        val remoteHex = bytesToHex(f.remote ?: return)
        var cur = ck
        while (f.recvN < until) {
            val (nextCk, mk) = kdfCk(cur)
            cur = nextCk
            f.skipped[remoteHex to f.recvN] = mk to currentTimeMillis()
            f.recvN += 1
        }
        f.recvCk = cur
    }

    private fun open(mk: ByteArray, header: RatchetHeader, ciphertext: ByteArray): ByteArray {
        val encKey = hkdfSha256(mk, ByteArray(32), INFO_MSG, 32)
        return try {
            aesGcmDecrypt(ciphertext = ciphertext, key = encKey, associatedData = header.encode())
        } catch (e: Exception) {
            throw RatchetException("AEAD decrypt failed: ${e::class.simpleName}")
        }
    }

    private fun parse(): Fields {
        val b = state.serialize()
        require(b[0].toInt() == 3) { "Rat1Sim drives a v3 (2.0) state only" }
        val flags = b[1].toInt()
        var o = 2
        fun take(n: Int) = b.copyOfRange(o, o + n).also { o += n }
        fun int(): Int = take(4).let { ((it[0].toInt() and 0xFF) shl 24) or ((it[1].toInt() and 0xFF) shl 16) or ((it[2].toInt() and 0xFF) shl 8) or (it[3].toInt() and 0xFF) }
        fun long(): Long { var v = 0L; repeat(8) { v = (v shl 8) or (b[o + it].toLong() and 0xFF) }; o += 8; return v }
        val root = take(32); val priv = take(32); val pub = take(32)
        val remote = if (flags and 1 != 0) take(32) else null
        val send = if (flags and 2 != 0) take(32) else null
        val recv = if (flags and 4 != 0) take(32) else null
        val sN = int(); val rN = int(); val pN = int()
        val count = int()
        val sk = LinkedHashMap<Pair<String, Int>, Pair<ByteArray, Long>>()
        repeat(count) {
            val kp = take(32); val n = int(); val mk = take(32); val at = long()
            sk[bytesToHex(kp) to n] = mk to at
        }
        return Fields(root, priv, pub, remote, send, recv, sN, rN, pN, sk, int())
    }

    private fun write(f: Fields) {
        val parts = ArrayList<ByteArray>()
        var flags = 0
        if (f.remote != null) flags = flags or 1
        if (f.sendCk != null) flags = flags or 2
        if (f.recvCk != null) flags = flags or 4
        parts += byteArrayOf(3, flags.toByte())
        parts += f.root; parts += f.selfPriv; parts += f.selfPub
        f.remote?.let { parts += it }; f.sendCk?.let { parts += it }; f.recvCk?.let { parts += it }
        parts += int4(f.sendN); parts += int4(f.recvN); parts += int4(f.prevSendN)
        parts += int4(f.skipped.size)
        for ((id, v) in f.skipped) {
            parts += hexBytes(id.first); parts += int4(id.second); parts += v.first; parts += long8(v.second)
        }
        parts += int4(f.dhRecvSteps)
        val out = ByteArray(parts.sumOf { it.size })
        var o = 0
        for (p in parts) { p.copyInto(out, o); o += p.size }
        state = DoubleRatchet.deserialize(out)
    }

    private companion object {
        val INFO_MSG = "run-dr-msg-v1".encodeToByteArray()
        fun kdfCk(ck: ByteArray): Pair<ByteArray, ByteArray> =
            hmacSha256(ck, byteArrayOf(0x02)) to hmacSha256(ck, byteArrayOf(0x01))
        fun int4(v: Int) = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())
        fun long8(v: Long) = ByteArray(8) { (v ushr (56 - 8 * it)).toByte() }
        fun hexBytes(s: String) = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
    }
}
