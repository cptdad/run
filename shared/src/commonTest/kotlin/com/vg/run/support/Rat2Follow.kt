package com.vg.run

import kotlin.test.assertIs

// RAT2 test support shared by the healing and the forward-secrecy oracles: a recorder of
// both sides' keys and messages, and a follower that re-derives one side's ratchet from a
// copy of its state with only the secrets it is given.

/** One event as one side saw it, in its processing order. */
internal class Rat2Event(val side: DoubleRatchet, val sent: Boolean, val m: Rat2Message, val label: String)

/**
 * Follows one side's ratchet from a copy of its state (named Alice below; either side works)
 * with the published rules: Rat2Kdf for a KEM step, the RAT1 combiner for a chain made without
 * one, the chain and message keys. [dh] computes any X25519 output (the "X25519 broken"
 * assumption); [kemSeeds] are the only ML-KEM seeds it may use. A copy taken at birth has no
 * remote key (Bob) and no peer kemPk yet.
 */
internal class Rat2Follower(
    copy: Rat2StateView,
    private val dh: (ByteArray, ByteArray) -> ByteArray,
    private val kemSeeds: Map<String, ByteArray>,
) {
    private var root: ByteArray? = copy.root
    private var selfPub = copy.selfPub
    private var remote: ByteArray? = copy.remote
    private var ownPk = copy.ownPk
    private var peerPk: ByteArray? = copy.peerPk
    private var sendCk: ByteArray? = copy.sendCk; private var sendBase = copy.sendN
    private var recvCk: ByteArray? = copy.recvCk; private var recvBase = copy.recvN
    private val skipped = copy.skipped.associate { (bytesToHex(it.pub) + ":" + it.n) to it.mk }

    private fun decaps(targetPk: ByteArray, ct: ByteArray): ByteArray? {
        val seed = kemSeeds[bytesToHex(targetPk)] ?: return null
        return (mlKem768Decaps(seed, ct) as MlKem768DecapsResult.Decapsulated).sharedSecret
    }

    private fun tryOpen(ck: ByteArray?, base: Int, m: Rat2Message): Boolean =
        ck != null && Rat2Math.open(Rat2Math.messageKey(ck, base, m.header.n), m) != null

    /** What the copy alone opens of a message from BEFORE the copy: only a held skipped key or a later index of a held chain. */
    fun openWithTheCopyAlone(m: Rat2Message, sent: Boolean): Boolean {
        val h = m.header
        skipped[bytesToHex(h.dhPub) + ":" + h.n]?.let { return Rat2Math.open(it, m) != null }
        val (ck, base, pub) = if (sent) Triple(sendCk, sendBase, selfPub) else Triple(recvCk, recvBase, remote)
        return pub != null && h.dhPub.contentEquals(pub) && h.n >= base && tryOpen(ck, base, m)
    }

    fun onAliceReceives(m: Rat2Message): Boolean {
        val h = m.header
        skipped[bytesToHex(h.dhPub) + ":" + h.n]?.let { return Rat2Math.open(it, m) != null }
        if (remote?.let { h.dhPub.contentEquals(it) } == true) return tryOpen(recvCk, recvBase, m)
        // Alice's receive half against this new peer key.
        val r = root
        val ct = h.kemCt
        if (ct == null) {
            // A chain the peer made without a KEM step: the RAT1 combiner, X25519 only.
            if (r == null) recvCk = null else {
                val (rk, ck) = DoubleRatchet.kdfRk(r, dh(selfPub, h.dhPub)); root = rk; recvCk = ck
            }
        } else {
            val k = decaps(ownPk, ct)
            if (r == null || k == null) {
                root = null; recvCk = null
            } else {
                val (rk, ck) = Rat2Kdf.step(r, dh(selfPub, h.dhPub), k, h.dhPub, selfPub, ownPk, ct)
                root = rk; recvCk = ck
            }
        }
        recvBase = 0; remote = h.dhPub; peerPk = h.kemPk
        return tryOpen(recvCk, recvBase, m)
    }

    fun onAliceSends(m: Rat2Message): Boolean {
        val h = m.header
        if (h.dhPub.contentEquals(selfPub)) return tryOpen(sendCk, sendBase, m)
        // Alice's send half: she encapsulated to the peer's key; only its seed opens it.
        selfPub = h.dhPub; ownPk = h.kemPk
        val r = root
        val ct = h.kemCt!!
        val target = peerPk
        val k = target?.let { decaps(it, ct) }
        val rem = remote
        if (r == null || k == null || target == null || rem == null) {
            root = null; sendCk = null
        } else {
            val (rk, ck) = Rat2Kdf.step(r, dh(selfPub, rem), k, selfPub, rem, target, ct)
            root = rk; sendCk = ck
        }
        sendBase = 0
        return tryOpen(sendCk, sendBase, m)
    }
}

/** Records both sides' keys and every message, from the point of view of each side. */
internal class Rat2Recorder(val p: Rat2Pair) {
    val x25519Privs = mutableMapOf<String, ByteArray>()
    val seeds = mutableMapOf<DoubleRatchet, MutableMap<String, ByteArray>>(p.alice to mutableMapOf(), p.bob to mutableMapOf())
    val events = mutableListOf<Rat2Event>()

    init { note() }

    fun note() {
        for (d in listOf(p.alice, p.bob)) {
            val v = Rat2StateView.parse(d.serialize())
            x25519Privs[bytesToHex(v.selfPub)] = v.selfPriv
            seeds.getValue(d)[bytesToHex(v.ownPk)] = v.ownSeed
        }
    }

    fun send(from: DoubleRatchet, cls: Rat2MessageClass, label: String): Rat2Message =
        Rat2Fixture.seal(from, cls, if (cls == Rat2MessageClass.KEY) "" else label).also {
            note(); events += Rat2Event(from, true, it, label)
        }

    fun get(to: DoubleRatchet, m: Rat2Message, label: String) {
        assertIs<Rat2DecryptResult.Opened>(to.decryptRat2(m)); note(); events += Rat2Event(to, false, m, label)
    }

    fun pass(from: DoubleRatchet, cls: Rat2MessageClass, label: String) =
        get(if (from === p.alice) p.bob else p.alice, send(from, cls, label), label)

    val dh: (ByteArray, ByteArray) -> ByteArray = { a, b ->
        val priv = x25519Privs[bytesToHex(a)] ?: x25519Privs.getValue(bytesToHex(b))
        x25519Ecdh(priv, if (x25519Privs.containsKey(bytesToHex(a))) b else a)
    }

    /** Runs a holder of [copy] (of [side]) over that side's events from index [from] on. */
    fun follow(side: DoubleRatchet, copy: Rat2StateView, from: Int, withSeeds: Map<String, ByteArray>): Map<String, Boolean> {
        val holder = Rat2Follower(copy, dh, withSeeds)
        return events.drop(from).filter { it.side === side }
            .associate { e -> e.label to (if (e.sent) holder.onAliceSends(e.m) else holder.onAliceReceives(e.m)) }
    }
}
