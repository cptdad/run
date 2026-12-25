package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Forward secrecy of RAT2 as an oracle over a recorded conversation (both first speakers).
//
//  1. A recording relay that later obtains the full state of BOTH sides (a seized pair of
//     phones) opens no earlier message: no chain key, skipped key or message key in either
//     state reaches back. Control: the same attempt opens a message sent after the seizure.
//  2. With every X25519 private key of both sides revealed, at every point of the
//     conversation (the "X25519 broken" assumption), the attacker follows each side's
//     ratchet from its BIRTH state with the published rules. Every value of a birth state
//     except its ML-KEM seed follows from X25519 keys and the QR halves (bootstrap v3), so
//     that copy minus the seed is exactly what such an attacker has. Without any ML-KEM
//     secret no content message opens. Control: handed every ML-KEM seed, the same
//     follower opens every message, so the closure comes from the ML-KEM secrets and not
//     from a gap in the model.
//
// Builds on the healing model (Rat2HealingTest, support/Rat2Follow.kt), which covers a copy
// of ONE side taken mid-conversation; this file covers the earlier-messages direction.
// ---------------------------------------------------------------------------
class Rat2ForwardSecrecyTest {

    private val KEY = Rat2MessageClass.KEY
    private val ANNOUNCE = Rat2MessageClass.ANNOUNCE
    private val CONTENT = Rat2MessageClass.CONTENT

    private class Conversation(
        val r: Rat2Recorder, val p: Rat2Pair,
        val birthAlice: Rat2StateView, val birthBob: Rat2StateView,
        val contentLabels: Set<String>,
    )

    /** Birth, the handshake to readiness, then content over several chains in both directions. */
    private fun conversation(aliceFirst: Boolean): Conversation {
        val p = Rat2Fixture.qr()
        val birthAlice = Rat2StateView.parse(p.alice.serialize())
        val birthBob = Rat2StateView.parse(p.bob.serialize())
        val r = Rat2Recorder(p)
        r.pass(if (aliceFirst) p.alice else p.bob, ANNOUNCE, "announce")
        var k = 0
        while (true) {
            val owing = listOf(p.alice, p.bob).firstOrNull { it.rat2Status()!!.pendingKeyMessage } ?: break
            check(++k <= 16) { "key messages do not stop" }
            r.pass(owing, KEY, "key$k")
        }
        check(p.alice.rat2Status()!!.sendChainContentReady && p.bob.rat2Status()!!.sendChainContentReady)
        val content = mutableSetOf<String>()
        repeat(3) { round ->
            for ((side, name) in listOf(p.alice to "a", p.bob to "b")) {
                repeat(2) { i ->
                    val label = "$name$round.$i"
                    r.pass(side, CONTENT, label); content += label
                }
            }
        }
        return Conversation(r, p, birthAlice, birthBob, content)
    }

    /** Every key the [state] holds that could open [m]: its chains at m's index, and its skipped keys. */
    private fun opensWith(state: Rat2StateView, m: Rat2Message): Boolean {
        val n = m.header.n
        for ((ck, base) in listOf(state.sendCk to state.sendN, state.recvCk to state.recvN)) {
            if (ck != null && n >= base && Rat2Math.open(Rat2Math.messageKey(ck, base, n), m) != null) return true
        }
        return state.skipped.any { Rat2Math.open(it.mk, m) != null }
    }

    @Test
    fun theLaterStatesOfBothSides_openNoEarlierMessage() {
        if (!mlKemUp()) return
        for (aliceFirst in listOf(true, false)) {
            val c = conversation(aliceFirst)
            val seizedAlice = Rat2StateView.parse(c.p.alice.serialize())
            val seizedBob = Rat2StateView.parse(c.p.bob.serialize())
            assertTrue(c.r.events.isNotEmpty())
            for (e in c.r.events) {
                assertFalse(opensWith(seizedAlice, e.m) || opensWith(seizedBob, e.m),
                    "${e.label} opened from a later state (aliceFirst=$aliceFirst)")
            }
            // Control: the attempt itself works — a message sent after the seizure opens.
            val later = c.r.send(c.p.alice, CONTENT, "later")
            assertTrue(opensWith(seizedAlice, later), "control (aliceFirst=$aliceFirst)")
        }
    }

    @Test
    fun everyX25519KeyRevealed_earlierContentStaysClosed_withoutTheMlKemSecrets() {
        if (!mlKemUp()) return
        for (aliceFirst in listOf(true, false)) {
            val c = conversation(aliceFirst)
            val allSeeds = c.r.seeds.getValue(c.p.alice) + c.r.seeds.getValue(c.p.bob)
            for ((side, birth) in listOf(c.p.alice to c.birthAlice, c.p.bob to c.birthBob)) {
                val without = c.r.follow(side, birth, 0, emptyMap())
                val contentOpened = without.filter { it.key in c.contentLabels && it.value }.keys
                assertEquals(emptySet(), contentOpened,
                    "content opened with X25519 alone (aliceFirst=$aliceFirst, ${if (side === c.p.alice) "alice" else "bob"})")
                assertTrue(without.keys.any { it in c.contentLabels }, "the follower saw content events")
                val with = c.r.follow(side, birth, 0, allSeeds)
                assertEquals(with.keys.associateWith { true }, with,
                    "control: every message opens with every seed (aliceFirst=$aliceFirst)")
            }
        }
    }

    @Test
    fun aMessageStillInFlight_isTheOnlyEarlierMessageTheLaterStatesOpen() {
        if (!mlKemUp()) return
        for (aliceFirst in listOf(true, false)) {
            val c = conversation(aliceFirst)
            // Bob sends two; only the second arrives, so Alice holds the first one's skipped key.
            val inFlight = c.r.send(c.p.bob, CONTENT, "in flight")
            val delivered = c.r.send(c.p.bob, CONTENT, "delivered")
            c.r.get(c.p.alice, delivered, "delivered")
            assertTrue(c.p.alice.skippedKeyCount() >= 1, "a skipped key is held")
            val seizedAlice = Rat2StateView.parse(c.p.alice.serialize())
            val seizedBob = Rat2StateView.parse(c.p.bob.serialize())
            assertTrue(opensWith(seizedAlice, inFlight), "the held key opens the in-flight message (aliceFirst=$aliceFirst)")
            for (e in c.r.events) {
                if (e.label == "in flight") continue
                assertFalse(opensWith(seizedAlice, e.m) || opensWith(seizedBob, e.m),
                    "${e.label} opened from a later state (aliceFirst=$aliceFirst)")
            }
        }
    }

    @Test
    fun theStepMixesTheKemSecret_aWrongKemSecretFollowsNothing() {
        if (!mlKemUp()) return
        // Rat2Kdf.step on two inputs that differ only in the KEM shared secret.
        val root = generateSecureRandom(32); val dh = generateSecureRandom(32)
        val sPub = generateSecureRandom(32); val rPub = generateSecureRandom(32)
        val pk = generateSecureRandom(32); val ct = generateSecureRandom(32)
        val k1 = generateSecureRandom(32); val k2 = generateSecureRandom(32)
        fun step(k: ByteArray) = Rat2Kdf.step(root.copyOf(), dh.copyOf(), k.copyOf(), sPub, rPub, pk, ct)
        val (rk1, ck1) = step(k1); val (rk1b, ck1b) = step(k1); val (rk2, ck2) = step(k2)
        assertTrue(rk1.contentEquals(rk1b) && ck1.contentEquals(ck1b), "control: the step is deterministic")
        assertFalse(rk1.contentEquals(rk2), "the root key depends on the KEM secret")
        assertFalse(ck1.contentEquals(ck2), "the chain key depends on the KEM secret")
        // A follower holding every X25519 key and a WRONG secret for every ML-KEM key opens no content.
        for (aliceFirst in listOf(true, false)) {
            val c = conversation(aliceFirst)
            val allSeeds = c.r.seeds.getValue(c.p.alice) + c.r.seeds.getValue(c.p.bob)
            val wrongSeeds = allSeeds.mapValues { generateSecureRandom(ML_KEM_768_SEED_BYTES) }
            for ((side, birth) in listOf(c.p.alice to c.birthAlice, c.p.bob to c.birthBob)) {
                val wrong = c.r.follow(side, birth, 0, wrongSeeds)
                assertTrue(wrong.keys.any { it in c.contentLabels }, "the follower saw content events")
                assertEquals(emptySet(), wrong.filter { it.key in c.contentLabels && it.value }.keys,
                    "content opened with wrong KEM secrets (aliceFirst=$aliceFirst)")
            }
        }
    }
}
