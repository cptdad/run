package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Healing of RAT2 against an attacker who holds a full copy of ONE side's state taken at
// time T, has recorded every message, and can compute every X25519 output (the "quantum
// computer" assumption, modelled by handing it the X25519 private keys of BOTH sides at
// every point of the conversation). What it does NOT get: any ML-KEM seed other than the
// one in the copy. It then follows the copied side's ratchet with the published rules
// (Rat2Kdf, the RAT1 combiner, the chain and message keys) and tries every later message.
//
// Expected (build spec 13.2, "Healing"): it opens the rest of the copied side's current
// receiving and sending chains, its skipped keys, and the peer's NEXT chain (encapsulated
// to the key whose seed is in the copy); the copied side's next sending chain (encapsulated
// to the peer's fresh key) and everything after are closed. Control runs that also hand it
// the peer's seeds (then all seeds) open exactly the extra messages those seeds decide, so
// the closure comes from the ML-KEM secrets and not from a gap in the model.
// ---------------------------------------------------------------------------
class Rat2HealingTest {

    private val KEY = Rat2MessageClass.KEY
    private val CONTENT = Rat2MessageClass.CONTENT

    @Test
    fun aCopyOfOneSideOpensOnlyUntilThatSidesNextSendingChain_evenWithX25519Broken() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        val alice = p.alice; val bob = p.bob
        val r = Rat2Recorder(p)

        // Handshake (Alice first), then traffic up to T.
        r.pass(alice, Rat2MessageClass.ANNOUNCE, "announce")
        r.pass(bob, KEY, "k1")
        r.pass(alice, KEY, "k2")
        val d1a = r.send(bob, CONTENT, "d1a")                     // withheld by the relay until after T
        r.pass(bob, CONTENT, "d1")
        val eventsBeforeT = r.events.size

        // T: the attacker copies Alice's whole state.
        val copy = Rat2StateView.parse(alice.serialize())

        r.pass(bob, CONTENT, "d2")                                // Bob's chain Alice is receiving on at T
        r.pass(alice, CONTENT, "c2")                              // Alice's sending chain at T
        r.get(alice, d1a, "d1a")                                  // a skipped key held at T
        r.pass(bob, CONTENT, "d3")                                // Bob's next chain: to Alice's key in the copy
        r.pass(alice, CONTENT, "c3")                              // Alice's next chain: to Bob's fresh key
        r.pass(bob, CONTENT, "d4")
        r.pass(alice, CONTENT, "c4")

        val own = mapOf(bytesToHex(copy.ownPk) to copy.ownSeed)
        val withCopyOnly = r.follow(alice, copy, eventsBeforeT, own)
        assertEquals(
            mapOf("d2" to true, "c2" to true, "d1a" to true, "d3" to true, "c3" to false, "d4" to false, "c4" to false),
            withCopyOnly,
        )
        // Controls. With Bob's seeds as well, exactly c3 (Alice's encapsulation to Bob's fresh
        // key) opens too; d4 is Bob's encapsulation to a key Alice made after T. With every
        // seed of both sides the whole conversation opens.
        assertEquals(withCopyOnly + ("c3" to true), r.follow(alice, copy, eventsBeforeT, r.seeds.getValue(bob) + own))
        val all = r.seeds.getValue(alice) + r.seeds.getValue(bob)
        assertEquals(withCopyOnly.keys.associateWith { true }, r.follow(alice, copy, eventsBeforeT, all))

        // Messages from BEFORE the copy stay closed to it, both directions, except a held
        // skipped key (d1a, withheld until after T, is the only one).
        val holder = Rat2Follower(copy, r.dh, all)
        for (e in r.events.take(eventsBeforeT).filter { it.side === alice }) {
            assertEquals(false, holder.openWithTheCopyAlone(e.m, e.sent), "pre-copy ${e.label}")
        }
        assertEquals(true, Rat2Follower(copy, r.dh, all).openWithTheCopyAlone(d1a, sent = false))
    }

    /**
     * A copy of Bob taken right after his first step, while he still holds his QR-committed
     * KEM seed (his first receive had no kemCt, so the seed survives the step), for both
     * first speakers. The copy opens Bob's current sending chain and Alice's next chain
     * (encapsulated to that seed), and nothing after: Bob's next sending chain encapsulates
     * to Alice's fresh key.
     */
    @Test
    fun aCopyHoldingTheQrCommittedSeedAcrossAStep_healsAfterOneMoreChain_bothFirstSpeakers() {
        if (!mlKemUp()) return
        for (aliceFirst in listOf(true, false)) {
            val p = Rat2Fixture.qr()
            val alice = p.alice; val bob = p.bob
            val r = Rat2Recorder(p)
            if (aliceFirst) {
                r.pass(alice, Rat2MessageClass.ANNOUNCE, "announce")
            } else {
                r.pass(bob, Rat2MessageClass.ANNOUNCE, "announce")
                r.pass(alice, KEY, "a0")
            }
            val copy = Rat2StateView.parse(bob.serialize())
            assertTrue(copy.ownPk.contentEquals(p.bobPk), "Bob still holds his QR-committed key after his first step")
            val from = r.events.size
            r.pass(bob, KEY, "k1")                                    // Bob's sending chain in the copy
            r.pass(alice, KEY, "k2")                                  // Alice's next chain: to the QR-committed key
            r.pass(bob, CONTENT, "d1")                                // Bob's next chain: to Alice's fresh key
            r.pass(alice, CONTENT, "c1")
            r.pass(bob, CONTENT, "d2")
            val own = mapOf(bytesToHex(copy.ownPk) to copy.ownSeed)
            val expected = mapOf("k1" to true, "k2" to true, "d1" to false, "c1" to false, "d2" to false)
            assertEquals(expected, r.follow(bob, copy, from, own), "aliceFirst=$aliceFirst")
            val all = r.seeds.getValue(alice) + r.seeds.getValue(bob)
            assertEquals(expected.keys.associateWith { true }, r.follow(bob, copy, from, all), "control, aliceFirst=$aliceFirst")
        }
    }
}
