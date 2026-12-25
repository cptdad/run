package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The RAT2 state machine (build spec 13.1, 13.4, 13.9): births and upgrades, the key-message
// rule, the content gate, the no-kemCt rule, the first-peer-key checks, loss / reordering
// across KEM steps, the all-or-nothing decrypt, the work budget and the large-gap rule.
// Pure: no relay, no vault.
// ---------------------------------------------------------------------------
class DoubleRatchetRat2Test {

    private val KEY = Rat2MessageClass.KEY
    private val ANNOUNCE = Rat2MessageClass.ANNOUNCE
    private val CONTENT = Rat2MessageClass.CONTENT

    private fun opened(r: Rat2DecryptResult): Rat2DecryptResult.Opened = assertIs<Rat2DecryptResult.Opened>(r)
    private fun text(r: Rat2DecryptResult) = opened(r).payload.decodeToString()
    private fun refusal(r: Rat2DecryptResult) = assertIs<Rat2DecryptResult.Refused>(r).reason
    private fun sendRefusal(r: Rat2EncryptResult) = assertIs<Rat2EncryptResult.Refused>(r).reason
    private fun status(d: DoubleRatchet) = d.rat2Status()!!

    /** Asserts [block] refuses with [reason] and leaves [d]'s serialized state unchanged. */
    private fun assertRefusedUnchanged(d: DoubleRatchet, reason: Rat2Refusal, block: () -> Rat2DecryptResult) {
        val before = d.serialize()
        assertEquals(reason, refusal(block()))
        assertContentEquals(before, d.serialize(), "a refused decrypt moved the state ($reason)")
    }

    // --- births and the key-message rule -------------------------------------------------

    /**
     * One QR pairing per role assignment of side A and per announcing side. Returns the
     * number of messages before both directions were content-ready with no user traffic.
     */
    private fun handshake(aIsBob: Boolean, aAnnounces: Boolean): Int {
        val p = V3PairingFixture.pairWithAAs(aIsBob)
        val ka = Rat2Fixture.kemKey(); val kb = Rat2Fixture.kemKey()
        val a = p.a.ratchet; val b = p.b.ratchet
        assertSame(Rat2BirthResult.Done, a.adoptRat2Pairing(ka.seed, ka.encapsulationKey, sha256(kb.encapsulationKey)))
        assertSame(Rat2BirthResult.Done, b.adoptRat2Pairing(kb.seed, kb.encapsulationKey, sha256(ka.encapsulationKey)))
        val net = Rat2Net(a, b)
        for (d in listOf(a, b)) assertEquals(Rat2SendRefusal.NOT_CONTENT_READY, sendRefusal(d.encryptRat2(CONTENT, byteArrayOf(1))))

        val announcer = if (aAnnounces) a else b
        val first = net.send(announcer, ANNOUNCE, "inbox")
        assertEquals(Rat2Sizes.HEADER_WITHOUT_CT, first.header.encodedSize(), "a first chain carries no kemCt")
        assertEquals("inbox", text(net.deliver(net.other(announcer), first)))
        net.settle()
        assertTrue(net.contentReadyBothWays(), "not content-ready after the key messages")
        for (d in listOf(a, b)) {
            val s = status(d)
            assertTrue(s.kemSelfMixed && s.kemPeerMixed && !s.pendingKeyMessage)
        }
        val handshakeMessages = net.messages
        // Content flows both ways, and stays quiet afterwards (nothing more is owed).
        assertEquals("hi", text(net.deliver(b, net.send(a, CONTENT, "hi"))))
        assertEquals("yo", text(net.deliver(a, net.send(b, CONTENT, "yo"))))
        assertEquals(0, net.settle())
        return handshakeMessages
    }

    @Test
    fun aliceAnnouncesFirst_contentReadyAfterThreeMessages_inBothRoleAssignments() {
        if (!mlKemUp()) return
        // A is Alice and announces; A is Bob and B (Alice) announces.
        assertEquals(3, handshake(aIsBob = false, aAnnounces = true))
        assertEquals(3, handshake(aIsBob = true, aAnnounces = false))
    }

    @Test
    fun bobAnnouncesOnHisPreChain_contentReadyAfterFourMessages_inBothRoleAssignments() {
        if (!mlKemUp()) return
        // Bob's pre-chain is not stepped on by Alice, so Alice must answer on her first chain
        // before Bob can make his first KEM step: announce + 3 key messages, and no fewer is
        // possible without a KEM mix outside a DH step.
        assertEquals(4, handshake(aIsBob = true, aAnnounces = true))
        assertEquals(4, handshake(aIsBob = false, aAnnounces = false))
    }

    @Test
    fun keyMessageRule_stepByStep_aliceFirst() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        val net = Rat2Net(p.alice, p.bob)
        opened(net.deliver(p.bob, net.send(p.alice, ANNOUNCE)))
        // Bob's step mixed his own encapsulation for the first time: one key message owed.
        assertTrue(status(p.bob).pendingKeyMessage && status(p.bob).kemSelfMixed && !status(p.bob).kemPeerMixed)
        assertFalse(status(p.bob).sendChainContentReady)
        val bobKey = net.send(p.bob, KEY)
        assertEquals(Rat2Sizes.HEADER_WITH_CT, bobKey.header.encodedSize())
        assertContentEquals(p.bobPk, bobKey.header.kemPk, "Bob's QR-committed key must ride his first stepped chain")
        assertFalse(status(p.bob).pendingKeyMessage, "encrypting the key message clears the flag")
        opened(net.deliver(p.alice, bobKey))
        val a = status(p.alice)
        assertTrue(a.kemSelfMixed && a.kemPeerMixed && a.sendChainContentReady && a.pendingKeyMessage)
        assertFalse(a.recvChainContentReady, "Bob's first stepped chain was derived before Alice's encapsulation")
        opened(net.deliver(p.bob, net.send(p.alice, KEY)))
        assertTrue(status(p.bob).recvChainContentReady && status(p.bob).sendChainContentReady)
        assertFalse(status(p.bob).pendingKeyMessage)
    }

    @Test
    fun contentBeforeReadiness_isRefusedOnSend_andFlaggedOnReceive() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        // Bob's pre-chain (never content-ready): a peer ignoring the gate sends content on it.
        val forged = Rat2Math.forge(p.bob.serialize(), CONTENT, "too early", n = 0)
        val before = p.alice.serialize()
        assertSame(Rat2DecryptResult.NotContentReady, p.alice.decryptRat2(forged))
        assertFalse(before.contentEquals(p.alice.serialize()), "an authenticated message uses its key up")
        assertTrue(status(p.alice).pendingKeyMessage, "an authenticated message on a non-ready pairing asks for a key message")
        assertEquals(Rat2SendRefusal.NOT_CONTENT_READY, sendRefusal(p.alice.encryptRat2(CONTENT, byteArrayOf(1))))
        // Key and announce are allowed on any chain; a key message carries zero fill only, so it
        // can never carry content on a chain that is not content-ready.
        assertIs<Rat2EncryptResult.Sealed>(p.alice.encryptRat2(ANNOUNCE, byteArrayOf(1)))
        assertEquals(Rat2SendRefusal.KEY_MESSAGE_NOT_EMPTY, sendRefusal(p.alice.encryptRat2(KEY, byteArrayOf(0, 1, 0))))
        assertEquals(Rat2SendRefusal.KEY_MESSAGE_NOT_EMPTY, sendRefusal(p.alice.encryptRat2(KEY, ByteArray(Rat2Sizes.MAX_PLAINTEXT_BYTES))))
        assertIs<Rat2EncryptResult.Sealed>(p.alice.encryptRat2(KEY, ByteArray(2000)))
    }

    @Test
    fun aLostKeyMessage_isRecoveredByTheNextMessageOfEitherSide() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        val net = Rat2Net(p.alice, p.bob)
        opened(net.deliver(p.bob, net.send(p.alice, ANNOUNCE)))
        net.send(p.bob, KEY)                       // lost by the relay
        assertFalse(status(p.bob).pendingKeyMessage)
        // Alice cannot send content; her next message (a key message instead) reaches Bob,
        // whose chain is not ready, so he owes another key message: the exchange restarts.
        opened(net.deliver(p.bob, net.send(p.alice, KEY)))
        assertTrue(status(p.bob).pendingKeyMessage)
        net.settle()
        assertTrue(net.contentReadyBothWays())
    }

    @Test
    fun crossingAnnounces_terminate_andEndContentReady() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        val net = Rat2Net(p.alice, p.bob)
        val fromA = net.send(p.alice, ANNOUNCE)
        val fromB = net.send(p.bob, ANNOUNCE)
        opened(net.deliver(p.bob, fromA)); opened(net.deliver(p.alice, fromB))
        assertTrue(net.settle() <= 4)
        assertTrue(net.contentReadyBothWays())
    }

    // --- the first peer kemPk -------------------------------------------------------------

    @Test
    fun aFirstPeerKeyThatDoesNotMatchTheQrHash_isRefused_withNoStateChange() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr(wrongHashAtBob = true)
        val announce = Rat2Fixture.seal(p.alice, ANNOUNCE)
        assertRefusedUnchanged(p.bob, Rat2Refusal.PEER_KEY_MISMATCH) { p.bob.decryptRat2(announce) }
        // The same on the in-chain path (Alice reading Bob's pre-chain against a wrong h).
        val q = V3PairingFixture.pair()
        val ka = Rat2Fixture.kemKey(); val kb = Rat2Fixture.kemKey()
        q.alice.ratchet.adoptRat2Pairing(ka.seed, ka.encapsulationKey, sha256(Rat2Fixture.kemKey().encapsulationKey))
        q.bob.ratchet.adoptRat2Pairing(kb.seed, kb.encapsulationKey, sha256(ka.encapsulationKey))
        val pre = Rat2Fixture.seal(q.bob.ratchet, ANNOUNCE)
        assertRefusedUnchanged(q.alice.ratchet, Rat2Refusal.PEER_KEY_MISMATCH) { q.alice.ratchet.decryptRat2(pre) }
    }

    @Test
    fun introductionForm_rightKeyWorks_wrongKeyIsRefused_withNoStateChange() {
        if (!mlKemUp()) return
        val good = Rat2Fixture.introduction()
        val net = Rat2Net(good.alice, good.bob)
        opened(net.deliver(good.bob, net.send(good.alice, ANNOUNCE)))
        net.settle()
        assertTrue(net.contentReadyBothWays())

        val bad = Rat2Fixture.introduction(wrongKeyAtBob = true)
        val announce = Rat2Fixture.seal(bad.alice, ANNOUNCE)
        assertRefusedUnchanged(bad.bob, Rat2Refusal.PEER_KEY_MISMATCH) { bad.bob.decryptRat2(announce) }
    }

    @Test
    fun aNewPeerKeyBeforeThisSideEncapsulatedToTheOldOne_isRefused() {
        if (!mlKemUp()) return
        // Bob speaks first: Alice holds Bob's h-checked key but has not encapsulated to it.
        // A step that brings a different key (what a quantum attacker who filmed both codes
        // could forge) must be refused, or Alice would encapsulate to the attacker.
        val p = Rat2Fixture.qr()
        opened(p.alice.decryptRat2(Rat2Fixture.seal(p.bob, ANNOUNCE)))
        val honestKey = Rat2Fixture.seal(p.alice, KEY)
        opened(p.bob.decryptRat2(honestKey))
        val bobStep = Rat2Fixture.seal(p.bob, KEY)
        val swapped = Rat2Message(
            Rat2Header(bobStep.header.dhPub, Rat2Fixture.kemKey().encapsulationKey, bobStep.header.kemCt, bobStep.header.pn, bobStep.header.n),
            bobStep.ciphertext,
        )
        assertRefusedUnchanged(p.alice, Rat2Refusal.PEER_KEY_UNVOUCHED) { p.alice.decryptRat2(swapped) }
        opened(p.alice.decryptRat2(bobStep))
    }

    @Test
    fun birthRefusals_areValues_andChangeNothing() {
        if (!mlKemUp()) return
        val p = V3PairingFixture.pair()
        val k = Rat2Fixture.kemKey()
        val bad = k.encapsulationKey.copyOf().also { it[0] = 0xFF.toByte(); it[1] = 0xFF.toByte() }
        assertEquals(Rat2BirthRefusal.MALFORMED_INPUT,
            assertIs<Rat2BirthResult.Refused>(p.alice.ratchet.adoptRat2Pairing(k.seed, bad, ByteArray(32))).reason)
        assertEquals(Rat2BirthRefusal.MALFORMED_INPUT,
            assertIs<Rat2BirthResult.Refused>(p.alice.ratchet.adoptRat2Pairing(k.seed, k.encapsulationKey, ByteArray(31))).reason)
        assertEquals(Rat2BirthRefusal.MALFORMED_INPUT,
            assertIs<Rat2BirthResult.Refused>(p.alice.ratchet.adoptRat2Introduction(k.seed, k.encapsulationKey, bad)).reason)
        assertFalse(p.alice.ratchet.isRat2())
        // A state that has already been used is not a birth.
        val used = Rat1Sim(p.alice.ratchet).also { it.encrypt(byteArrayOf(1)) }.state
        assertEquals(Rat2BirthRefusal.NOT_FRESH,
            assertIs<Rat2BirthResult.Refused>(used.adoptRat2Pairing(k.seed, k.encapsulationKey, ByteArray(32))).reason)
        assertSame(Rat2BirthResult.Done, p.bob.ratchet.adoptRat2Pairing(k.seed, k.encapsulationKey, ByteArray(32)))
        val k2 = Rat2Fixture.kemKey()
        assertEquals(Rat2BirthRefusal.ALREADY_RAT2,
            assertIs<Rat2BirthResult.Refused>(p.bob.ratchet.adoptRat2Introduction(k2.seed, k2.encapsulationKey, k2.encapsulationKey)).reason)
        assertEquals(Rat2BirthRefusal.ALREADY_RAT2, assertIs<Rat2BirthResult.Refused>(p.bob.ratchet.upgradeToRat2()).reason)
        assertEquals(Rat2Birth.QR_PAIRING, status(p.bob.ratchet).birth)
        // And RAT2 operations on a RAT1 / v3 state.
        val v3 = V3PairingFixture.pair().alice.ratchet
        assertEquals(Rat2SendRefusal.NOT_RAT2_STATE, sendRefusal(v3.encryptRat2(KEY, ByteArray(0))))
        assertEquals(Rat2Refusal.NOT_RAT2_STATE, refusal(v3.decryptRat2(Rat2Fixture.seal(p.bob.ratchet, KEY))))
        assertNull(v3.rat2Status())
    }

    // --- loss, reordering, duplicates across KEM steps ------------------------------------

    /** A content-ready pairing. */
    private fun ready(): Rat2Pair {
        val p = Rat2Fixture.qr()
        val net = Rat2Net(p.alice, p.bob)
        opened(net.deliver(p.bob, net.send(p.alice, ANNOUNCE)))
        net.settle()
        check(net.contentReadyBothWays())
        return p
    }

    @Test
    fun aNewChainsLaterMessageArrivingFirst_takesTheStep_andTheEarlierOnesOpenFromSkippedKeys() {
        if (!mlKemUp()) return
        val p = ready()
        opened(p.bob.decryptRat2(Rat2Fixture.seal(p.alice, CONTENT, "c")))   // Bob steps
        val m = (0 until 4).map { Rat2Fixture.seal(p.bob, CONTENT, "m$it") }
        assertTrue(m.all { it.header.kemCt != null && it.header.kemCt!!.contentEquals(m[0].header.kemCt!!) },
            "every message of a chain repeats its kemCt")
        assertEquals("m3", text(p.alice.decryptRat2(Rat2Fixture.viaWire(m[3]))))        // the step, from message 3
        for (i in listOf(1, 0, 2)) {
            val r = opened(p.alice.decryptRat2(Rat2Fixture.viaWire(m[i])))
            assertEquals("m$i", r.payload.decodeToString())
            assertTrue(r.fromSkippedKey)
            assertEquals(CONTENT, r.messageClass, "a skipped key of a ready chain stays ready")
        }
        // A lost message across the NEXT step too: Alice answers, Bob's next chain's first
        // message is lost, its second takes the step.
        opened(p.bob.decryptRat2(Rat2Fixture.seal(p.alice, CONTENT, "c2")))
        Rat2Fixture.seal(p.bob, CONTENT, "lost")
        assertEquals("after", text(p.alice.decryptRat2(Rat2Fixture.seal(p.bob, CONTENT, "after"))))
    }

    @Test
    fun skippedKeysKeepTheirChainsFlag_notReadyStaysNotReady() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        // Bob's pre-chain: index 0 an announce, index 1 forged content; deliver 1 first.
        val announce = Rat2Fixture.seal(p.bob, ANNOUNCE, "inbox")
        val early = Rat2Math.forge(p.bob.serialize(), CONTENT, "early", n = 1)
        val content0 = Rat2Math.forge(p.bob.serialize(), CONTENT, "x", n = 2)
        assertSame(Rat2DecryptResult.NotContentReady, p.alice.decryptRat2(content0))   // skips 0 and 1
        assertSame(Rat2DecryptResult.NotContentReady, p.alice.decryptRat2(early))      // from a skipped key
        val r = opened(p.alice.decryptRat2(announce))
        assertTrue(r.fromSkippedKey); assertEquals(ANNOUNCE, r.messageClass)
    }

    @Test
    fun duplicates_failAndChangeNothing() {
        if (!mlKemUp()) return
        val p = ready()
        val step = Rat2Fixture.seal(p.alice, CONTENT, "once")
        opened(p.bob.decryptRat2(step))
        assertRefusedUnchanged(p.bob, Rat2Refusal.DUPLICATE_OR_EXPIRED) { p.bob.decryptRat2(step) }
        val next = Rat2Fixture.seal(p.alice, CONTENT, "twice")
        opened(p.bob.decryptRat2(next))
        assertRefusedUnchanged(p.bob, Rat2Refusal.DUPLICATE_OR_EXPIRED) { p.bob.decryptRat2(next) }
        // A skipped key used once is gone.
        val a = Rat2Fixture.seal(p.alice, CONTENT, "a"); val b = Rat2Fixture.seal(p.alice, CONTENT, "b")
        opened(p.bob.decryptRat2(b)); opened(p.bob.decryptRat2(a))
        assertRefusedUnchanged(p.bob, Rat2Refusal.DUPLICATE_OR_EXPIRED) { p.bob.decryptRat2(a) }
    }

    // --- all or nothing --------------------------------------------------------------------

    @Test
    fun everyFailedDecrypt_leavesTheSerializedStateByteForByte() {
        if (!mlKemUp()) return
        val p = ready()
        opened(p.bob.decryptRat2(Rat2Fixture.seal(p.alice, CONTENT, "c")))
        val good = Rat2Fixture.seal(p.bob, CONTENT, "step")      // a step message for Alice
        val h = good.header
        val other = Rat2Fixture.kemKey().encapsulationKey
        val otherCt = (mlKem768Encaps(other) as MlKem768EncapsResult.Encapsulated).ciphertext
        val tampered = good.ciphertext.copyOf().also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }

        // Tampered body: the KEM step and both DH halves run, then the AEAD fails.
        assertRefusedUnchanged(p.alice, Rat2Refusal.AEAD_FAILED) { p.alice.decryptRat2(Rat2Message(h, tampered)) }
        // A swapped kemCt: decapsulation gives a pseudorandom K (implicit rejection), no error.
        assertRefusedUnchanged(p.alice, Rat2Refusal.AEAD_FAILED) {
            p.alice.decryptRat2(Rat2Message(Rat2Header(h.dhPub, h.kemPk, otherCt, h.pn, h.n), good.ciphertext))
        }
        // A swapped kemPk (Alice has encapsulated to Bob's previous key, so it passes the
        // vouch rule and reaches the KEM step) fails at the AEAD.
        assertRefusedUnchanged(p.alice, Rat2Refusal.AEAD_FAILED) {
            p.alice.decryptRat2(Rat2Message(Rat2Header(h.dhPub, other, h.kemCt, h.pn, h.n), good.ciphertext))
        }
        // A header whose flags lie (the kemCt dropped): refused before any crypto.
        assertRefusedUnchanged(p.alice, Rat2Refusal.STEP_WITHOUT_KEM) {
            p.alice.decryptRat2(Rat2Message(Rat2Header(h.dhPub, h.kemPk, null, h.pn, h.n), good.ciphertext))
        }
        // A forged step from nobody: random dhPub, random kemCt, junk body.
        assertRefusedUnchanged(p.alice, Rat2Refusal.AEAD_FAILED) {
            p.alice.decryptRat2(Rat2Message(
                Rat2Header(x25519GenerateKeypair().publicKey, h.kemPk, generateSecureRandom(1088), 0, 0),
                generateSecureRandom(40),
            ))
        }
        // A changed counter in the header (AAD).
        assertRefusedUnchanged(p.alice, Rat2Refusal.AEAD_FAILED) {
            p.alice.decryptRat2(Rat2Message(Rat2Header(h.dhPub, h.kemPk, h.kemCt, h.pn, h.n + 1), good.ciphertext))
        }
        // An authenticated message whose class byte is unknown.
        val bobState = p.bob.serialize()
        val badClass = Rat2Math.forgeRaw(bobState, byteArrayOf(7, 0, 0), n = 1)
        // …the genuine message still opens afterwards, and then the bad one is refused unchanged.
        assertEquals("step", text(p.alice.decryptRat2(good)))
        assertRefusedUnchanged(p.alice, Rat2Refusal.BAD_MESSAGE_CLASS) { p.alice.decryptRat2(badClass) }
        // A KEY message's fill is not read: one with a body still opens as a KEY (the body is
        // dropped by the wiring, never shown), so only the class byte decides.
        val keyWithBody = Rat2Math.forge(bobState, KEY, "ignored", n = 2)
        assertEquals(KEY, assertIs<Rat2DecryptResult.Opened>(p.alice.decryptRat2(keyWithBody)).messageClass)
    }

    // --- work budget ------------------------------------------------------------------------

    @Test
    fun forgedRat2Steps_costOneDhUnitEach_soTheOldToleranceOfEightHolds() {
        if (!mlKemUp()) return
        val p = ready()
        val budget = RatchetWorkBudget()
        p.alice.workBudget = budget
        val peerPk = Rat2StateView.parse(p.alice.serialize()).peerPk!!
        var reachedAead = 0; var refusedByBudget = 0
        repeat(16) {
            val forged = Rat2Message(
                Rat2Header(x25519GenerateKeypair().publicKey, peerPk, generateSecureRandom(1088), 0, 0),
                generateSecureRandom(40),
            )
            budget.beginAttempt()
            when (refusal(p.alice.decryptRat2(forged))) {
                Rat2Refusal.AEAD_FAILED -> reachedAead += 1
                Rat2Refusal.WORK_BUDGET -> refusedByBudget += 1
                else -> error("unexpected refusal")
            }
        }
        assertEquals(RatchetWorkBudget.MAX_FAILED_DH_STEPS, reachedAead)
        assertEquals(16 - reachedAead, refusedByBudget)
        assertEquals(RatchetWorkBudget.MAX_FAILED_DH_STEPS, budget.spentDhSteps())
    }

    @Test
    fun honestRat2Traffic_isRefunded_andNeverSpendsTheBudget() {
        if (!mlKemUp()) return
        val p = ready()
        val budget = RatchetWorkBudget()
        p.bob.workBudget = budget
        repeat(10) { i ->
            budget.beginAttempt()
            assertEquals("a$i", text(p.bob.decryptRat2(Rat2Fixture.seal(p.alice, CONTENT, "a$i"))))
            budget.refundAttempt()
            opened(p.alice.decryptRat2(Rat2Fixture.seal(p.bob, CONTENT, "b$i")))
        }
        assertEquals(0, budget.spentDhSteps()); assertEquals(0, budget.spentChainDerivations())
    }

    // --- the no-kemCt rule ---------------------------------------------------------------

    private fun withoutCt(m: Rat2Message) =
        Rat2Message(Rat2Header(m.header.dhPub, m.header.kemPk, null, m.header.pn, m.header.n), m.ciphertext)

    private fun withCt(m: Rat2Message, ct: ByteArray = generateSecureRandom(Rat2Sizes.HEADER_WITH_CT - Rat2Sizes.HEADER_WITHOUT_CT)) =
        Rat2Message(Rat2Header(m.header.dhPub, m.header.kemPk, ct, m.header.pn, m.header.n), m.ciphertext)

    /** Refused with [reason], the state unchanged, and nothing charged to the work budget. */
    private fun assertRefusedBeforeCrypto(d: DoubleRatchet, reason: Rat2Refusal, m: Rat2Message) {
        val budget = RatchetWorkBudget(); d.workBudget = budget
        assertRefusedUnchanged(d, reason) { d.decryptRat2(m) }
        assertEquals(0, budget.spentDhSteps()); assertEquals(0, budget.spentChainDerivations())
        d.workBudget = null
    }

    /**
     * A header without a kemCt is accepted exactly on the peer's first chain, the one the
     * bootstrap-v3 derivation made: Alice's step chain at Bob (any dhPub is a candidate
     * before his first receive), Bob's pre-chain at Alice. Every other no-kemCt header,
     * and a kemCt on that first chain, is refused before any crypto.
     */
    @Test
    fun aHeaderWithoutKemCt_isAcceptedOnlyOnThePeersBootstrapChain() {
        if (!mlKemUp()) return
        // At Bob, before his first receive.
        val p = Rat2Fixture.qr()
        val a0 = Rat2Fixture.seal(p.alice, ANNOUNCE, "a0")
        val a1 = Rat2Fixture.seal(p.alice, ANNOUNCE, "a1")
        val a2 = Rat2Fixture.seal(p.alice, ANNOUNCE, "a2")
        assertNull(a0.header.kemCt)
        assertRefusedBeforeCrypto(p.bob, Rat2Refusal.UNEXPECTED_KEM_CT, withCt(a0))
        // A no-kemCt first message from nobody is the one no-kemCt case that reaches crypto
        // (Bob cannot know Alice's dhPub yet); it fails at the AEAD and moves nothing.
        assertRefusedUnchanged(p.bob, Rat2Refusal.AEAD_FAILED) {
            p.bob.decryptRat2(Rat2Message(Rat2Header(x25519GenerateKeypair().publicKey, p.alicePk, null, 0, 0), a0.ciphertext))
        }
        assertEquals("a1", text(p.bob.decryptRat2(a1)))                    // the step, skipping index 0
        assertEquals("a0", text(p.bob.decryptRat2(a0)))                    // a held key of that chain
        assertEquals("a2", text(p.bob.decryptRat2(a2)))                    // in-chain on that chain
        assertRefusedBeforeCrypto(p.bob, Rat2Refusal.UNEXPECTED_KEM_CT, withCt(Rat2Fixture.seal(p.alice, ANNOUNCE)))
        // After his first receive, any other dhPub without a kemCt is refused.
        val stray = Rat2Message(Rat2Header(x25519GenerateKeypair().publicKey, p.alicePk, null, 0, 0), a0.ciphertext)
        assertRefusedBeforeCrypto(p.bob, Rat2Refusal.STEP_WITHOUT_KEM, stray)
        // Bob's stepped chain without its kemCt, at Alice.
        val b1 = Rat2Fixture.seal(p.bob, KEY)
        assertRefusedBeforeCrypto(p.alice, Rat2Refusal.STEP_WITHOUT_KEM, withoutCt(b1))
        opened(p.alice.decryptRat2(b1))
        // Once Bob has moved on, a late first-chain message whose key is not held is a
        // duplicate, still before any crypto.
        val a1Late = Rat2Fixture.seal(p.alice, KEY)                        // Alice's A1 (stepped)
        opened(p.bob.decryptRat2(a1Late))
        assertRefusedBeforeCrypto(p.bob, Rat2Refusal.DUPLICATE_OR_EXPIRED, a2)

        // At Alice: Bob's pre-chain without a kemCt opens, with one is refused, and any other
        // dhPub without a kemCt is refused, before and after her first step.
        val q = Rat2Fixture.qr()
        val pre0 = Rat2Fixture.seal(q.bob, ANNOUNCE, "pre0")
        assertNull(pre0.header.kemCt)
        assertRefusedBeforeCrypto(q.alice, Rat2Refusal.UNEXPECTED_KEM_CT, withCt(pre0))
        assertRefusedBeforeCrypto(q.alice, Rat2Refusal.STEP_WITHOUT_KEM,
            Rat2Message(Rat2Header(x25519GenerateKeypair().publicKey, q.bobPk, null, 0, 0), pre0.ciphertext))
        assertEquals("pre0", text(q.alice.decryptRat2(pre0)))
        // On a content-ready pairing: a stepped chain stripped of its kemCt.
        val r = ready()
        opened(r.bob.decryptRat2(Rat2Fixture.seal(r.alice, CONTENT, "c")))
        assertRefusedBeforeCrypto(r.alice, Rat2Refusal.STEP_WITHOUT_KEM, withoutCt(Rat2Fixture.seal(r.bob, CONTENT, "s")))
    }

    @Test
    fun aLowOrderPeerDhPub_isItsOwnFinalRefusal_chargedNothing() {
        if (!mlKemUp()) return
        val p = ready()
        val step = Rat2Fixture.seal(p.alice, CONTENT, "c")
        for (low in listOf(ByteArray(32), ByteArray(32).also { it[0] = 1 })) {
            assertRefusedBeforeCrypto(p.bob, Rat2Refusal.INVALID_PEER_KEY,
                Rat2Message(Rat2Header(low, step.header.kemPk, step.header.kemCt, 0, 0), step.ciphertext))
        }
        // Also as Bob's first receive (no kemCt there).
        val q = Rat2Fixture.qr()
        val a0 = Rat2Fixture.seal(q.alice, ANNOUNCE)
        assertRefusedBeforeCrypto(q.bob, Rat2Refusal.INVALID_PEER_KEY,
            Rat2Message(Rat2Header(ByteArray(32), a0.header.kemPk, null, 0, 0), a0.ciphertext))
        opened(p.bob.decryptRat2(step))
    }

    // --- first chains: skipped keys, provisional announces, dropped content ---------------

    /**
     * A skipped key on a first chain (Bob's pre-chain at Alice, Alice's bootstrap chain at
     * Bob) opens as not content-ready and leaves a state that still completes the exchange,
     * for both births.
     */
    @Test
    fun skippedKeysOnAFirstChain_open_andTheExchangeStillCompletes() {
        if (!mlKemUp()) return
        for (intro in listOf(false, true)) {
            // Bob's pre-chain message is delayed; Alice speaks; Bob's step (pn = 1) makes
            // Alice hold a key for it.
            val p = if (intro) Rat2Fixture.introduction() else Rat2Fixture.qr()
            val pre0 = Rat2Fixture.seal(p.bob, ANNOUNCE, "pre0")
            opened(p.bob.decryptRat2(Rat2Fixture.seal(p.alice, ANNOUNCE)))
            val b1 = Rat2Fixture.seal(p.bob, KEY)
            assertEquals(1, b1.header.pn)
            opened(p.alice.decryptRat2(b1))
            val late = opened(p.alice.decryptRat2(pre0))
            assertTrue(late.fromSkippedKey); assertFalse(late.chainContentReady)
            assertEquals("pre0", late.payload.decodeToString())
            DoubleRatchet.deserialize(p.alice.serialize())              // the state still parses
            val net = Rat2Net(p.alice, p.bob)
            net.settle()
            assertTrue(net.contentReadyBothWays())
            assertEquals("ok", text(net.deliver(p.bob, net.send(p.alice, CONTENT, "ok"))))
            assertEquals("ok", text(net.deliver(p.alice, net.send(p.bob, CONTENT, "ok"))))

            // Alice's bootstrap chain at Bob: index 1 first (the step), then index 0.
            val q = if (intro) Rat2Fixture.introduction() else Rat2Fixture.qr()
            val a0 = Rat2Fixture.seal(q.alice, ANNOUNCE, "a0"); val a1 = Rat2Fixture.seal(q.alice, ANNOUNCE, "a1")
            assertFalse(opened(q.bob.decryptRat2(a1)).chainContentReady)
            val r = opened(q.bob.decryptRat2(a0))
            assertTrue(r.fromSkippedKey); assertFalse(r.chainContentReady)
            val net2 = Rat2Net(q.alice, q.bob)
            net2.settle()
            assertTrue(net2.contentReadyBothWays())
        }
    }

    @Test
    fun contentOnBobsFirstSteppedChain_isDroppedAtAlice_andAnAnnounceThereIsProvisional() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        opened(p.bob.decryptRat2(Rat2Fixture.seal(p.alice, ANNOUNCE)))
        // Bob's chain B1 was derived before Alice's encapsulation reached him: a peer that
        // ignores the gate sends content on it anyway.
        val bobState = p.bob.serialize()
        val forged = Rat2Math.forge(bobState, CONTENT, "secret", n = 0)
        assertNotNull(forged.header.kemCt)
        assertSame(Rat2DecryptResult.NotContentReady, p.alice.decryptRat2(forged))
        val announce = opened(p.alice.decryptRat2(Rat2Math.forge(bobState, ANNOUNCE, "inbox", n = 1)))
        assertFalse(announce.chainContentReady, "an announce on a first stepped chain is provisional")
        // Still dropped from a skipped key of that chain.
        val skippedContent = Rat2Math.forge(bobState, CONTENT, "later", n = 3)
        assertSame(Rat2DecryptResult.NotContentReady, p.alice.decryptRat2(skippedContent))
        assertSame(Rat2DecryptResult.NotContentReady, p.alice.decryptRat2(Rat2Math.forge(bobState, CONTENT, "x", n = 2)))
        // A ready chain's announce is not provisional.
        val net = Rat2Net(p.alice, p.bob)
        net.settle()
        assertTrue(opened(net.deliver(p.alice, net.send(p.bob, ANNOUNCE, "inbox2"))).chainContentReady)
    }

    // --- the stall after a lost key message of the second side ---------------------------

    /**
     * Plays the handshake until the side that becomes ready first sends its key message,
     * which is lost. The waiting side's next KEY reaches that side on a not-ready chain and
     * must make it owe one key message; then everything settles in one message, both flags
     * clear, and a duplicate of the triggering KEY changes nothing and owes nothing.
     */
    private fun stallAfterTheSecondKeyMessageIsLost(p: Rat2Pair, aliceFirst: Boolean) {
        val announcer = if (aliceFirst) p.alice else p.bob
        stallAfterTheSecondKeyMessageIsLost(p.alice, p.bob) { net ->
            opened(net.deliver(net.other(announcer), net.send(announcer, ANNOUNCE)))
        }
    }

    private fun stallAfterTheSecondKeyMessageIsLost(x: DoubleRatchet, y: DoubleRatchet, start: (Rat2Net) -> Unit) {
        val net = Rat2Net(x, y)
        start(net)
        var lostBy: DoubleRatchet? = null
        while (lostBy == null) {
            val owing = listOf(x, y).firstOrNull { status(it).pendingKeyMessage } ?: error("nothing owed")
            val m = net.send(owing, KEY)
            if (status(owing).sendChainContentReady && !status(net.other(owing)).sendChainContentReady) {
                lostBy = owing                                       // the relay loses it
            } else {
                opened(net.deliver(net.other(owing), m))
            }
        }
        val ready = lostBy; val waiting = net.other(ready)
        assertFalse(status(ready).pendingKeyMessage); assertFalse(status(waiting).pendingKeyMessage)
        assertFalse(status(ready).recvChainContentReady)
        // The waiting side's content is refused; the wiring sends a KEY instead.
        assertEquals(Rat2SendRefusal.NOT_CONTENT_READY, sendRefusal(waiting.encryptRat2(CONTENT, byteArrayOf(1))))
        val retry = net.send(waiting, KEY)
        val r = opened(net.deliver(ready, retry))
        assertFalse(r.chainContentReady)
        assertTrue(status(ready).pendingKeyMessage, "a KEY on a not-ready receiving chain asks for a key message")
        // A duplicate of the trigger fails and owes nothing more (the state does not move).
        assertRefusedUnchanged(ready, Rat2Refusal.DUPLICATE_OR_EXPIRED) { ready.decryptRat2(Rat2Fixture.viaWire(retry)) }
        val before = net.messages
        assertEquals(1, net.settle(limit = 4), "one answer, no ping-pong")
        assertTrue(net.contentReadyBothWays())
        for (d in listOf(x, y)) assertFalse(status(d).pendingKeyMessage)
        assertRefusedUnchanged(ready, Rat2Refusal.DUPLICATE_OR_EXPIRED) { ready.decryptRat2(Rat2Fixture.viaWire(retry)) }
        assertFalse(status(ready).pendingKeyMessage)
        assertEquals("hi", text(net.deliver(waiting, net.send(ready, CONTENT, "hi"))))
        assertEquals("yo", text(net.deliver(ready, net.send(waiting, CONTENT, "yo"))))
        assertEquals(0, net.settle())
        assertEquals(before + 3, net.messages)
    }

    @Test
    fun aLostSecondKeyMessage_isRecoveredByThePeersNextKey_qrAliceFirst() {
        if (!mlKemUp()) return
        stallAfterTheSecondKeyMessageIsLost(Rat2Fixture.qr(), aliceFirst = true)
    }

    @Test
    fun aLostSecondKeyMessage_isRecoveredByThePeersNextKey_qrBobFirst() {
        if (!mlKemUp()) return
        stallAfterTheSecondKeyMessageIsLost(Rat2Fixture.qr(), aliceFirst = false)
    }

    @Test
    fun aLostSecondKeyMessage_isRecoveredByThePeersNextKey_introduction() {
        if (!mlKemUp()) return
        stallAfterTheSecondKeyMessageIsLost(Rat2Fixture.introduction(), aliceFirst = true)
        stallAfterTheSecondKeyMessageIsLost(Rat2Fixture.introduction(), aliceFirst = false)
    }

    /** Key messages answer each other only until both sides are ready, from every start, and stop. */
    @Test
    fun keyMessagesNeverPingPong_fromAnyFirstSpeakerOrRole_evenWithRepeatedKeys() {
        if (!mlKemUp()) return
        for (aIsBob in listOf(false, true)) for (aFirst in listOf(false, true)) {
            val pp = V3PairingFixture.pairWithAAs(aIsBob)
            val ka = Rat2Fixture.kemKey(); val kb = Rat2Fixture.kemKey()
            val a = pp.a.ratchet; val b = pp.b.ratchet
            a.adoptRat2Pairing(ka.seed, ka.encapsulationKey, sha256(kb.encapsulationKey))
            b.adoptRat2Pairing(kb.seed, kb.encapsulationKey, sha256(ka.encapsulationKey))
            val net = Rat2Net(a, b)
            val first = if (aFirst) a else b
            // The first speaker sends three KEYs before hearing anything (the wiring retrying).
            val keys = (0 until 3).map { net.send(first, KEY) }
            for (k in keys) opened(net.deliver(net.other(first), k))
            assertTrue(net.settle(limit = 8) <= 6)
            assertTrue(net.contentReadyBothWays())
            for (d in listOf(a, b)) assertFalse(status(d).pendingKeyMessage)
            // Every one of them again (duplicates): refused, nothing owed.
            for (k in keys) assertIs<Rat2DecryptResult.Refused>(net.deliver(net.other(first), k))
            assertEquals(0, net.settle())
        }
    }

    // --- upgrade of v3 states and the large-gap rule ---------------------------------------

    /** A v3 pairing with RAT1 history in both directions (so both chains are established), both upgraded. */
    private fun upgradedPair(): Pair<DoubleRatchet, DoubleRatchet> {
        val p = V3PairingFixture.pair()
        val sa = Rat1Sim(p.alice.ratchet); val sb = Rat1Sim(p.bob.ratchet)
        val m1 = sa.encrypt(byteArrayOf(1)); val m2 = sa.encrypt(byteArrayOf(2))
        sb.receive(m1); sb.receive(m2)
        sa.receive(sb.encrypt(byteArrayOf(3)))
        val a = sa.state; val b = sb.state
        for (d in listOf(a, b)) assertSame(Rat2BirthResult.Done, d.upgradeToRat2())
        return a to b
    }

    @Test
    fun upgradedV3States_helloMarksThePeer_andTheExchangeEndsContentReady() {
        if (!mlKemUp()) return
        val p = V3PairingFixture.pair()
        // Some RAT1 history first (as a 2.0 app made it), so both chains are established.
        val sa = Rat1Sim(p.alice.ratchet); val sb = Rat1Sim(p.bob.ratchet)
        val m1 = sa.encrypt(byteArrayOf(1)); val m2 = sa.encrypt(byteArrayOf(2))
        sb.receive(m1); sb.receive(m2)
        sa.receive(sb.encrypt(byteArrayOf(3)))
        val a = sa.state; val b = sb.state
        val v3a = a.serialize(); val v3b = b.serialize()
        assertEquals(3, v3a[0].toInt())

        for (d in listOf(a, b)) {
            assertSame(Rat2BirthResult.Done, d.upgradeToRat2())
            assertTrue(status(d).unmarked)
            assertEquals(Rat2Birth.UPGRADE, status(d).birth)
            assertEquals(4, d.serialize()[0].toInt())
            assertEquals(Rat2BirthRefusal.ALREADY_RAT2, assertIs<Rat2BirthResult.Refused>(d.upgradeToRat2()).reason)
        }
        // Rule 13.4 a: each side seals one empty hello on its current chain and keeps the bytes.
        val helloA = Rat2Fixture.seal(a, KEY); val helloB = Rat2Fixture.seal(b, KEY)
        assertTrue(a.storeRat2Hello(helloA.encodeWire())); assertTrue(b.storeRat2Hello(helloB.encodeWire()))
        assertContentEquals(helloA.encodeWire(), a.rat2Hello())
        assertContentEquals(helloA.encodeWire(), DoubleRatchet.deserialize(a.serialize()).rat2Hello())
        assertEquals(Rat2SendRefusal.NOT_CONTENT_READY, sendRefusal(a.encryptRat2(CONTENT, byteArrayOf(1))))

        // Crossing hellos (the re-POSTed bytes are what arrives).
        val net = Rat2Net(a, b)
        opened(net.deliver(b, Rat2Message.decodeWire(a.rat2Hello()!!)!!))
        assertFalse(status(b).unmarked, "the peer's first RAT2 message marks")
        opened(net.deliver(a, Rat2Message.decodeWire(helloB.encodeWire())!!))
        assertFalse(status(a).unmarked)
        assertTrue(net.settle() <= 4)
        assertTrue(net.contentReadyBothWays())
        a.clearRat2Hello(); assertNull(a.rat2Hello())
        // A re-POSTed duplicate hello fails and changes nothing. Pinned as built: the hello
        // rides A's first chain, the one made without a KEM step; B has stepped past it and
        // holds no key for it, so the no-kemCt rule answers DUPLICATE_OR_EXPIRED (not
        // STEP_WITHOUT_KEM, which is for a no-kemCt header on any OTHER new chain). Both are
        // refusals before any crypto.
        assertEquals(Rat2Refusal.DUPLICATE_OR_EXPIRED, refusal(b.decryptRat2(helloA)))
        val before = b.serialize(); b.decryptRat2(helloA); assertContentEquals(before, b.serialize())
        assertEquals("hi", text(net.deliver(b, net.send(a, CONTENT, "hi"))))
        assertEquals("yo", text(net.deliver(a, net.send(b, CONTENT, "yo"))))
        // The birth stays UPGRADE after marking and any number of steps, also through a save.
        repeat(3) {
            opened(net.deliver(b, net.send(a, CONTENT, "x")))
            opened(net.deliver(a, net.send(b, CONTENT, "y")))
        }
        for (d in listOf(a, b)) {
            assertEquals(Rat2Birth.UPGRADE, status(d).birth)
            assertEquals(Rat2Birth.UPGRADE, DoubleRatchet.deserialize(d.serialize()).rat2Status()!!.birth)
        }
        // Upgrade does not touch a state's v3 history: the v3 bytes still read.
        assertFalse(DoubleRatchet.deserialize(v3a).isRat2()); assertFalse(DoubleRatchet.deserialize(v3b).isRat2())
    }

    @Test
    fun theBirthIsRecorded_forEveryEntryPoint() {
        if (!mlKemUp()) return
        assertEquals(Rat2Birth.QR_PAIRING, status(Rat2Fixture.qr().alice).birth)
        assertEquals(Rat2Birth.QR_PAIRING, status(Rat2Fixture.qr().bob).birth)
        assertEquals(Rat2Birth.INTRODUCTION, status(Rat2Fixture.introduction().alice).birth)
        assertEquals(Rat2Birth.INTRODUCTION, status(Rat2Fixture.introduction().bob).birth)
        val (a, _) = upgradedPair()
        assertEquals(Rat2Birth.UPGRADE, status(a).birth)
        // A content-ready QR pairing keeps its birth too.
        assertEquals(Rat2Birth.QR_PAIRING, DoubleRatchet.deserialize(ready().alice.serialize()).rat2Status()!!.birth)
    }

    /**
     * An upgraded state still holding RAT1 skipped keys, and the peer's hello landing on an
     * index one of them covers (the peer's app sent RAT1 messages but did not keep the state
     * that sent them). The open takes the header's kemPk as the first peer key, so the
     * contact is marked AND has a key, and the exchange completes.
     */
    @Test
    fun aHelloOpenedFromAHeldRat1SkippedKey_marksWithAPeerKey_andTheExchangeCompletes() {
        if (!mlKemUp()) return
        val p = V3PairingFixture.pair()
        val sa = Rat1Sim(p.alice.ratchet); val sb = Rat1Sim(p.bob.ratchet)
        sb.receive(sa.encrypt(byteArrayOf(1)))
        sa.receive(sb.encrypt(byteArrayOf(2)))
        val saved = sa.state.serialize()
        val sent = (0 until 3).map { sa.encrypt(byteArrayOf(it.toByte())) }
        sb.receive(sent[2])                                               // B now holds keys for 0 and 1
        val b = sb.state
        assertEquals(2, b.skippedKeyCount())
        val a2 = DoubleRatchet.deserialize(saved)                         // A lost the state that sent them
        assertSame(Rat2BirthResult.Done, a2.upgradeToRat2()); assertSame(Rat2BirthResult.Done, b.upgradeToRat2())
        val hello = Rat2Fixture.seal(a2, KEY)
        assertEquals(0, hello.header.n)
        val r0 = opened(b.decryptRat2(hello))
        assertTrue(r0.fromSkippedKey)
        assertFalse(status(b).unmarked)
        assertNotNull(Rat2StateView.parse(b.serialize()).peerPk, "marked without a peer key would refuse everything")
        val net = Rat2Net(a2, b)
        net.settle()
        assertTrue(net.contentReadyBothWays())
        assertEquals("ok", text(net.deliver(b, net.send(a2, CONTENT, "ok"))))
        assertEquals("ok", text(net.deliver(a2, net.send(b, CONTENT, "ok"))))
    }

    @Test
    fun aLostSecondKeyMessage_isRecoveredByThePeersNextKey_upgrade_bothForms() {
        if (!mlKemUp()) return
        for (aliceHelloFirst in listOf(true, false)) {
            val (a, b) = upgradedPair()
            val first = if (aliceHelloFirst) a else b
            stallAfterTheSecondKeyMessageIsLost(a, b) { net -> opened(net.deliver(net.other(first), net.send(first, KEY))) }
            assertEquals(Rat2Birth.UPGRADE, status(a).birth)
        }
    }

    @Test
    fun afterMarking_aStepWithoutKemCt_isRefusedBeforeAnyCrypto() {
        if (!mlKemUp()) return
        val (a, b) = upgradedPair()
        val net = Rat2Net(a, b)
        opened(net.deliver(b, net.send(a, KEY)))
        net.settle()
        check(net.contentReadyBothWays())
        opened(net.deliver(b, net.send(a, CONTENT, "c")))
        val step = Rat2Fixture.seal(b, CONTENT, "s")
        assertRefusedBeforeCrypto(a, Rat2Refusal.STEP_WITHOUT_KEM, withoutCt(step))
    }

    /**
     * Two upgraded v3 states where B's current sending chain is [gapN] messages ahead of
     * what A received (RAT1 messages A's 3.0 build dropped), or, with [inPn], where those
     * messages sit in B's PREVIOUS chain and B has since stepped.
     */
    private fun gapped(gapN: Int, inPn: Boolean = false): Triple<DoubleRatchet, DoubleRatchet, Rat2Message> {
        val p = V3PairingFixture.pair()
        val sa = Rat1Sim(p.alice.ratchet); val sb = Rat1Sim(p.bob.ratchet)
        sb.receive(sa.encrypt(byteArrayOf(1)))
        sa.receive(sb.encrypt(byteArrayOf(2)))
        repeat(gapN) { sb.encrypt(ByteArray(0)) }                     // dropped by A
        if (inPn) sb.receive(sa.encrypt(byteArrayOf(3)))
        val a = sa.state; val b = sb.state
        a.upgradeToRat2(); b.upgradeToRat2()
        return Triple(a, b, Rat2Fixture.seal(b, KEY))
    }

    @Test
    fun largeGap_unmarkedStateOpensWithinTheBudget_onlyWhenAllowed_andSaysSoBeforehand() {
        if (!mlKemUp()) return
        for (gap in listOf(300, 5_000)) {
            val (a, _, hello) = gapped(gap)
            assertTrue(a.needsLargeGap(hello.header))
            assertRefusedUnchanged(a, Rat2Refusal.LARGE_GAP_NOT_ALLOWED) { a.decryptRat2(hello) }
            opened(a.decryptRat2(hello, allowLargeGap = true))
            assertTrue(a.skippedKeyCount() <= DoubleRatchet.MAX_SKIPPED_STORE)
            assertFalse(status(a).unmarked)
            assertFalse(a.needsLargeGap(hello.header), "a marked state never takes the large-gap path")
        }
        // The gap in pn (B has stepped since) counts the same way.
        val (a, _, hello) = gapped(5_000, inPn = true)
        assertTrue(hello.header.pn > DoubleRatchet.MAX_SKIP)
        assertTrue(a.needsLargeGap(hello.header))
        opened(a.decryptRat2(hello, allowLargeGap = true))
        // A small gap does not need it (the allowance is not spent on it).
        val (a3, _, hello3) = gapped(10)
        assertFalse(a3.needsLargeGap(hello3.header))
        opened(a3.decryptRat2(hello3))
    }

    @Test
    fun largeGap_exactlyTheBudgetOpens_oneMoreIsAnUnauthenticatedRefusal() {
        if (!mlKemUp()) return
        // The hello sits at index gap + 1 of B's chain; A has received index 0, so it skips gap keys.
        val (a, _, hello) = gapped(DoubleRatchet.LARGE_GAP_BUDGET)
        opened(a.decryptRat2(hello, allowLargeGap = true))
        val (a2, _, hello2) = gapped(DoubleRatchet.LARGE_GAP_BUDGET + 1)
        assertFalse(a2.needsLargeGap(hello2.header))
        assertRefusedBeforeCrypto(a2, Rat2Refusal.LARGE_GAP_BEYOND_BUDGET, hello2)
        assertRefusedUnchanged(a2, Rat2Refusal.LARGE_GAP_BEYOND_BUDGET) { a2.decryptRat2(hello2, allowLargeGap = true) }
        // Decided from the header alone: a forged header with junk body gets the same answer.
        val forged = Rat2Message(hello2.header, generateSecureRandom(40))
        assertRefusedUnchanged(a2, Rat2Refusal.LARGE_GAP_BEYOND_BUDGET) { a2.decryptRat2(forged, allowLargeGap = true) }
    }

    @Test
    fun largeGap_aFailedAeadAfterTheSkip_leavesTheStateUnchanged() {
        if (!mlKemUp()) return
        val (a, _, hello) = gapped(5_000)
        val bad = Rat2Message(hello.header, hello.ciphertext.copyOf().also { it[0] = (it[0] + 1).toByte() })
        assertRefusedUnchanged(a, Rat2Refusal.AEAD_FAILED) { a.decryptRat2(bad, allowLargeGap = true) }
        opened(a.decryptRat2(hello, allowLargeGap = true))
    }

    @Test
    fun largeGap_aForgedHeaderTheCheckApproves_failsCleanly_withTheStateBytesUnchanged() {
        if (!mlKemUp()) return
        // What the wiring spends its once-per-drain allowance on: a header that passes every
        // check without crypto and takes the large-gap path. Forged (another index on the
        // same chain, a junk body): the skip runs on the working copy, the AEAD refuses, and
        // the state is byte for byte as before; the genuine message still opens afterwards.
        val (a, _, hello) = gapped(5_000)
        val h = hello.header
        for (n in listOf(h.n - 7, h.n + 11)) {
            val forgedHeader = Rat2Header(h.dhPub.copyOf(), h.kemPk.copyOf(), h.kemCt?.copyOf(), h.pn, n)
            assertTrue(a.needsLargeGap(forgedHeader), "the forged header must take the large-gap path (n=$n)")
            for (body in listOf(generateSecureRandom(60), hello.ciphertext.copyOf())) {
                assertRefusedUnchanged(a, Rat2Refusal.AEAD_FAILED) { a.decryptRat2(Rat2Message(forgedHeader, body), allowLargeGap = true) }
            }
        }
        assertTrue(status(a).unmarked, "a forged header never marks the state")
        opened(a.decryptRat2(hello, allowLargeGap = true))
    }

    @Test
    fun aMarkedState_keepsTheMaxSkipLimit_evenWhenTheLargeGapIsAllowed() {
        if (!mlKemUp()) return
        val p = ready()
        val m = (0..DoubleRatchet.MAX_SKIP + 1).map { Rat2Fixture.seal(p.alice, ANNOUNCE) }
        assertFalse(p.bob.needsLargeGap(m.last().header))
        assertRefusedUnchanged(p.bob, Rat2Refusal.GAP_TOO_LARGE) { p.bob.decryptRat2(m.last(), allowLargeGap = true) }
        opened(p.bob.decryptRat2(m[DoubleRatchet.MAX_SKIP]))
    }

    // --- skipped-key bounds on RAT2 ------------------------------------------------------

    @Test
    fun rat2DhRatchet_flushesSkippedKeysOfAChainTwoStepsBack_butKeepsTheJustRetiredOne() {
        if (!mlKemUp()) return
        val p = ready()
        val net = Rat2Net(p.alice, p.bob)
        // Alice's chain 0 at Bob: two sent, only the second delivered → index 0 is a held key.
        opened(net.deliver(p.alice, net.send(p.bob, CONTENT, "turn")))
        val c0m0 = net.send(p.alice, CONTENT, "c0m0")
        assertEquals("c0m1", text(net.deliver(p.bob, net.send(p.alice, CONTENT, "c0m1"))))
        val held = p.bob.skippedKeyCount()
        assertTrue(held >= 1)
        // ONE DH step at Bob (Alice's chain 1): the chain just retired may still have messages
        // in flight, so its key survives.
        opened(net.deliver(p.alice, net.send(p.bob, CONTENT, "b0")))
        assertEquals("c1m0", text(net.deliver(p.bob, net.send(p.alice, CONTENT, "c1m0"))))
        assertEquals(held, p.bob.skippedKeyCount(), "one DH step must not flush the just-retired chain")
        assertEquals("c0m0", text(DoubleRatchet.deserialize(p.bob.serialize()).decryptRat2(c0m0)),
            "a delayed message of the just-retired chain still opens")
        // SECOND DH step (Alice's chain 2): chain 0 is two steps back — flushed.
        opened(net.deliver(p.alice, net.send(p.bob, CONTENT, "b1")))
        assertEquals("c2m0", text(net.deliver(p.bob, net.send(p.alice, CONTENT, "c2m0"))))
        assertEquals(0, p.bob.skippedKeyCount(), "a chain two DH steps back must be flushed")
        val before = p.bob.serialize()
        assertIs<Rat2DecryptResult.Refused>(p.bob.decryptRat2(c0m0))
        assertContentEquals(before, p.bob.serialize(), "the refusal moved nothing")
    }

    @Test
    fun rat2SkippedStore_capsAtMaxSkippedStore_evictingTheLowestIndicesFirst() {
        if (!mlKemUp()) return
        val p = ready()
        val net = Rat2Net(p.alice, p.bob)
        // Bob is on Alice's current chain with nothing held.
        opened(net.deliver(p.bob, net.send(p.alice, CONTENT, "in chain")))
        assertEquals(0, p.bob.skippedKeyCount())
        val total = 200
        val sent = (0 until total).map { net.send(p.alice, CONTENT, "m$it") }
        assertTrue(total - 1 <= DoubleRatchet.MAX_SKIP && total - 1 > DoubleRatchet.MAX_SKIPPED_STORE)
        assertEquals("m${total - 1}", text(net.deliver(p.bob, sent.last())))
        assertEquals(DoubleRatchet.MAX_SKIPPED_STORE, p.bob.skippedKeyCount())
        // Exactly the highest MAX_SKIPPED_STORE indices below the delivered one are kept.
        val firstKept = total - 1 - DoubleRatchet.MAX_SKIPPED_STORE
        for (i in 0 until firstKept) {
            val before = p.bob.serialize()
            assertIs<Rat2DecryptResult.Refused>(p.bob.decryptRat2(sent[i]), "m$i was evicted")
            assertContentEquals(before, p.bob.serialize())
        }
        for (i in firstKept until total - 1) assertEquals("m$i", text(p.bob.decryptRat2(sent[i])), "m$i was kept")
        assertEquals(0, p.bob.skippedKeyCount())
    }

    @Test
    fun aNewChainHeaderBeyondMaxSkip_isRefusedBeforeTheDhAndKemStep_andALongHonestChainIsNot() {
        if (!mlKemUp()) return
        val p = ready()
        val net = Rat2Net(p.alice, p.bob)
        // Alice starts a NEW chain (she has just received): its index MAX_SKIP + 1 arrives first.
        opened(net.deliver(p.alice, net.send(p.bob, CONTENT, "turn")))
        val chain = (0..DoubleRatchet.MAX_SKIP + 1).map { net.send(p.alice, CONTENT, "n$it") }
        assertTrue(chain.first().header.kemCt != null, "a new chain with a KEM step")
        assertTrue(chain.all { it.header.dhPub.contentEquals(chain.first().header.dhPub) })
        assertFalse(p.bob.needsLargeGap(chain.last().header))
        // State byte for byte unchanged, and no DH step charged.
        assertRefusedBeforeCrypto(p.bob, Rat2Refusal.GAP_TOO_LARGE, chain.last())
        // The boundary itself is honest: index MAX_SKIP takes the step and opens.
        assertEquals("n${DoubleRatchet.MAX_SKIP}", text(p.bob.decryptRat2(chain[DoubleRatchet.MAX_SKIP])))
        // A long honest chain delivered in order is never refused by that bound.
        opened(net.deliver(p.alice, net.send(p.bob, CONTENT, "turn 2")))
        val long = 3 * DoubleRatchet.MAX_SKIP
        for (i in 0 until long) assertEquals("l$i", text(net.deliver(p.bob, net.send(p.alice, CONTENT, "l$i"))), "l$i")
    }
}
