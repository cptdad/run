package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

// ---------------------------------------------------------------------------
// Two RatchetManagers over ONE store. Every transport (re)connect builds a new
// MessageManager with its own RatchetManager and its own lock, and the old one's
// drain or send can still finish. Each write must be a compare-and-swap against the
// state the operation loaded, so neither side can roll the other's advance back,
// reuse a message index, or report success for a state that was not stored.
// The interleaving is forced: the store runs the other manager's whole operation
// right after the first manager's load.
// ---------------------------------------------------------------------------
class RatchetTwoManagersTest {

    /** A map store whose next load runs [afterNextLoad] once, after the bytes are read. */
    private class InterleavingStore : RatchetStore {
        val m = mutableMapOf<String, ByteArray>()
        var afterNextLoad: (() -> Unit)? = null
        override fun load(contactId: String, channel: String): ByteArray? {
            val out = m["$contactId/$channel"]?.copyOf()
            val hook = afterNextLoad
            afterNextLoad = null
            hook?.invoke()
            return out
        }
        override fun save(contactId: String, channel: String, blob: ByteArray) { m["$contactId/$channel"] = blob.copyOf() }
        fun blob(): ByteArray? = m["$CID/$CH"]?.copyOf()
    }

    private class MapStore : RatchetStore {
        val m = mutableMapOf<String, ByteArray>()
        override fun load(contactId: String, channel: String) = m["$contactId/$channel"]?.copyOf()
        override fun save(contactId: String, channel: String, blob: ByteArray) { m["$contactId/$channel"] = blob.copyOf() }
    }

    // A RAT2 QR pairing, content-ready both ways. Alice alone; Bob's side is shared by two managers.
    private val storeA = MapStore()
    private val storeB = InterleavingStore()
    init {
        if (mlKemUp()) {
            val p = Rat2Fixture.qr()
            val net = Rat2Net(p.alice, p.bob)
            net.pass(p.alice, Rat2MessageClass.ANNOUNCE)
            net.settle()
            check(net.contentReadyBothWays())
            storeA.save(CID, CH, p.alice.serialize()); storeB.save(CID, CH, p.bob.serialize())
        }
    }
    private val alice = RatchetManager(storeA)
    /** The manager of the session before the transport restart (never scrubbed). */
    private val bOld = RatchetManager(storeB)
    /** The manager the restart built. */
    private val bNew = RatchetManager(storeB)

    private fun seal(m: RatchetManager, s: String): Rat2SendOutcome =
        m.tryEncryptRat2(CID, CH, Rat2MessageClass.CONTENT, s)
    private fun wireOf(o: Rat2SendOutcome): ByteArray = (o as? Rat2SendOutcome.Sealed)?.wire ?: fail("not sealed: $o")
    private fun n(wire: ByteArray): Int = assertNotNull(Rat2Message.decodeWire(wire)).header.n

    /** One persisting drain; null = dropped. */
    private fun drain(m: RatchetManager, wires: List<ByteArray>, report: RatchetManager.DecryptBatchReport? = null): List<String?> =
        m.decryptBatch(CID, CH, wires, report = report).map { it?.let { b -> unpadMessage(b).decodeToString() } }

    private fun aliceOpens(wire: ByteArray): String? = drain(alice, listOf(wire)).single()

    /** Bob has received once, so the next Alice message is an in-chain receive. */
    private fun bobHasReceived() {
        assertEquals(listOf("a0"), drain(bNew, listOf(wireOf(seal(alice, "a0")))))
    }

    /**
     * The defect: the OLD manager's drain loads the state, the NEW manager sends on it and
     * persists, then the drain writes back its own advance on the state it loaded. Without a
     * compare-and-swap that write drops the send's advance and the next send reuses the
     * index (and the message key) of the first one.
     */
    @Test
    fun aDrainOfTheOldManager_cannotRollBackASendOfTheNewOne() {
        if (!mlKemUp()) return
        bobHasReceived()
        val incoming = wireOf(seal(alice, "a1"))
        var firstSend: ByteArray? = null
        storeB.afterNextLoad = { firstSend = wireOf(seal(bNew, "b1")) }
        var drained: List<String?>? = null
        var drainFailed = false
        try {
            drained = drain(bOld, listOf(incoming))
        } catch (_: RatchetStateUnavailableException) {
            drainFailed = true   // lost the race: nothing written, nothing to ack
        }
        val sent1 = assertNotNull(firstSend)
        val sent2 = wireOf(seal(bNew, "b2"))
        assertNotEquals(n(sent1), n(sent2), "the second send must not reuse the first one's message index")
        assertEquals("b1", aliceOpens(sent1))
        assertEquals("b2", aliceOpens(sent2), "the peer opens the second send (no replay drop)")
        assertTrue(drainFailed, "the losing drain fails instead of writing over the newer state")
        assertNull(drained)
        // The blob the losing drain could not keep comes back and opens against the newer state.
        assertEquals(listOf("a1"), drain(bNew, listOf(incoming)))
    }

    /** The other order: the OLD manager's send loads, the NEW manager's drain persists first. */
    @Test
    fun aSendThatLosesTheRace_failsVisibly_andHandsOutNoWire() {
        if (!mlKemUp()) return
        bobHasReceived()
        val incoming = wireOf(seal(alice, "a1"))
        storeB.afterNextLoad = { assertEquals(listOf("a1"), drain(bNew, listOf(incoming))) }
        val outcome = seal(bOld, "b1")
        val afterDrain = assertNotNull(storeB.blob())
        assertIs<Rat2SendOutcome.Failed>(outcome, "a seal made from a state that was not stored must never be handed out")
        // The drain's advance is still in the store: the same blob is now a duplicate.
        assertEquals(listOf<String?>(null), drain(bNew, listOf(incoming)), "the drained message's key stays consumed")
        assertContentEquals(afterDrain, storeB.blob(), "a refused duplicate writes nothing")
        // A retry seals afresh, and the peer opens it.
        assertEquals("b1", aliceOpens(wireOf(seal(bOld, "b1"))))
    }

    /**
     * A screen drain (no persist) of the old manager loaded before the new manager's send.
     * Its ticket must carry the fingerprint of the state it was built on, never one read
     * later, or its commit would overwrite the send's advance.
     */
    @Test
    fun aScreenDrainThatLoadedBeforeASend_cannotCommitOverIt() {
        if (!mlKemUp()) return
        bobHasReceived()
        val incoming = wireOf(seal(alice, "a1"))
        var firstSend: ByteArray? = null
        storeB.afterNextLoad = { firstSend = wireOf(seal(bNew, "b1")) }
        val rep = RatchetManager.DecryptBatchReport()
        val shown = bOld.decryptBatch(CID, CH, listOf(incoming), report = rep, persist = false, drainGroup = Any())
        assertEquals("a1", unpadMessage(assertNotNull(shown.single())).decodeToString())
        val afterSend = assertNotNull(storeB.blob())
        assertFalse(bOld.commitPending(assertNotNull(rep.pendingTicket)), "the commit must be discarded")
        assertContentEquals(afterSend, storeB.blob(), "the send's advance stays")
        val sent2 = wireOf(seal(bNew, "b2"))
        assertNotEquals(n(assertNotNull(firstSend)), n(sent2))
        assertEquals("b1", aliceOpens(firstSend!!))
        assertEquals("b2", aliceOpens(sent2))
        assertEquals(listOf("a1"), drain(bNew, listOf(incoming)), "the discarded drain's blob opens again")
    }

    /** Two drains of the same blob, one per manager: one wins, the other writes nothing. */
    @Test
    fun twoDrainsOfOneBlob_oneWins_theOtherWritesNothing() {
        if (!mlKemUp()) return
        bobHasReceived()
        val w1 = wireOf(seal(alice, "a1")); val w2 = wireOf(seal(alice, "a2"))
        var won: ByteArray? = null
        storeB.afterNextLoad = {
            assertEquals(listOf("a1", "a2"), drain(bNew, listOf(w1, w2)))
            won = storeB.blob()
        }
        var lost = false
        try { drain(bOld, listOf(w1)) } catch (_: RatchetStateUnavailableException) { lost = true }
        assertTrue(lost, "the drain that loaded the older state loses")
        assertContentEquals(assertNotNull(won), storeB.blob(), "the winning drain's advance is what is stored")
        assertEquals(listOf<String?>(null, null), drain(bNew, listOf(w1, w2)), "both keys stay consumed")
    }

    // --- the vault store's compare-and-swap ---------------------------------------------------

    @Test
    fun theVaultStore_writesOnlyOverTheExpectedState() {
        val vault = InMemoryVault()
        val store = VaultRatchetStore(vault)
        val s0 = byteArrayOf(1, 2, 3); val s1 = byteArrayOf(4, 5, 6); val s2 = byteArrayOf(7, 8, 9)
        assertFalse(store.saveIfUnchanged(CID, CH, sha256(s0), s1), "absent never matches")
        assertNull(vault.getMeta(VaultRatchetStore.stateKey(CID, CH)))
        store.save(CID, CH, s0)
        assertFalse(store.saveIfUnchanged(CID, CH, sha256(s2), s1), "another state does not match")
        assertContentEquals(s0, store.load(CID, CH))
        assertTrue(store.saveIfUnchanged(CID, CH, sha256(s0), s1))
        assertContentEquals(s1, store.load(CID, CH))
        assertFalse(store.saveIfUnchanged(CID, CH, sha256(s0), s2), "a stale reference loses")
        assertContentEquals(s1, store.load(CID, CH))
    }

    @Test
    fun theVaultStore_aReadThatLooksAbsent_neverWrites() {
        // iOS: a failed read answers null.
        val inner = InMemoryVault()
        val vault = object : VaultDatabase by inner {
            override fun getMeta(key: String): String? = null
            override fun putMetaIf(key: String, value: String, expect: (String?) -> Boolean): Boolean {
                if (!expect(getMeta(key))) return false
                putMeta(key, value); return true
            }
        }
        val s0 = byteArrayOf(1, 2, 3)
        VaultRatchetStore(inner).save(CID, CH, s0)
        assertFalse(VaultRatchetStore(vault).saveIfUnchanged(CID, CH, sha256(s0), byteArrayOf(9)))
        assertContentEquals(s0, VaultRatchetStore(inner).load(CID, CH))
    }

    private companion object {
        const val CID = "contact-1"
        const val CH = "text"
    }
}
