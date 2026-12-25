package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// RatchetManager's "no fresh init, ever" rule (docs/ratchet-bootstrap-plan.md §3.5),
// at the ratchet layer:
//   - absent / unreadable state ⇒ RatchetStateUnavailableException, NOTHING written,
//     no callback, and the next operation retries;
//   - present but undecodable ⇒ only when byte-identical across CORRUPT_PROOF_READS
//     reads is it proven corrupt: onStateLost runs, RatchetStateLostException is
//     thrown and the stored bytes are untouched. Nothing ever creates a state here.
// ---------------------------------------------------------------------------
class RatchetV3NoInitTest {

    private class Store : RatchetStore {
        val blobs = mutableMapOf<String, ByteArray>()
        var saves = 0
        var loads = 0
        // Per-load override (index = load number from 1); returning null means absent.
        var loadHook: ((Int) -> ByteArray?)? = null
        var throwOnLoad = 0
        override fun load(contactId: String, channel: String): ByteArray? {
            loads++
            if (throwOnLoad > 0) { throwOnLoad--; throw RuntimeException("injected read error") }
            loadHook?.let { return it(loads)?.copyOf() }
            return blobs["$contactId/$channel"]?.copyOf()
        }
        override fun save(contactId: String, channel: String, blob: ByteArray) {
            saves++
            blobs["$contactId/$channel"] = blob.copyOf()
        }
    }

    private val cid = "c"
    private val ch = MessageManager.RATCHET_TEXT_CHANNEL

    private class Calls { var lost = 0 }

    private fun manager(store: Store, calls: Calls) = RatchetManager(
        store,
        onStateLost = { _, _ -> calls.lost++ },
    )

    private fun encrypt(m: RatchetManager) =
        m.tryEncryptRat2(cid, ch, Rat2MessageClass.KEY, null)

    @Test
    fun absentState_throwsUnavailable_writesNothing_noCallback_andRetryWorks() {
        if (!mlKemUp()) return
        val store = Store(); val calls = Calls(); val m = manager(store, calls)
        val e = assertFailsWith<RatchetStateUnavailableException> { encrypt(m) }
        assertTrue(e !is RatchetStateLostException, "an absent state is never 'lost'")
        assertEquals(0, store.saves, "no fresh init, nothing written")
        assertTrue(store.blobs.isEmpty())
        assertEquals(0, calls.lost)
        assertFailsWith<RatchetStateUnavailableException> {
            m.decryptBatch(cid, ch, listOf(ByteArray(64)))
        }
        assertEquals(0, store.saves)

        // The state appears (it was only not readable): the next op uses it.
        store.blobs["$cid/$ch"] = Rat2Fixture.qr().alice.serialize()
        assertIs<Rat2SendOutcome.Sealed>(encrypt(m))
        assertEquals(1, store.saves)
    }

    @Test
    fun aThrowingRead_isUnavailable_neverLatched() {
        if (!mlKemUp()) return
        val store = Store(); val calls = Calls(); val m = manager(store, calls)
        store.blobs["$cid/$ch"] = Rat2Fixture.qr().bob.serialize()
        store.throwOnLoad = 1
        assertFailsWith<RatchetStateUnavailableException> { encrypt(m) }
        assertEquals(0, calls.lost); assertEquals(0, store.saves)
        assertIs<Rat2SendOutcome.Sealed>(encrypt(m), "the next operation retries and works")
    }

    @Test
    fun corruptState_stableAcrossReads_isProvenLost_withoutReinitOrWrite() {
        val store = Store(); val calls = Calls(); val m = manager(store, calls)
        val junk = ByteArray(40) { (it * 7 + 1).toByte() }
        store.blobs["$cid/$ch"] = junk.copyOf()
        assertFailsWith<RatchetStateLostException> { encrypt(m) }
        assertEquals(1, calls.lost)
        assertEquals(0, store.saves)
        assertContentEquals(junk, store.blobs["$cid/$ch"], "the stored bytes are left exactly as they were")
        assertTrue(store.loads >= RatchetManager.CORRUPT_PROOF_READS)
    }

    @Test
    fun corruptState_thatChangesBetweenReads_isOnlyUnavailable() {
        val store = Store(); val calls = Calls(); val m = manager(store, calls)
        store.loadHook = { n -> ByteArray(40) { (it + n).toByte() } }   // different junk every read
        val e = assertFailsWith<RatchetStateUnavailableException> { encrypt(m) }
        assertTrue(e !is RatchetStateLostException)
        assertEquals(0, calls.lost); assertEquals(0, store.saves)
    }

    @Test
    fun corruptState_thatTurnsAbsentOnARereadIsOnlyUnavailable() {
        val store = Store(); val calls = Calls(); val m = manager(store, calls)
        store.loadHook = { n -> if (n == 1) ByteArray(40) { 3 } else null }
        val e = assertFailsWith<RatchetStateUnavailableException> { encrypt(m) }
        assertTrue(e !is RatchetStateLostException)
        assertEquals(0, calls.lost)
    }

    /** A stored value that is present but not decodable at the storage layer (not base64). */
    private class UndecodableStore(val raw: (Int) -> ByteArray) : RatchetStore {
        var loads = 0
        var saves = 0
        override fun load(contactId: String, channel: String): ByteArray? { loads++; throw RatchetStoreUndecodableException(raw(loads)) }
        override fun save(contactId: String, channel: String, blob: ByteArray) { saves++ }
    }

    @Test
    fun aStableUndecodableStoredValue_isProvenLost() {
        val calls = Calls()
        val store = UndecodableStore { "not base64".encodeToByteArray() }
        val m = RatchetManager(store, onStateLost = { _, _ -> calls.lost++ })
        assertFailsWith<RatchetStateLostException> { encrypt(m) }
        assertEquals(1, calls.lost); assertEquals(0, store.saves)
        assertEquals(RatchetManager.CORRUPT_PROOF_READS, store.loads)
    }

    @Test
    fun anUndecodableStoredValueThatChanges_isOnlyUnavailable() {
        val calls = Calls()
        val store = UndecodableStore { n -> "junk $n".encodeToByteArray() }
        val m = RatchetManager(store, onStateLost = { _, _ -> calls.lost++ })
        val e = assertFailsWith<RatchetStateUnavailableException> { encrypt(m) }
        assertTrue(e !is RatchetStateLostException)
        assertEquals(0, calls.lost)
    }

}
