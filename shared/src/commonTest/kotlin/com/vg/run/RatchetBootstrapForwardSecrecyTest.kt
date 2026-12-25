package com.vg.run

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The one-time bootstrap's forward-secrecy rule, on the RAT2 birth of a QR pairing (the real
// pairing transaction, [PairingVault.savePairedContactV3]): Alice (the side whose state has
// a remote key at birth) keeps neither the bootstrap root rk0 nor Bob's key seed — not in
// her stored ratchet state, not in her stored row secret, not in any other value of her
// vault — at birth and after the key exchange and a conversation. Control: Bob's state at
// birth holds both, so the search is not blind.
// ---------------------------------------------------------------------------
class RatchetBootstrapForwardSecrecyTest {

    private fun up() = aeadUp() && x25519Up() && mlKemUp()

    private fun containsWindow(hay: ByteArray, needle: ByteArray) =
        hay.size >= needle.size && (0..hay.size - needle.size).any { o -> needle.indices.all { hay[o + it] == needle[it] } }

    /** Every stored value of [d]'s vault as bytes: the contact row's secret, and each `_meta` value raw and base64-decoded. */
    private fun storedBytes(d: V3Device): List<Pair<String, ByteArray>> {
        val out = mutableListOf("row secret" to d.contact().sharedSecret)
        for ((k, v) in d.vault.inner.meta) {
            out += "meta $k" to v.encodeToByteArray()
            try { out += "meta $k (decoded)" to decodeBase64(v) } catch (_: Exception) { }
        }
        return out
    }

    @Test
    fun v3_aliceRetainsNeitherRk0NorRbSeed() {
        if (!up()) return
        val p = V3Messaging.pair(leakKeys = true)
        val alice = p.alice
        val bob = p.bob
        val s = x25519Ecdh(alice.leakedEkPriv!!, bob.ekPub)
        val d = V3BootstrapOracle.deriveV3(s, p.ssHalves, listOf(p.a.ekPub, p.b.ekPub))
        val rk0 = d.getValue("root"); val seed = d.getValue("bob-key")
        fun assertAbsent(moment: String) {
            assertFalse(containsWindow(alice.stateBlob()!!, rk0), "rk0 in Alice's stored state ($moment)")
            assertFalse(containsWindow(alice.stateBlob()!!, seed), "rB_seed in Alice's stored state ($moment)")
            assertFalse(containsWindow(alice.contact().sharedSecret, rk0), "rk0 in Alice's row secret ($moment)")
            assertFalse(containsWindow(alice.contact().sharedSecret, seed), "rB_seed in Alice's row secret ($moment)")
            for ((where, bytes) in storedBytes(alice)) {
                assertFalse(containsWindow(bytes, rk0) || containsWindow(bytes, seed), "found in $where ($moment)")
            }
        }
        assertAbsent("at birth")
        // Control: Bob's state at birth DOES hold both (the search is not blind).
        val bobBlob = bob.stateBlob()!!
        assertTrue(containsWindow(bobBlob, rk0) && containsWindow(bobBlob, seed), "control: Bob's birth state holds rk0 and the seed")

        p.settle()
        assertTrue(alice.mm.sendMessage(V3Messaging.CID, "a"))
        bob.mm.pollMessages(V3Messaging.CID)
        assertTrue(bob.mm.sendMessage(V3Messaging.CID, "b"))
        alice.mm.pollMessages(V3Messaging.CID)
        assertAbsent("after the key exchange and a conversation")
    }
}
