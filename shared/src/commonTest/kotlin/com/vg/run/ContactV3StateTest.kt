package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The screens' 3.0 contact state: the mapping from the stored RAT2 flags, and the e2e state string. */
class ContactV3StateTest {
    private fun status(birth: Rat2Birth, unmarked: Boolean = false, sendReady: Boolean = false, recvReady: Boolean = false) =
        Rat2Status(birth, unmarked, kemSelfMixed = sendReady, kemPeerMixed = recvReady,
            sendChainContentReady = sendReady, recvChainContentReady = recvReady, pendingKeyMessage = false, hasStoredHello = false)

    @Test
    fun birth_mapsToTheThreeWords_andOnlyQrNeedsNoInPersonPairing() {
        assertEquals("qr", ContactV3State.of(status(Rat2Birth.QR_PAIRING)).birth)
        assertEquals("introduction", ContactV3State.of(status(Rat2Birth.INTRODUCTION)).birth)
        assertEquals("upgrade", ContactV3State.of(status(Rat2Birth.UPGRADE, unmarked = true)).birth)
        assertFalse(ContactV3State.of(status(Rat2Birth.QR_PAIRING)).needsInPersonPairing)
        assertTrue(ContactV3State.of(status(Rat2Birth.INTRODUCTION, sendReady = true)).needsInPersonPairing)
        assertTrue(ContactV3State.of(status(Rat2Birth.UPGRADE)).needsInPersonPairing)
    }

    @Test
    fun ready_followsTheSendingChain_notTheReceivingOne() {
        // The receiving chain becomes content-ready only once the peer sends content: a
        // composer gated on it would wait for a peer that waits for it.
        assertTrue(ContactV3State.of(status(Rat2Birth.QR_PAIRING, sendReady = true, recvReady = false)).ready)
        assertFalse(ContactV3State.of(status(Rat2Birth.QR_PAIRING, sendReady = false, recvReady = true)).ready)
    }

    @Test
    fun markedAndWaiting() {
        val fresh = ContactV3State.of(status(Rat2Birth.QR_PAIRING))
        assertTrue(fresh.marked); assertFalse(fresh.waiting)
        val waiting = ContactV3State.of(status(Rat2Birth.UPGRADE, unmarked = true, sendReady = true))
        assertFalse(waiting.marked); assertTrue(waiting.waiting); assertFalse(waiting.ready, "no user send while waiting")
        val heard = ContactV3State.of(status(Rat2Birth.UPGRADE, unmarked = false, sendReady = true))
        assertTrue(heard.marked); assertFalse(heard.waiting); assertTrue(heard.ready)
    }

    @Test
    fun debugString_isExactlyTheContractShape() {
        assertEquals("birth=qr;ready=1;marked=1;waiting=0", ContactV3State("qr", true, true, false).debugString())
        assertEquals("birth=upgrade;ready=0;marked=0;waiting=1", ContactV3State("upgrade", false, false, true).debugString())
        assertEquals("birth=introduction;ready=0;marked=1;waiting=0",
            ContactV3State.of(status(Rat2Birth.INTRODUCTION)).debugString())
    }

    @Test
    fun theMessageManager_readsTheStoredState_andAnOlderContactHasNone() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val vault = V3TestVault()
        val mm = MessageManager(vault, "http://relay.test", LeasingRelay())
        assertNull(mm.contactV3State("nobody"))
        val p = Rat2Fixture.qr()
        val key = VaultRatchetStore.stateKey("c", MessageManager.RATCHET_TEXT_CHANNEL)
        vault.inner.meta[key] = encodeBase64(p.alice.serialize())
        assertEquals("birth=qr;ready=0;marked=1;waiting=0", mm.contactV3State("c")!!.debugString())
        // A state write is seen at once (the cache is keyed by the stored value).
        Rat2Net(p.alice, p.bob).apply { pass(p.alice, Rat2MessageClass.ANNOUNCE, "x"); settle() }
        vault.inner.meta[key] = encodeBase64(p.alice.serialize())
        assertEquals("birth=qr;ready=1;marked=1;waiting=0", mm.contactV3State("c")!!.debugString())
        // An older (non-RAT2) state: none.
        vault.inner.meta[key] = encodeBase64(byteArrayOf(3, 0, 0, 0))
        assertNull(mm.contactV3State("c"))
        vault.inner.meta.remove(key)
        assertNull(mm.contactV3State("c"))
    }
}
