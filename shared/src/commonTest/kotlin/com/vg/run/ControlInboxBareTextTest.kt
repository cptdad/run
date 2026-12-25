package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

// ---------------------------------------------------------------------------
// A bare TEXT envelope (no control kind) has no legitimate reason to arrive on the
// CONTROL inbox: it carries the inbox announce, the referral handshake, the relay-group
// control kinds and the status notices. A bare text, group-tagged or not, or a 2.0 group
// kind, is a relay splice (or an authenticated peer misbehaving) and is dropped before it
// reaches GroupManager's buffers.
//
// 3.0: everything on the control inbox rides the RAT2 ratchet, so each test seals a REAL
// ratchet wire from the peer's side of a settled pairing and drives it through a real
// pollControlMessages, asserting the RECEIVER's behaviour, not the parser's.
// ---------------------------------------------------------------------------

private const val CIB_CTL_IN  = "CIBCTLinnnnnnnnnnnnnnnnnnnnnnnnn"
private const val CIB_CAP     = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
private val CIB_GROUP_ID      = "g".repeat(32)   // isValidGroupId == isValidInboxId: exactly 32 chars
private val CIB_MEMBERSHIP_HASH = "h".repeat(16)

/** Receiver B, paired with A, holding only a control inbound inbox (a text poll is
 *  not exercised by these tests). */
private class ControlBareTextHarness {
    val shared = generateSecureRandom(32)
    val vault = InMemoryVault()
    val http = RecordingRelayHttp()
    val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)
    /** The peer's side of the settled RAT2 pairing: what seals the wires below. */
    val peer: DoubleRatchet

    init {
        vault.insertContact(ContactRecord("a", shared, 0, "A", 0L))
        peer = Rat2Births.makeReady(vault, "a")
        vault.insertInboxId(
            InboxIdRecord(CIB_CTL_IN, "a", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, CIB_CAP)
        )
    }

    fun serve(blob: String) {
        http.script(HttpResult(200, """{"blobs":["$blob"]}""", true))
    }

    /** A ratchet CONTENT wire carrying [text]; [extraFields] carries "g"/"h"/"k"/"b"
     *  verbatim, as production senders serialize them. */
    fun envelope(text: String, extraFields: String = ""): String {
        val json = """{"t":0$extraFields,"m":"$text"}"""
        val headerBytes = Rat2Padding.headerBytesFor(assertNotNull(peer.rat2Status()))
        val payload = assertNotNull(Rat2Padding.payloadFor(Rat2MessageClass.CONTENT, json, headerBytes))
        val sealed = peer.encryptRat2(Rat2MessageClass.CONTENT, payload) as Rat2EncryptResult.Sealed
        return encodeBase64(sealed.message.encodeWire())
    }
}

class ControlInboxBareTextTest {

    @Test
    fun bareTextEnvelope_onControlInbox_isDropped() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val h = ControlBareTextHarness()
        // No "g", no "k" — a bare 1:1 text, otherwise correctly sealed and bound to
        // the control inbox: exactly what an authenticated-peer attacker posts.
        h.serve(h.envelope(text = "bare-on-control"))

        val surfaced = h.mgr.pollControlMessages("a")

        assertEquals(0, surfaced.size, "a bare text has no legitimate reason to be on the control inbox")
    }

    @Test
    fun groupTaggedBareText_onControlInbox_isDroppedToo() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val h = ControlBareTextHarness()
        // a GROUP-TAGGED envelope with no "k" — the guard
        // used to require `groupId == null` too, so this sailed through and reached
        // GroupManager.acceptGroupText on the BACKGROUND sweep (no conversation
        // open), which parked it in the FIX-B unresolved buffer. Nothing legitimate
        // produces one: sendGroupText routes group TEXT over the 1:1 channel
        // (control = false) and sendGroupControl always writes "k".
        h.serve(
            h.envelope(
                text = "group-tagged-bare",
                extraFields = ""","g":"$CIB_GROUP_ID","h":"$CIB_MEMBERSHIP_HASH"""",
            )
        )

        val surfaced = h.mgr.pollControlMessages("a")

        assertEquals(0, surfaced.size, "a group-tagged bare text has no legitimate reason to be on the control inbox")
    }

    @Test
    fun groupTaggedControl_onControlInbox_stillApplies() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val h = ControlBareTextHarness()
        // groupId != null with a relay-group control kind must NOT be caught by the
        // bare-text gate: it is surfaced to the caller (GroupManager.ingest).
        val kind = GroupV2Manager.KIND_INVITE
        h.serve(
            h.envelope(
                text = "",
                extraFields = ""","g":"$CIB_GROUP_ID","h":"$CIB_MEMBERSHIP_HASH","k":"$kind","b":"{}"""",
            )
        )

        val surfaced = h.mgr.pollControlMessages("a")

        assertEquals(1, surfaced.size, "a group-tagged control must still be surfaced to the caller (GroupManager.ingest)")
        assertEquals(CIB_GROUP_ID, surfaced[0].groupId)
        assertEquals(kind, surfaced[0].controlKind)
    }

    @Test
    fun aTwoPointOhGroupKind_onControlInbox_isDropped() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val h = ControlBareTextHarness()
        // The 2.0 fan-out group kinds have no sender in 3.0: dropped even inside the ratchet.
        for (kind in listOf("act", "roster", "invite", "join", "leave", "screenshot")) {
            h.serve(
                h.envelope(
                    text = "",
                    extraFields = ""","g":"$CIB_GROUP_ID","h":"$CIB_MEMBERSHIP_HASH","k":"$kind","b":"{}"""",
                )
            )
            assertEquals(0, h.mgr.pollControlMessages("a").size, kind)
        }
    }
}
