package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Characterisation of `sendEnvelopeSerialized`: the exact bytes and field order of
// the one static envelope left (the channel-lost notice) and the counter-before-POST
// rule — what a split of the send must keep byte for byte.
// ---------------------------------------------------------------------------

private val SC_IN = "SCina".padEnd(32, 'a')       // our inbound text   (sorts BEFORE the outbound ⇒ ratchet role Bob)
private val SC_OUT = "SCoutz".padEnd(32, 'z')     // our outbound text  (the peer's inbox)
private val SC_OUT_CTL = "SCctlz".padEnd(32, 'z')
private val SC_CAP = "W".repeat(43)

private var scSeq = 0

// One sender over a recording [FakeRelayHttp] (every append answers [answer]).
private class Tx(ctl: Boolean = true) {
    val cid = "sc-${++scSeq}"
    val secret = generateSecureRandom(32)
    val vault = InMemoryVault()
    var answer: HttpResult = RELAY_OK_202
    var onAppend: (FakeRelayHttp.Request) -> Unit = {}
    val relay = FakeRelayHttp(onPost = { r -> onAppend(r); answer })
    val mgr = MessageManager(vault, "http://relay.test", relay)
    val epoch = legacyEpochFor(secret)

    init {
        vault.insertContact(ContactRecord(cid, secret, 0, "B", 0L))
        Rat2Births.makeReady(vault, cid)
        vault.insertInboxId(InboxIdRecord(SC_IN, cid, 1L, Long.MAX_VALUE, "inbound", "R".repeat(43)))
        vault.insertInboxId(InboxIdRecord(SC_OUT, cid, 1L, Long.MAX_VALUE, "outbound", SC_CAP))
        if (ctl) vault.insertInboxId(InboxIdRecord(SC_OUT_CTL, cid, 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, SC_CAP))
    }

    fun appends(): List<FakeRelayHttp.Request> = relay.requestsOf("POST").filter { "/inbox/" in it.url }
    fun opened(r: FakeRelayHttp.Request): String = openLegacyEnvelope(secret, r.body)
    fun contact(): ContactRecord = vault.getContact(cid)!!
}

private fun sealedCounterOf(json: String): Long = Regex(""""c":(\d+)""").find(json)!!.groupValues[1].toLong()

class SendCharacterisationTest {

    private fun Tx.sendChannelLost(): Boolean = mgr.sendDirectControl(
        cid, MessageManager.CONTROL_KIND_CHANNEL_LOST, "{}", noPush = true, ttlSeconds = MessageManager.CONTROL_APPEND_TTL_SECONDS,
    )

    // S1: the one static envelope left (the channel-lost notice) is exactly the template,
    // field for field, on the control inbox; `t` is minute-rounded; the ttl rides only
    // in the URL. Every other send rides the ratchet.
    @Test
    fun channelLostEnvelope_bytesAndFieldOrder_areExactlyTheTemplate() {
        if (!legacyEnvelopeCryptoUp()) return
        val ctl = Tx()
        assertTrue(ctl.sendChannelLost())
        val ctlPost = ctl.appends().single()
        val ctlJson = ctl.opened(ctlPost)
        val m = Regex("""^\{"e":"${ctl.epoch}","c":1,"t":(\d+),"ch":"c","di":"$SC_OUT_CTL","cr":"1","k":"chlost","b":"\{\}","m":""\}$""").find(ctlJson)
        assertNotNull(m, ctlJson)
        assertEquals(0L, m.groupValues[1].toLong() % 60_000L, "the timestamp is minute-rounded")
        assertTrue(ctlPost.url.endsWith("/inbox/$SC_OUT_CTL?ttl=${MessageManager.CONTROL_APPEND_TTL_SECONDS}"), ctlPost.url)
        // A text and an ordinary control ride the ratchet.
        val main = Tx()
        assertTrue(main.mgr.sendMessage(main.cid, "hi"))
        assertTrue(main.mgr.sendDirectControl(main.cid, "ref-offer", "{}"))
        assertTrue(main.appends().all { MessageManager.isRat2Wire(it.body) })
    }

    // S3: the bumped control counter is persisted BEFORE the POST and equals the sealed
    // one; a refused POST still consumed its counter (skip, never reuse).
    @Test
    fun counterIsPersistedBeforeThePost_andEqualsTheSealedCounter() {
        if (!legacyEnvelopeCryptoUp()) return
        val tx = Tx()
        val atPost = mutableListOf<Pair<Long, Long>>()   // (persisted, sealed) at POST time
        tx.onAppend = { r -> atPost.add(tx.contact().outboundCtlCounter to sealedCounterOf(tx.opened(r))) }
        assertTrue(tx.sendChannelLost())
        assertTrue(tx.sendChannelLost())
        tx.answer = HttpResult(500, "", false)
        assertFalse(tx.sendChannelLost())
        assertEquals(listOf(1L to 1L, 2L to 2L, 3L to 3L), atPost)
        assertEquals(3L, tx.contact().outboundCtlCounter, "the refused send's counter stays consumed")
        assertEquals(0L, tx.contact().outboundCounter, "the text counter is not used")
    }
}

// ---------------------------------------------------------------------------
// The uniform control-append ttl on the 1:1 control kinds (ported from the removed
// ControlAppendTtlUniformityTest, 2026-12-23): the inbox announce and the 1:1
// screenshot notice carry CONTROL_APPEND_TTL_SECONDS; a text append carries none.
// ---------------------------------------------------------------------------

class DirectControlTtlTest {

    @Test
    fun announceAndScreenshotNotice_carryTheUniformTtl_andATextCarriesNone() {
        if (!legacyEnvelopeCryptoUp()) return
        val tx = Tx()
        assertTrue(tx.mgr.sendInboxAnnounce(tx.cid, "ANNC".padEnd(32, 'y'), "C".repeat(43)))
        assertTrue(tx.mgr.sendScreenshotNotice(tx.cid))
        val controlPosts = tx.appends().map { it.url }
        assertEquals(2, controlPosts.size, "$controlPosts")
        assertTrue(
            controlPosts.all { it.endsWith("/inbox/$SC_OUT_CTL?ttl=${MessageManager.CONTROL_APPEND_TTL_SECONDS}") },
            "announce + 1:1 screenshot must carry the uniform ttl on the control inbox: $controlPosts",
        )

        val text = Tx()
        assertTrue(text.mgr.sendMessage(text.cid, "hi"))
        val url = text.appends().single().url
        assertTrue(url.endsWith("/inbox/$SC_OUT") && !url.contains("?"), "a text append carries no ttl: $url")
    }
}
