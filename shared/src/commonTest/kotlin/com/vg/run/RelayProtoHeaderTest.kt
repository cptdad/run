package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * `X-Proto: 3` (build spec 3.0, section 6) on every relay request the message manager
 * makes, through every [RelayHttp] form, with a caller's own value for the name replaced.
 * The source side (only the delegate reaches the transport) is pinned by
 * RelayProtoHeaderSourceTest.
 */
class RelayProtoHeaderTest {
    /** Records the headers of every call, through every form, and answers like [inner]. */
    private class HeaderRecordingRelay(val inner: LeasingRelay = LeasingRelay()) : RelayHttp {
        val seen = mutableListOf<Pair<String, Map<String, String>>>()
        private fun rec(kind: String, h: Map<String, String>) { seen += kind to h }
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            rec("post", headers); return inner.post(url, body, contentType, headers, timeoutSeconds)
        }
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean): HttpResult {
            rec("post6", headers); return inner.post(url, body, contentType, headers, timeoutSeconds)
        }
        override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int, suppressLog: Boolean, cancelOnNewCircuit: Boolean): HttpResult {
            rec("post7", headers); return inner.post(url, body, contentType, headers, timeoutSeconds)
        }
        override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            rec("put", headers); return inner.put(url, body, contentType, headers, timeoutSeconds)
        }
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            rec("get", headers); return inner.get(url, headers, timeoutSeconds)
        }
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean): HttpResult {
            rec("get4", headers); return inner.get(url, headers, timeoutSeconds)
        }
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean, firstByteTimeoutSeconds: Int): HttpResult {
            rec("get5", headers); return inner.get(url, headers, timeoutSeconds)
        }
        override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int, cancelOnNewCircuit: Boolean, firstByteTimeoutSeconds: Int, socksIsolation: String): HttpResult {
            rec("get6", headers); return inner.get(url, headers, timeoutSeconds)
        }
        override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
            rec("delete", headers); return HttpResult(200, "{}", true)
        }
    }

    private fun assertProto(seen: List<Pair<String, Map<String, String>>>) {
        assertTrue(seen.isNotEmpty())
        for ((kind, h) in seen) {
            val names = h.keys.filter { it.equals("X-Proto", ignoreCase = true) }
            assertEquals(listOf("X-Proto"), names, "$kind: exactly one X-Proto")
            assertEquals("3", h["X-Proto"], "$kind")
        }
    }

    @Test
    fun everyFormOfTheDelegate_setsXProto3_replacingACallersOwnValue() {
        val relay = HeaderRecordingRelay()
        val t = MessageManager(InMemoryVault(), "http://relay.test", relay).relayTransport()
        val u = "http://relay.test/inbox/${"A".repeat(32)}"
        for (h in listOf(emptyMap(), mapOf("x-proto" to "2"), mapOf("X-PROTO" to "1", "X-No-Push" to "1"))) {
            t.post(u, ByteArray(1), "application/octet-stream", h, 5)
            t.post(u, ByteArray(1), "application/octet-stream", h, 5, true)
            t.post(u, ByteArray(1), "application/octet-stream", h, 5, false, true)
            t.put(u, ByteArray(1), "application/octet-stream", h, 5)
            t.get(u, h, 5)
            t.get(u, h, 5, true)
            t.get(u, h, 5, true, 3)
            t.get(u, h, 5, true, 3, "iso")
            t.delete(u, h, 5)
        }
        assertEquals(27, relay.seen.size)
        assertEquals(setOf("post", "post6", "post7", "put", "get", "get4", "get5", "get6", "delete"), relay.seen.map { it.first }.toSet())
        assertProto(relay.seen)
        // Other headers pass through untouched.
        assertTrue(relay.seen.filter { it.second.containsKey("X-No-Push") }.size == 9)
    }

    @Test
    fun aPairingAndItsFirstTexts_sendXProto3_onEveryRequest() {
        if (!(aeadUp() && x25519Up() && mlKemUp())) return
        val relay = HeaderRecordingRelay()
        val cid = V3Messaging.CID
        val W = V3Messaging.WRITE_CAP; val R = V3Messaging.READ_CAP
        val va = V3TestVault(); val vb = V3TestVault()
        val sa = PairingSession.start(); val sb = PairingSession.start()
        val ma = MessageManager(va, "http://relay.test", relay).syncAcks()
        val mb = MessageManager(vb, "http://relay.test", relay).syncAcks()
        val scanA = sa.parsePeerCode(sb.fullCode(V3Messaging.IN_B, W, V3Messaging.CTL_B, W)!!, V3Messaging.IN_A, true)!!
        assertEquals(PairingSaveOutcome.SAVED_V3, sa.save(va, cid, scanA, V3Messaging.IN_A, R, V3Messaging.CTL_A, R, "b"))
        val scanB = sb.parsePeerCode(sa.fullCode(V3Messaging.IN_A, W, V3Messaging.CTL_A, W)!!, V3Messaging.IN_B, true)!!
        assertEquals(PairingSaveOutcome.SAVED_V3, sb.save(vb, cid, scanB, V3Messaging.IN_B, R, V3Messaging.CTL_B, R, "a"))
        sa.end(); sb.end()
        repeat(4) { ma.pollControlMessages(cid); ma.pollMessages(cid); mb.pollControlMessages(cid); mb.pollMessages(cid) }
        assertTrue(ma.sendMessage(cid, "hi"))
        assertEquals(listOf("hi"), mb.pollMessages(cid).map { it.text })
        assertTrue(relay.seen.any { it.first.startsWith("post") } && relay.seen.any { it.first.startsWith("get") })
        assertProto(relay.seen)
    }
}
