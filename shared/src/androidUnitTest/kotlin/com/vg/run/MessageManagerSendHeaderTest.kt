package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Two concurrent sends to the SAME contact must be serialized so
 * POST order == counter order — otherwise the receiver's strict-monotonic rule drops the
 * lower-counter blob as a replay (permanent message loss). Uses real threads + Tink AES,
 * so it lives here, not in commonTest.
 */
class ConcurrentSendSerializationTest {

    @Test
    fun concurrentSameContactSends_neverOverlapPost() {
        val vault = InMemoryVault()
        val contactId = "c-serial"
        vault.insertContact(ContactRecord(contactId, generateSecureRandom(32), 1, "T", 0L))
        Rat2Births.makeReady(vault, contactId)
        vault.insertInboxId(InboxIdRecord(
            inboxId = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYX", contactId = contactId,
            createdAt = 1L, expiresAt = Long.MAX_VALUE, direction = "inbound", cap = "A".repeat(43),
        ))
        vault.insertInboxId(InboxIdRecord(
            inboxId = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ", contactId = contactId,
            createdAt = 1L, expiresAt = Long.MAX_VALUE, direction = "outbound", cap = "B".repeat(43),
        ))

        val gate = java.util.concurrent.CountDownLatch(1)          // released to let the 1st POST finish
        val firstEntered = java.util.concurrent.CountDownLatch(1)  // signals the 1st POST is in-flight
        val inPost = java.util.concurrent.atomic.AtomicInteger(0)
        val maxConcurrent = java.util.concurrent.atomic.AtomicInteger(0)
        val firstFlag = java.util.concurrent.atomic.AtomicBoolean(false)

        val http = object : RelayHttp {
            override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
                val cur = inPost.incrementAndGet()
                maxConcurrent.updateAndGet { if (cur > it) cur else it }
                // The first POST to enter holds the sendOrderLock (it's called from
                // inside sendEnvelope's critical section) until the gate is released,
                // giving the second thread every chance to overlap if the lock is absent.
                if (firstFlag.compareAndSet(false, true)) {
                    firstEntered.countDown()
                    gate.await(3, java.util.concurrent.TimeUnit.SECONDS)
                }
                inPost.decrementAndGet()
                return HttpResult(code = 200, body = null, isSuccess = true)
            }
            override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) =
                HttpResult(code = -1, body = "x", isSuccess = false)
            override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int) =
                HttpResult(code = -1, body = "x", isSuccess = false)
        }
        val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)

        val okA = java.util.concurrent.atomic.AtomicBoolean(false)
        val okB = java.util.concurrent.atomic.AtomicBoolean(false)
        val tA = Thread { okA.set(mgr.sendMessage(contactId, "A")) }
        val tB = Thread { okB.set(mgr.sendMessage(contactId, "B")) }

        tA.start()
        firstEntered.await(3, java.util.concurrent.TimeUnit.SECONDS)  // A is in POST, holding the lock
        tB.start()
        Thread.sleep(400)          // B, if unlocked, would enter POST here → overlap
        gate.countDown()           // release A; B may now proceed
        tA.join(5_000); tB.join(5_000)

        assertEquals(1, maxConcurrent.get(),
            "sends to the same contact must serialize — never two POSTs in flight")
        assertTrue(okA.get() && okB.get(), "both sends must succeed")
    }
}

/**
 * Android-only piece of the MessageManager auth-matrix tests.
 *
 * This single case goes through `aesGcmEncrypt`, which on iOS is implemented
 * via the Swift bridge — that bridge isn't installed when running KMP unit
 * tests, so the test would always return false there. The JVM/Android target
 * uses Tink directly and works under unit tests.
 *
 * The rest of the auth-matrix lives in commonTest (`MessageManagerTest`) and
 * exercises both targets without touching crypto.
 */
class MessageManagerSendHeaderTest {

    @Test
    fun sendMessage_withWriteCap_attachesHeader() {
        val vault = InMemoryVault()
        val contactId = "c1"
        vault.insertContact(
            ContactRecord(
                contactId = contactId,
                sharedSecret = generateSecureRandom(32),
                trustLevel = 1,
                alias = "T",
                aliasLastRotated = 0L,
            )
        )
        Rat2Births.makeReady(vault, contactId)
        val inboundInboxId = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"
        val outboundInboxId = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
        val readCap  = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        val writeCap = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        vault.insertInboxId(InboxIdRecord(
            inboxId = inboundInboxId, contactId = contactId,
            createdAt = 1L, expiresAt = Long.MAX_VALUE,
            direction = "inbound", cap = readCap,
        ))
        vault.insertInboxId(InboxIdRecord(
            inboxId = outboundInboxId, contactId = contactId,
            createdAt = 1L, expiresAt = Long.MAX_VALUE,
            direction = "outbound", cap = writeCap,
        ))

        val http = RecordingRelayHttp()
        http.script(HttpResult(code = 200, body = null, isSuccess = true))
        val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)

        val ok = mgr.sendMessage(contactId, "hello")

        assertTrue(ok, "sendMessage must succeed when the outbound writeCap is set")
        val call = http.calls.single()
        assertEquals("POST", call.method)
        assertEquals("http://relay.test/inbox/$outboundInboxId", call.url)
        assertEquals(writeCap, call.headers["X-Write-Capability"])
        // Read cap must NEVER be sent on a write path.
        assertNull(call.headers["X-Read-Capability"])
    }

    /**
     * docs/RELAY_SPEC.md (push): default sends (no [noPush] arg) must carry NO
     * `X-No-Push` header at all — byte-identical to pre-Phase-3 clients, not
     * merely "0" (a relay may only check header PRESENCE).
     */
    @Test
    fun sendMessage_defaultNoPush_omitsHeader() {
        val vault = InMemoryVault()
        val contactId = "c-nopush-default"
        vault.insertContact(
            ContactRecord(contactId, generateSecureRandom(32), 1, "T", 0L)
        )
        Rat2Births.makeReady(vault, contactId)
        val outboundInboxId = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
        val writeCap = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        vault.insertInboxId(InboxIdRecord(
            inboxId = outboundInboxId, contactId = contactId,
            createdAt = 1L, expiresAt = Long.MAX_VALUE,
            direction = "outbound", cap = writeCap,
        ))

        val http = RecordingRelayHttp()
        http.script(HttpResult(code = 200, body = null, isSuccess = true))
        val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)

        val ok = mgr.sendMessage(contactId, "hello")

        assertTrue(ok)
        val call = http.calls.single()
        assertEquals(writeCap, call.headers["X-Write-Capability"])
        assertNull(call.headers["X-No-Push"], "default send must not carry X-No-Push at all")
    }

    /**
     * docs/RELAY_SPEC.md (push) D.4: `noPush = true` must attach `X-No-Push: 1` on the
     * outbound POST /inbox append so the relay suppresses the contentless
     * wake-push it would otherwise enqueue for a registered destination inbox.
     */
    @Test
    fun sendMessage_noPushTrue_attachesSuppressionHeader() {
        val vault = InMemoryVault()
        val contactId = "c-nopush-true"
        vault.insertContact(
            ContactRecord(contactId, generateSecureRandom(32), 1, "T", 0L)
        )
        Rat2Births.makeReady(vault, contactId)
        val outboundInboxId = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
        val writeCap = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        vault.insertInboxId(InboxIdRecord(
            inboxId = outboundInboxId, contactId = contactId,
            createdAt = 1L, expiresAt = Long.MAX_VALUE,
            direction = "outbound", cap = writeCap,
        ))

        val http = RecordingRelayHttp()
        http.script(HttpResult(code = 200, body = null, isSuccess = true))
        val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)

        val ok = mgr.sendMessage(contactId, "hello", noPush = true)

        assertTrue(ok)
        val call = http.calls.single()
        assertEquals(writeCap, call.headers["X-Write-Capability"])
        assertEquals("1", call.headers["X-No-Push"])
    }

    /**
     * Regression: the outbound counter is derived+persisted from a FRESH
     * read INSIDE the per-contact lock, not from the snapshot taken at the top of
     * sendMessage. If a concurrent send advances the counter between that snapshot
     * and this send's persist, the whole-row upsert must NOT roll it back —
     * otherwise the two sends reuse a counter and the receiver drops the second as
     * a replay (silent message loss).
     *
     * We simulate the concurrent advance with a vault whose getContact returns the
     * seeded record on the first (snapshot) call and an advanced outboundCounter on
     * the locked re-read. Pre-fix, sendMessage computed counter = snapshot+1 and
     * wrote the snapshot back (clobbering the advance); post-fix it re-reads fresh,
     * so the persisted counter builds on the advanced value.
     */
    @Test
    fun channelLostNotice_outboundCounter_readFreshUnderLock_noClobber() {
        val inner = InMemoryVault()
        val contactId = "c-race"
        val outboundInboxId = "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
        val writeCap = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        inner.insertContact(
            ContactRecord(
                contactId = contactId,
                sharedSecret = generateSecureRandom(32),
                trustLevel = 1,
                alias = "T",
                aliasLastRotated = 0L,
                outboundCtlCounter = 0L,
            )
        )
        Rat2Births.makeReady(inner, contactId)
        inner.insertInboxId(InboxIdRecord(
            inboxId = outboundInboxId, contactId = contactId,
            createdAt = 1L, expiresAt = Long.MAX_VALUE,
            direction = MessageManager.DIR_OUTBOUND_CTL, cap = writeCap,
        ))
        // 3.0: the one send that stamps an outbound counter is the channel-lost notice
        // (static envelope, control counter); a ratchet send carries none.
        inner.putMeta(MessageManager.drLostKey(contactId), MessageManager.DR_LOST_NOTICE_OWED)

        // A concurrent send is modelled as: the outbound counter has already been
        // advanced to 5 in the vault by the time this send re-reads under the lock.
        // getContact call #1 = sendMessage's initial snapshot (sees 0);
        // call #2 = the locked re-read (sees the advanced 5).
        val advancedTo = 5L
        val vault = object : VaultDatabase by inner {
            var getCount = 0
            override fun getContact(id: String): ContactRecord? {
                val c = inner.getContact(id) ?: return null
                getCount++
                return if (getCount >= 2) c.copy(outboundCtlCounter = advancedTo) else c
            }
        }

        val http = RecordingRelayHttp()
        http.script(HttpResult(code = 200, body = null, isSuccess = true))
        val mgr = MessageManager(vault, "http://relay.test", http as RelayHttp)

        val ok = mgr.sendDirectControl(contactId, MessageManager.CONTROL_KIND_CHANNEL_LOST, "{}")

        assertTrue(ok, "send must succeed")
        assertTrue(vault.getCount >= 2, "the snapshot and the locked re-read")
        // Post-fix: persisted counter = advanced(5) + 1 = 6 (built on the fresh
        // value). Pre-fix it would have been snapshot(0) + 1 = 1, clobbering the
        // concurrent advance.
        assertEquals(
            6L,
            inner.getContact(contactId)!!.outboundCtlCounter,
            "outbound counter must build on the fresh (advanced) value, not the stale snapshot",
        )
    }
}
