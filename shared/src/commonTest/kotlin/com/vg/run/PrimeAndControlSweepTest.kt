package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.test.runTest

// ---------------------------------------------------------------------------
// The connect-time unread prime and the control sweep (ported from the removed
// old-group prime suite; since 3.0 the prime has no control pre-drain).
//
//   • The prime only PEEKS text inboxes: no control request, no drain — a text
//     inbox is burn-on-read and may only ever be peeked.
//   • A control sweep already in flight is never joined by a second drain of the
//     same inbox (doubles the lost-response exposure and races the anti-replay
//     counters).
// ---------------------------------------------------------------------------

/** 32-char base64url-alphabet inbox id derived from [tag]. */
private fun pcInbox(tag: String) = ("pc$tag".padEnd(32, 'A')).take(32)

private val PC_CAP = "R".repeat(43)

private class PcRelay : PeekCountRelay() {
    /** The GETs so far as "GET url", in order. */
    fun urls(): List<String> = requestsOf("GET").map { "GET ${it.url}" }
}

/** One contact with a text and a control inbox; its control inbox is empty. */
private class PcHarness {
    val txtInbox = pcInbox("txt")
    val ctlInbox = pcInbox("ctl")
    val vault = InMemoryVault()
    val relay = PcRelay()
    val gm = GroupManager(vault) { MessageManager(vault, "http://relay.test", relay) }

    init {
        vault.insertContact(ContactRecord("a", generateSecureRandom(32), 0, "A", 0L))
        vault.insertInboxId(InboxIdRecord(txtInbox, "a", 1L, Long.MAX_VALUE, "inbound", PC_CAP))
        vault.insertInboxId(InboxIdRecord(ctlInbox, "a", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, PC_CAP))
        relay.declareControlInbox(ctlInbox)
    }
}

class PrimeAndControlSweepTest {

    @Test
    fun thePrime_peeksTheTextInboxOnly_andMakesNoControlRequest() = runTest {
        val h = PcHarness()
        h.relay.setTextPending(h.txtInbox, 3)
        h.relay.queueControl(h.ctlInbox, "not-a-blob")   // even a queued control blob is left alone

        val seen = mutableMapOf<String, Int>()
        h.gm.primeUnreadCounts(emptySet()) { id, n -> seen[id] = n }

        assertEquals(mapOf("a" to 3), seen)
        assertEquals(listOf("GET http://relay.test/inbox/${h.txtInbox}/peek"), h.relay.urls())
    }

    @Test
    fun aControlSweepAlreadyInFlight_isNeverJoinedByASecondDrain() {
        // Modelled by re-entering pollAllControls from inside a drain, which is what
        // the 3-7 s poll loop would do to a still-running sweep.
        val h = PcHarness()
        h.relay.queueControl(h.ctlInbox, "not-a-blob")   // forces a drain; body is dropped
        var nested: Boolean? = null
        var nestedRequests = -1
        h.relay.onControlDrain = {
            val before = h.relay.urls().size
            nested = h.gm.pollAllControls()
            nestedRequests = h.relay.urls().size - before
        }

        h.gm.pollAllControls()

        assertEquals(false, nested, "the second sweep must decline, not report a drain it never made")
        assertEquals(0, nestedRequests, "a re-entrant sweep must not issue one single request")
    }
}
