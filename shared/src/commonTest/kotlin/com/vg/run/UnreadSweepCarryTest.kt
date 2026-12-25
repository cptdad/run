package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals

// ---------------------------------------------------------------------------
// The steady sweep's CONTACT-dot publish rule (2026-11-18) and its completeness
// flag (2026-10-14), over 1:1 text inboxes only. Ported from the removed
// GroupTextNeverOnContactTest (2026-12-23) when the fan-out groups went: the
// rules themselves live in GroupManager.contactUnreadSweep /
// ContactUnreadSweep.applyTo / MessageManager.peekUnreadSweep.
//
// An UNKNOWN text peek keeps the dot already on screen (bounded), an ANSWERED
// peek replaces it. `onSweepFinished` may report `true` ONLY when every inbox the
// sweep peeked answered: Android's PushWakeFreshness stamps "the app has seen
// every inbox" on it.
// ---------------------------------------------------------------------------

private fun usInbox(tag: String) = ("us$tag".padEnd(32, 'A')).take(32)
private const val US_CAP = "QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ"

/** Real append / peek / drain model; [throwOnPeekOf] makes a single peek THROW
 *  (a Tor timeout), as opposed to [forget]'s clean 404. */
private class UsRelay : InboxQueueRelay(
    strict = true,
    peek = true,
    postReply = HttpResult(202, "", true),
    putReply = HttpResult(202, "", true),
) {
    var throwOnPeekOf: Set<String> = emptySet()

    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult {
        if (url.contains("/inbox/") && url.endsWith("/peek") && relayInboxIdOf(url) in throwOnPeekOf) {
            throw RuntimeException("simulated transport timeout")
        }
        return super.get(url, headers, timeoutSeconds)
    }
}

/** Sender A and receiver B over one shared secret, text + control inboxes. */
private class UsHarness {
    val shared = generateSecureRandom(32)
    val txtToB = usInbox("btxt")
    val ctlToB = usInbox("bctl")
    val txtToA = usInbox("atxt")
    val ctlToA = usInbox("actl")

    val relay = UsRelay()
    val aVault = InMemoryVault()
    val aMgr = MessageManager(aVault, "http://relay.test", relay)
    val bVault = InMemoryVault()
    val bMgr = MessageManager(bVault, "http://relay.test", relay)
    val gm = GroupManager(bVault) { bMgr }

    init {
        relay.declare(txtToB, ctlToB, txtToA, ctlToA)
        aVault.insertContact(ContactRecord("b", shared, 0, "B", 0L))
        aVault.insertInboxId(InboxIdRecord(txtToB, "b", 1L, Long.MAX_VALUE, "outbound", US_CAP))
        aVault.insertInboxId(InboxIdRecord(ctlToB, "b", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, US_CAP))
        aVault.insertInboxId(InboxIdRecord(txtToA, "b", 1L, Long.MAX_VALUE, "inbound", US_CAP))
        aVault.insertInboxId(InboxIdRecord(ctlToA, "b", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, US_CAP))

        bVault.insertContact(ContactRecord("a", shared, 0, "A", 0L))
        bVault.insertInboxId(InboxIdRecord(txtToB, "a", 1L, Long.MAX_VALUE, "inbound", US_CAP))
        bVault.insertInboxId(InboxIdRecord(ctlToB, "a", 1L, Long.MAX_VALUE, MessageManager.DIR_INBOUND_CTL, US_CAP))
        bVault.insertInboxId(InboxIdRecord(txtToA, "a", 1L, Long.MAX_VALUE, "outbound", US_CAP))
        bVault.insertInboxId(InboxIdRecord(ctlToA, "a", 1L, Long.MAX_VALUE, MessageManager.DIR_OUTBOUND_CTL, US_CAP))
        Rat2Births.adoptReady(aVault, bVault, "b", "a")
    }

    /** A sends one 1:1 text. */
    fun sendDirect(text: String): Boolean = aMgr.sendMessage("b", text)
}

class UnreadSweepCarryTest {

    /** What a platform holds after publishing [sweep] over [current]. */
    private fun publish(current: Map<String, Int>, sweep: ContactUnreadSweep) = sweep.applyTo(current)

    @Test
    fun aTransientTextPeekFailure_keepsTheLitDot() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        val shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        assertEquals(mapOf("a" to 1), shown)

        h.relay.throwOnPeekOf = setOf(h.txtToB)
        assertEquals(1, h.relay.pending(h.txtToB), "precondition: the message is still waiting on the relay")
        assertEquals(mapOf("a" to 1), publish(shown, h.gm.contactUnreadSweep()), "an unknown peek must not blank the dot")
    }

    @Test
    fun anUnknownPeek_neverInventsADotThatWasNotShown() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        assertEquals(emptyMap(), publish(emptyMap(), h.gm.contactUnreadSweep()))
    }

    @Test
    fun theCarryIsBounded_toThreeConsecutiveUnknownSweeps() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        var shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        repeat(GroupManager.MAX_UNKNOWN_UNREAD_CARRY) {
            shown = publish(shown, h.gm.contactUnreadSweep())
            assertEquals(mapOf("a" to 1), shown, "unknown sweep ${it + 1} still carries")
        }
        shown = publish(shown, h.gm.contactUnreadSweep())
        assertEquals(emptyMap(), shown, "a peek that never answers again stops holding the dot (lost inbox)")
    }

    @Test
    fun anAnswerResetsTheBound() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        var shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        repeat(GroupManager.MAX_UNKNOWN_UNREAD_CARRY) { shown = publish(shown, h.gm.contactUnreadSweep()) }
        h.relay.throwOnPeekOf = emptySet()
        shown = publish(shown, h.gm.contactUnreadSweep())
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        repeat(GroupManager.MAX_UNKNOWN_UNREAD_CARRY) { shown = publish(shown, h.gm.contactUnreadSweep()) }
        assertEquals(mapOf("a" to 1), shown)
    }

    @Test
    fun aConversationReadMeanwhile_isNeverResurrectedByAnUnknownPeek() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        val shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        assertEquals(mapOf("a" to 1), shown)
        val afterRead = shown - "a"   // markContactRead on the platform
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        assertEquals(emptyMap(), publish(afterRead, h.gm.contactUnreadSweep()))
    }

    @Test
    fun anAnsweredZero_clearsTheDot() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        val shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        assertEquals(listOf("hi"), h.gm.pollDirect("a").map { it.text })
        assertEquals(emptyMap(), publish(shown, h.gm.contactUnreadSweep()))
    }

    @Test
    fun aDeletedContact_isNeverCarried() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        val shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        h.bVault.deleteContact("a")
        assertEquals(emptyMap(), publish(shown, h.gm.contactUnreadSweep()))
    }

    @Test
    fun aBlockedContact_isNeverCarried() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        val shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        assertEquals(emptyMap(), publish(shown, h.gm.contactUnreadSweep(blockedContactIds = setOf("a"))))
    }

    @Test
    fun noTransport_keepsEveryShownDot_withoutSpendingTheBound() {
        // Android's Tor Failed/Idle: the loop keeps running with no MessageManager.
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        var shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        var transportUp = false
        val gm = GroupManager(h.bVault) { if (transportUp) h.bMgr else null }
        repeat(GroupManager.MAX_UNKNOWN_UNREAD_CARRY + 2) {
            shown = publish(shown, gm.contactUnreadSweep())
        }
        assertEquals(mapOf("a" to 1), shown, "a Tor outage must not blank the contact dots")
        // A shown key for a contact that no longer exists is not carried.
        assertEquals(mapOf("a" to 1), publish(shown + ("ghost" to 2), gm.contactUnreadSweep()))
        // A blocked contact is not carried through an outage either.
        assertEquals(emptyMap(), publish(shown, gm.contactUnreadSweep(blockedContactIds = setOf("a"))))
        // The outage did not spend the bound: a first unknown peek after it still carries.
        transportUp = true
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        assertEquals(mapOf("a" to 1), publish(shown, gm.contactUnreadSweep()))
    }

    @Test
    fun moveFrozen_carriesNothing() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        val shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        h.bVault.putMeta(MoveMetaKeys.FROZEN, "1")
        // Production shape (SessionManagers): the gated provider answers NO transport
        // on a frozen vault, which must not take the no-transport carry.
        val gated = GroupManager(h.bVault) { if (isMoveFrozen(h.bVault)) null else h.bMgr }
        assertEquals(emptyMap(), publish(shown, gated.contactUnreadSweep()))
        // …and a MessageManager built after the freeze refuses the sweep itself.
        val freshMgr = MessageManager(h.bVault, "http://relay.test", h.relay)
        val direct = GroupManager(h.bVault) { freshMgr }
        assertEquals(emptyMap(), publish(shown, direct.contactUnreadSweep()))
    }

    @Test
    fun anUnknownPeek_keepsTheShownNumber_notJustTheDot() {
        if (!aeadUp()) return
        val h = UsHarness()
        repeat(3) { assertEquals(true, h.sendDirect("hi $it")) }
        val shown = publish(emptyMap(), h.gm.contactUnreadSweep())
        assertEquals(mapOf("a" to 3), shown)
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        assertEquals(mapOf("a" to 3), publish(shown, h.gm.contactUnreadSweep()))
    }
}

/** [MessageManager.UnreadPeek.complete] as `onSweepFinished` reports it. */
class UnreadSweepCompletenessTest {

    private fun sweepCompleteness(gm: GroupManager): Pair<Map<String, Int>, Boolean?> {
        var complete: Boolean? = null
        val counts = gm.contactUnreadCounts(onSweepFinished = { complete = it })
        return counts to complete
    }

    @Test
    fun everyInboxAnswered_reportsComplete() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        val (counts, complete) = sweepCompleteness(h.gm)
        assertEquals(true, complete)
        assertEquals(mapOf("a" to 1), counts, "the callback must not change the count")
    }

    @Test
    fun aTextPeek404_reportsIncomplete() {
        if (!aeadUp()) return
        val h = UsHarness()
        h.relay.forget(h.txtToB)
        assertEquals(false, sweepCompleteness(h.gm).second)
    }

    @Test
    fun aTextPeekThrows_reportsIncomplete_andInventsNoCount() {
        if (!aeadUp()) return
        val h = UsHarness()
        assertEquals(true, h.sendDirect("hi"))
        h.relay.throwOnPeekOf = setOf(h.txtToB)
        val (counts, complete) = sweepCompleteness(h.gm)
        assertEquals(false, complete)
        assertEquals(emptyMap(), counts, "an unknown peek must not invent a count either")
    }

    @Test
    fun noTransport_reportsIncomplete() {
        val gm = GroupManager(InMemoryVault()) { null }
        assertEquals(emptyMap<String, Int>() to false, sweepCompleteness(gm))
    }

    @Test
    fun moveFrozen_reportsIncomplete() {
        // The sweep refused by the move freeze makes no request at all, so it has
        // observed nothing: never a stamp.
        if (!aeadUp()) return
        val h = UsHarness()
        h.bVault.putMeta(MoveMetaKeys.FROZEN, "1")
        val (counts, complete) = sweepCompleteness(h.gm)
        assertEquals(false, complete)
        assertEquals(emptyMap(), counts)
    }

    @Test
    fun aBlockedContactIsNotPeeked_soItCannotMakeTheSweepIncomplete() {
        if (!aeadUp()) return
        val h = UsHarness()
        h.relay.forget(h.txtToB)
        var complete: Boolean? = null
        h.gm.contactUnreadCounts(blockedContactIds = setOf("a"), onSweepFinished = { complete = it })
        assertEquals(true, complete)
    }

    /** SHIPPED BEHAVIOUR, documented by name: with no contacts the sweep is
     *  vacuously complete (no inbox a wake could be about). */
    @Test
    fun zeroContacts_reportsComplete_shippedBehaviour() {
        if (!aeadUp()) return
        val vault = InMemoryVault()
        val mgr = MessageManager(vault, "http://relay.test", UsRelay())
        val gm = GroupManager(vault) { mgr }
        assertEquals(emptyMap<String, Int>() to true, sweepCompleteness(gm))
    }
}
