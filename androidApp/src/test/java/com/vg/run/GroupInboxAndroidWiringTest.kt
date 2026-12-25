package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Platform wiring after the removal of the 2.0 third (group) pairing inbox: no
 * app code on either platform mints, codes, saves or announces one, and the
 * contact dot is published only from the shared contact API.
 *
 * Source-level, same idiom as [AddContactDoneStateTest]: AddContactScreen is a
 * Composable and RunViewModel's unread sweep runs against a live vault + transport,
 * so this module's unit-test tier (no Robolectric, no mocking framework) can only
 * pin the WIRING, not exercise it behaviourally. Comments are stripped before
 * matching so prose that merely NAMES a symbol can neither satisfy nor trip a guard.
 */
class GroupInboxAndroidWiringTest {

    private val screen: String by lazy {
        SourcePins.stripped(SourcePins.ADD_CONTACT_SCREEN)
    }
    private val viewModel: String by lazy {
        SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
    }

    // -----------------------------------------------------------------------
    // 1. 3.0 has no group inbox: no app code mints, codes, saves or announces one.
    // -----------------------------------------------------------------------

    /** The 2.0 group-inbox symbols, as the pairing wiring named them on either platform. */
    private val groupInboxSymbols = listOf(
        "grpMinted", "grpInboxId", "grpWriteCap", "myGrpInboxId", "myGrpReadCap",
        "peerGrpInboxId", "peerGrpWriteCap", "result.grp", ".grp?", "DIR_INBOUND_GRP", "DIR_OUTBOUND_GRP",
    )

    @Test
    fun theAndroidPairingWiring_namesNoGroupInbox() {
        for (src in listOf(screen, viewModel)) {
            for (sym in groupInboxSymbols) {
                assertFalse("the Android pairing wiring must not name `$sym`", src.contains(sym))
            }
        }
        assertTrue(
            "the mint pipeline builds Ready from the two mints only",
            screen.contains("MintState.Ready(result.main, result.ctl, mySecret)"),
        )
        val def = viewModel.functionSignature("fun announceInbox(")
        assertFalse("announceInbox takes no group pair", def.contains("Grp"))
    }

    @Test
    fun theIosPairingWiring_namesNoGroupInbox() {
        val addContact = stripComments(java.io.File(repoRoot(), "iosApp/iosApp/AddContactView.swift").readText())
        val appState = stripComments(iosAppStateSources())
        for (src in listOf(addContact, appState)) {
            for (sym in groupInboxSymbols - listOf("DIR_INBOUND_GRP", "DIR_OUTBOUND_GRP")) {
                assertFalse("the iOS pairing wiring must not name `$sym`", src.contains(sym))
            }
        }
        assertTrue("the iOS ready state holds the two mints only", addContact.contains("case ready(MintedInbox, MintedInbox)"))
    }

    // -----------------------------------------------------------------------
    // 2. Unread publish: the contact dot must never consume a group-only signal.
    // -----------------------------------------------------------------------

    /**
     * No path in RunViewModel may reach the
     * contact-unread map through the pre-group-inbox [MessageManager.peekUnreadCounts]
     * wrapper, nor through the group-inbox's RAM-only pending map. RunViewModel is
     * only ever allowed to consume [GroupManager.contactUnreadSweep] /
     * [GroupManager.groupUnreadCounts] / [GroupManager.primeUnreadCounts], which do
     * the mixing (or deliberately don't) in commonMain where it is pinned by
     * MetaResiduePurgeTest's siblings, not re-derived per platform.
     */
    @Test
    fun runViewModelNeverTouchesTheLegacyOrGroupInternalUnreadSymbols() {
        assertFalse(
            "RunViewModel must not call the pre-group-inbox peekUnreadCounts( wrapper — " +
                "it must go through GroupManager's contactUnreadSweep()/primeUnreadCounts()",
            viewModel.contains("peekUnreadCounts("),
        )
        assertFalse(
            "RunViewModel must never reference GroupManager's RAM-only group-inbox-pending " +
                "map directly — it is not an input to the contact dot (R8)",
            viewModel.contains("groupInboxPendingByContact"),
        )
    }

    /** The contact dot's three writers must all be sourced from the shared
     *  contact-only API, never from arithmetic RunViewModel performs itself. */
    @Test
    fun theContactDotIsPublishedOnlyFromTheSharedContactApi() {
        assertTrue(
            "the steady-state sweep must publish _unreadCounts from GroupManager.contactUnreadSweep()",
            // Prefix, not the full `()`: since 2026-10-14 the call also passes the
            // PushWakeFreshness completeness callback (a Boolean out, never a count).
            // Since the session-epoch guard the sweep result is held in a local and
            // published only while the session is still current — same source.
            // Since 2026-11-18 it is MERGED through the shared ContactUnreadSweep.applyTo
            // (an unknown peek keeps the shown dot) — still no arithmetic here.
            viewModel.contains("val contactSweep = it.contactUnreadSweep(") &&
                viewModel.contains("setContactDots(UnreadDotLog.SWEEP) { shown -> contactSweep.applyTo(shown) }"),
        )
        assertTrue(
            "the connect-time prime must publish per-contact counts from GroupManager.primeUnreadCounts's callback",
            viewModel.contains("gm.primeUnreadCounts(blockedContactIds = emptySet())"),
        )
    }

    /**
     * The dot log (UnreadDotLog, 2026-12-03) is only as complete as its choke point: each map
     * is written in exactly one place, the setter that also writes the log line. A new direct
     * `_groupUnreadCounts.value = …` would be a dot the log never mentions. (On iOS the
     * compiler holds this: the two maps are `private(set)` in AppState.)
     */
    @Test
    fun everyWriteOfTheDotMapsGoesThroughTheLoggingSetter() {
        for (map in listOf("_unreadCounts", "_groupUnreadCounts")) {
            val writes = Regex(Regex.escape(map) + """\.(value\s*=(?!=)|update\b|updateAndGet\b|getAndUpdate\b|compareAndSet\b|emit\b|tryEmit\b)""")
                .findAll(viewModel).map { it.value }.toList()
            assertTrue("$map is never written directly, found: $writes", writes.isEmpty())
        }
        assertTrue(
            "each map is handed to the one writer, which changes it and logs under one lock",
            viewModel.contains("setDots(_unreadCounts, group = false, why, evenIfSame, change)") &&
                viewModel.contains("setDots(_groupUnreadCounts, group = true, why, evenIfSame, change)") &&
                viewModel.contains("val after = dots.updateAndGet { shown -> before = shown; change(shown) }") &&
                viewModel.contains("UnreadDotLog.note(group, UnreadDotLog.lit(before), UnreadDotLog.lit(after), why, evenIfSame)"),
        )
        assertTrue(
            "the per-contact prime answers and the end of a session write no line",
            // The prime's write runs the read-stamp guard first (UnreadReadStampWiringSourceTest).
            viewModel.contains("setContactDots(why = null) { m ->") &&
                viewModel.contains("setContactDots(why = null) { emptyMap() }") &&
                viewModel.contains("setGroupDots(why = null) { emptyMap() }"),
        )
    }

    // -----------------------------------------------------------------------
    // Helpers (same idiom as AddContactDoneStateTest / ProcessWipeCoverTest)
    // -----------------------------------------------------------------------

    private fun String.functionSignature(signature: String): String {
        val start = indexOf(signature)
        assertTrue("precondition: `$signature` must exist", start >= 0)
        val end = indexOf(")", start).let { if (it < 0) length else it }
        return substring(start, end)
    }
}
