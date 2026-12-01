package com.vg.run

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * A group conversation never acknowledges messages behind the open group info.
 *
 * Group info lies OVER the conversation on both platforms (an overlay on Android, a sheet on
 * iPhone), and the conversation's poll loop keeps running underneath. A fetch is acknowledged
 * once its messages are on the list — and the relay then drops them. Behind the info nobody
 * sees them, and a user who leaves the app from there has lost them (the list is RAM only).
 *
 * Two checks are needed, and this test pins both on both platforms:
 *  1. before the fetch: nothing is fetched while the info is open;
 *  2. after the fetch: the info may have been opened while the request was on its way
 *     (it suspends for relay I/O over Tor) — the fetch is then HELD, uncommitted, until the
 *     info closes. Not given back: a fetch also carries roster notices that are handed out
 *     once (review 7baa237). Leaving the screen abandons a held fetch (the teardown path).
 */
class GroupInfoCoveredFetchSourceTest {

    @Test
    fun androidChecksBeforeAndAfterTheFetch() {
        val src = read("androidApp/src/main/java/com/vg/run/GroupConversationScreen.kt")
        val fetch = src.indexOf("groupMgr.pollGroupPending(groupId)")
        val commit = src.indexOf("drain.commit()")
        assertTrue("precondition: the poll and its commit must exist", fetch in 0 until commit)
        assertTrue(
            "the loop must skip the fetch while group info is open",
            src.substring(0, fetch).contains("if (covered) continue"),
        )
        val between = src.substring(fetch, commit)
        val hold = between.indexOf("while (covered)")
        assertTrue("the loop must wait for group info to close once the fetch has returned", hold >= 0)
        assertTrue(
            "the hold must come before any message is put on the list",
            hold < between.indexOf("messages.add("),
        )
        assertTrue(
            "a held fetch must not be given back (it carries one-time roster notices)",
            !between.substring(0, between.indexOf("messages.add(")).contains("drain.abandon()"),
        )
    }

    @Test
    fun iosChecksBeforeAndAfterTheFetch() {
        val src = read("iosApp/iosApp/GroupViews.swift")
        val fetch = src.indexOf("appState.pollGroupPending(groupId: groupId)")
        assertTrue("precondition: the poll must exist", fetch >= 0)
        assertTrue(
            "the loop must skip the fetch while the info sheet is open",
            src.substring(0, fetch).contains("if showInfo { continue }"),
        )
        val after = src.substring(fetch)
        val hold = after.indexOf("while showInfo")
        val firstUse = after.indexOf("drain?.messages")
        assertTrue("the loop must wait for the info sheet to close once the fetch has returned", hold >= 0)
        assertTrue("the hold must come before the messages are used", hold < firstUse)
        assertTrue(
            "a held fetch is abandoned only when the screen is left meanwhile",
            after.substring(hold, firstUse).contains("Task.isCancelled || !appState.isConversationPollCurrent(session)"),
        )
    }

    private fun read(relativePath: String): String =
        stripComments(File(repoRoot(), relativePath).readText())
}
