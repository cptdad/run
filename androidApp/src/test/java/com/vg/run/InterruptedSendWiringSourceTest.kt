package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The "a send is in flight" mark ([InterruptedSend], commonMain) at every seam, on both
 * platforms (owner order 2026-12-10: leaving the app before a message went out shows a
 * modal at the next unlock).
 *
 * What this pins:
 *  - a 1:1 send and a group send `begin` BEFORE their first attempt / fan-out;
 *  - `end` is reached ONLY behind the session-current check (Android `sessionStillCurrent`,
 *    iOS `isSendSessionCurrent` inside `endSendMark`), and never from a `finally` / `defer`
 *    (those also run when a lock or a wipe cancels the job, where the mark must stay);
 *  - the user's OWN cancel is a known outcome and clears the mark: Android
 *    `cancelUndeliveredSend` (bubble deleted mid-send; the lock's `cancelInFlightSends` does
 *    not), iOS a cancelled send Task (only blocking from the conversation cancels one);
 *  - the session-ended exit of the iOS loop does not end the mark;
 *  - `settleAtUnlock` runs once at each platform's unlock seam, right after the session
 *    begins and the vault is published;
 *  - both contact lists use the same ids and the same strings.
 *
 * SOURCE-LEVEL, like [SendSessionLockWiringSourceTest]: `RunViewModel` and the Swift
 * `AppState` are not constructible at this module's plain-JVM tier.
 */
class InterruptedSendWiringSourceTest {

    private val viewModel: String by lazy { SourcePins.stripped(SourcePins.RUN_VIEW_MODEL) }
    private val contactListScreen: String by lazy { SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN) }
    private val iosController: String by lazy {
        stripComments(File(repoRoot(), "shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt").readText())
    }
    private val appState: String by lazy { stripComments(iosAppStateSources()) }
    private val iosContactList: String by lazy {
        stripComments(File(repoRoot(), "iosApp/iosApp/ContactListView.swift").readText())
    }

    private companion object {
        const val BEGIN = "InterruptedSend.begin("
        const val END = "InterruptedSend.end("
        const val SETTLE = "InterruptedSend.settleAtUnlock("
        const val IOS_BEGIN = "InterruptedSend.shared.begin("
        const val IOS_END = "InterruptedSend.shared.end("
    }

    private fun String.count(needle: String): Int = split(needle).size - 1

    @Test
    fun androidDirectSend_beginsBeforeTheFirstAttempt_andEndsOnlyBehindTheSessionCheck() {
        val body = functionBody(viewModel, "fun sendMessageInBackground(")
        assertEquals(1, body.count(BEGIN))
        assertEquals(1, body.count(END))
        assertTrue("begin comes before the first attempt", body.indexOf(BEGIN) < body.indexOf("mm.sendMessageWithOutcome("))
        val endLine = body.lines().single { it.contains(END) }
        assertTrue("end only when the outcome is known: $endLine", endLine.contains("if (outcomeKnown && "))
        val known = body.lines().single { it.contains("val outcomeKnown = ") }
        assertTrue("known only while the job is live: $known", known.contains("isActive"))
        assertTrue("known only in the current session: $known", known.contains("sessionStillCurrent(sendEpoch)"))
        assertTrue("the mark is cleared once: $endLine", endLine.contains("markOwed.compareAndSet(markVault, null)"))
        assertTrue("end comes after the attempt loop", body.indexOf(END) > body.indexOf("mm.sendMessageWithOutcome("))
        assertFalse("never from a finally (it also runs on cancellation)", body.contains("finally"))
    }

    @Test
    fun androidDeleteOfABubbleMidSend_clearsTheMark_theLockCancelDoesNot() {
        val delete = functionBody(viewModel, "fun cancelUndeliveredSend(sendToken: String)")
        assertTrue(delete.contains("running.job.cancel()"))
        assertTrue("takes the mark exactly once", delete.contains("running.markOwed.getAndSet(null) ?: return"))
        assertEquals(1, delete.count(END))
        assertTrue(delete.indexOf("getAndSet(null)") < delete.indexOf(END))
        val lock = functionBody(viewModel, "private fun cancelInFlightSends()")
        assertEquals("a lock / wipe leaves the mark", 0, lock.count(END))
        assertEquals("the job, the delete and the group send: nothing else ends a mark", 3, viewModel.count(END))
    }

    @Test
    fun androidGroupSend_beginsBeforeTheFanOut_andEndsOnlyBehindTheSessionCheck() {
        val body = functionBody(viewModel, "fun sendGroupMessageInBackground(")
        assertEquals(1, body.count(BEGIN))
        assertEquals(1, body.count(END))
        val sendAt = body.indexOf("groupManager?.sendGroupMessage(")
        assertTrue(body.indexOf(BEGIN) in 0 until sendAt)
        val checkAt = body.indexOf("if (!sessionStillCurrent(sendEpoch)) return@launch", sendAt)
        assertTrue("the session check follows the send", checkAt > sendAt)
        assertTrue("end sits behind that check", body.indexOf(END) > checkAt)
        assertTrue("end only while the job is live", body.lines().single { it.contains(END) }.contains("isActive"))
        assertFalse(body.contains("finally"))
    }

    @Test
    fun iosDirectSendLoop_beginsBeforeTheFirstAttempt_andNeverEndsOnSessionEnd() {
        val body = functionBody(appState, "func runDirectSendLoop(")
        assertEquals(1, body.count(IOS_BEGIN))
        assertTrue(body.indexOf(IOS_BEGIN) < body.indexOf("await sendMessage("))
        assertFalse("never from a defer", body.contains("defer"))
        for (line in body.lines()) {
            if (line.contains("return .sessionEnded")) {
                assertFalse("a session-ended exit must leave the mark: $line", line.contains("endSendMark"))
            }
        }
        // delivered, failed (retries spent / transport down) and the user's own cancel end it.
        assertEquals(3, body.count("endSendMark("))
        val cancelAt = body.indexOf("if Task.isCancelled {")
        assertTrue(cancelAt >= 0)
        assertTrue(
            "the cancelled exit clears the mark through the guarded helper",
            body.indexOf("endSendMark(", cancelAt) in cancelAt until body.indexOf("return .cancelled", cancelAt),
        )
    }

    @Test
    fun iosEndSendMark_isTheOnlyEnd_behindTheSessionCheck() {
        assertEquals("exactly one InterruptedSend.end on iOS", 1, appState.count(IOS_END))
        val helper = functionBody(appState, "func endSendMark(")
        assertTrue(helper.contains("isSendSessionCurrent(sendEpoch)"))
        assertTrue(helper.indexOf("isSendSessionCurrent(sendEpoch)") < helper.indexOf(IOS_END))
    }

    @Test
    fun iosOnlyBlockingFromTheConversationCancelsASendTask() {
        // The premise of clearing the mark on a cancelled Task: nothing but the user's own
        // block cancels one. A lock or a wipe ends the session instead (the epoch).
        val conversation = stripComments(File(repoRoot(), "iosApp/iosApp/ConversationView.swift").readText())
        val groups = stripComments(File(repoRoot(), "iosApp/iosApp/GroupViews.swift").readText())
        val cancelAll = "for t in sendTasks { t.cancel() }"
        assertEquals(1, conversation.count(cancelAll))
        assertTrue(functionBody(conversation, "private func blockFromConversation()").contains(cancelAll))
        assertEquals(0, groups.count(cancelAll))
        assertFalse(Regex("""sendTasks\S*\.cancel\(\)""").containsMatchIn(conversation.replace(cancelAll, "")))
        assertFalse(Regex("""sendTasks\S*\.cancel\(\)""").containsMatchIn(groups))
    }

    @Test
    fun iosGroupSend_beginsBeforeTheFanOut_andEndsThroughTheGuardedHelper() {
        val body = functionBody(appState, "func sendGroupMessage(groupId: String, text: String, sessionEpoch sendEpoch: Int64)")
        assertEquals(1, body.count(IOS_BEGIN))
        assertTrue(body.indexOf(IOS_BEGIN) < body.indexOf("Task.detached"))
        assertEquals(1, body.count("endSendMark("))
        assertTrue(body.indexOf("endSendMark(") > body.indexOf("Task.detached"))
        assertFalse(body.contains("defer"))
    }

    @Test
    fun theMarkIsSettledOnceAtEachUnlockSeam() {
        val android = functionBody(viewModel, "fun onVaultOpened(openedVault: VaultDatabase)")
        assertEquals(1, viewModel.count(SETTLE))
        assertTrue(android.indexOf("vault = openedVault") < android.indexOf(SETTLE))
        assertTrue(android.indexOf("SendSession.shared.beginSession()") < android.indexOf(SETTLE))
        // 3.0: the managers are built in startSessionAfterFirstUnlock, behind the first-unlock barrier.
        assertTrue("before the managers (and so any send) exist", android.indexOf(SETTLE) < android.indexOf("startSessionAfterFirstUnlock("))

        val ios = functionBody(iosController, "private fun adoptOpenedVault(opened: VaultDatabase)")
        assertEquals(1, iosController.count(SETTLE))
        assertTrue(ios.indexOf("vault = opened") < ios.indexOf(SETTLE))
        assertTrue(ios.indexOf("SendSession.shared.beginSession()") < ios.indexOf(SETTLE))
        assertTrue(ios.indexOf(SETTLE) < ios.indexOf("createSessionManagers("))
    }

    @Test
    fun bothContactListsUseTheSameIdsAndStrings() {
        for (id in listOf("send_interrupted_alert", "send_interrupted_ok")) {
            assertTrue("Android needs $id", contactListScreen.contains("\"$id\""))
            assertTrue("iOS needs $id", iosContactList.contains("\"$id\""))
        }
        assertTrue(contactListScreen.contains("R.string.send_interrupted_title"))
        assertTrue(contactListScreen.contains("R.string.send_interrupted_body"))
        assertTrue(contactListScreen.contains("R.string.common_ok"))
        assertTrue(iosContactList.contains("L10n.sendInterruptedTitle"))
        assertTrue(iosContactList.contains("L10n.sendInterruptedBody"))
        // The owner's fixed wording.
        val xml = File(repoRoot(), "androidApp/src/main/res/values/strings_contact_list.xml").readText()
        assertTrue(xml.contains("<string name=\"send_interrupted_title\">Important!</string>"))
        assertTrue(
            xml.contains(
                "<string name=\"send_interrupted_body\">You left the app before a message was sent. " +
                    "Note how the message bubble goes from transparent to opaque once the message has gone out.</string>",
            ),
        )
    }
}
