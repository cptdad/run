package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A failed 1:1 send is a failed bubble with a manual Retry / Delete, on BOTH platforms
 * (2026-12-09). Pins that both offer the two actions on a failed sent bubble under the same
 * ids, and that the iOS Retry reuses the bubble (no new message appended) and never goes
 * through the 1 s "hold" path.
 *
 * SOURCE-LEVEL: the SwiftUI / Compose lifecycle is verified by build + e2e
 * (resilience.tor-death.multi.spec.ts), this keeps the two sides from drifting apart.
 */
class FailedBubbleRetryParitySourceTest {

    private val ids = listOf("failed_bubble_actions", "failed_bubble_retry", "failed_bubble_delete")

    private val android: String by lazy { stripComments(SourcePins.text(SourcePins.CONVERSATION_SCREEN)) }
    private val ios: String by lazy {
        stripComments(SourcePins.text("iosApp/iosApp/ConversationView.swift"))
    }

    @Test
    fun bothPlatformsOfferRetryAndDeleteUnderTheSameIds() {
        for (id in ids) {
            assertTrue("Android conversation screen must tag $id", android.contains("testTag(\"$id\")") || android.contains("testTag = \"$id\""))
            assertTrue("iOS conversation view must carry $id", ios.contains("\"$id\""))
        }
        assertTrue(android.contains("R.string.common_retry") && android.contains("R.string.common_delete"))
        assertTrue(ios.contains("L10n.commonRetry") && ios.contains("L10n.commonDelete"))
    }

    @Test
    fun iosOnlyFailedSentBubblesOpenThePopup() {
        assertTrue(ios.contains("if msg.isSent && msg.failed { failedActionId = msg.id }"))
    }

    @Test
    fun iosRetryReusesTheBubbleAndSkipsTheHold() {
        val retry = functionBody(ios, "private func retryFailedSend(", "ConversationView.swift")
        assertTrue("retry must flip the same bubble back to pending", retry.contains("messages[idx] = ChatMessage("))
        assertTrue(retry.contains("failed: false"))
        assertTrue(retry.contains("startSend(msgId: id, text: text)"))
        assertFalse("retry must not append a second bubble", retry.contains("messages.append"))
        assertFalse("a retry never takes the hold path", retry.contains("heldSent.hold"))
    }

    @Test
    fun iosFreshSendAndRetryShareOneSendPathWithTheEpochCapture() {
        val start = functionBody(ios, "private func startSend(", "ConversationView.swift")
        assertTrue(start.contains("SendSession.companion.shared.sessionEpoch"))
        assertTrue(start.contains("isSendSessionCurrent(sendEpoch)"))
        val fresh = functionBody(ios, "private func sendMessage()", "ConversationView.swift")
        assertTrue(fresh.contains("startSend(msgId: msgId, text: text)"))
        assertEquals("only the fresh send appends a bubble", 1, ios.split("messages.append(ChatMessage(id: msgId").size - 1)
    }

    @Test
    fun deleteRemovesOnlyAFailedBubble() {
        val del = functionBody(ios, "private func deleteFailedBubble(", "ConversationView.swift")
        assertTrue(del.contains(".failed"))
        assertTrue(del.contains("messages.remove(at: idx)"))
    }
}
