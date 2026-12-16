package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * K-01: a draft belongs to the target it was typed for. The group conversation's one input
 * field serves two targets (the group, or a private reply to one member); every change of that
 * target must go through the ONE draft-swap function on both platforms, so text typed for one
 * target is never silently re-addressed to another (the iOS keyboard return key included, since
 * it sends the current target's own draft). Comments are stripped first.
 *
 * SOURCE-LEVEL for the two screens (no Compose / SwiftUI runtime at this tier); the swap rule
 * itself is unit-tested on [GroupReplyDrafts].
 */
class GroupDraftParitySourceTest {

    private val android = SourcePins.stripped(SourcePins.GROUP_CONVERSATION_SCREEN)
    private val ios = SourcePins.stripped("iosApp/iosApp/GroupViews.swift")

    private fun count(src: String, needle: String): Int = src.windowed(needle.length).count { it == needle }

    @Test
    fun android_everyTargetChange_goesThroughSetReplyTarget() {
        // The only direct write of the target is inside setReplyTarget.
        assertEquals(1, count(android, "privateReplyTo = "))
        val fn = android.substringAfter("fun setReplyTarget(").substringBefore("\n    }\n")
        assertTrue(fn.contains("replyDrafts.swap(from, inputText, next?.first)"))
        assertTrue(fn.contains("privateReplyTo = next"))
        assertTrue(android.contains("onReply = { setReplyTarget(message.senderContactId to message.senderAlias) }"))
        assertTrue(android.contains(".clickable { setReplyTarget(null) }"))
        // RAM-only: plain remember, never saveable.
        assertTrue(android.contains("val replyDrafts = remember(groupId) { GroupReplyDrafts() }"))
        assertFalse(android.contains("rememberSaveable"))
    }

    @Test
    fun ios_everyTargetChange_goesThroughSetReplyTarget() {
        assertEquals(1, count(ios, "privateReplyTo = next"))
        // No other assignment of the target (the declaration is the only other mention with `=`).
        assertEquals(0, count(ios, "privateReplyTo = nil\n"))
        assertEquals(0, count(ios, "privateReplyTo = (msg"))
        val fn = ios.substringAfter("private func setReplyTarget(").substringBefore("\n    }\n")
        assertTrue(fn.contains("replyDrafts.swap(from: from, current: inputText, to: next?.contactId)"))
        assertTrue(ios.contains("setReplyTarget((msg.senderContactId, msg.senderAlias))"))
        assertTrue(ios.contains("Button { setReplyTarget(nil) } label: {"))
        assertTrue(ios.contains("@State private var replyDrafts = GroupReplyDrafts()"))
        assertFalse("drafts are never persisted", ios.contains("@AppStorage") || ios.contains("@SceneStorage"))
        // The ids the e2e suite keys on survive.
        for (id in listOf("composer_private_chip_close", "composer_private_chip", "group_message_input", "group_send_button")) {
            assertTrue(id, ios.contains("\"$id\""))
        }
    }

    @Test
    fun swap_keepsOneDraftPerTarget_andNeverReAddresses() {
        val d = GroupReplyDrafts()
        // Typing for the group, then replying privately to A: the field starts empty.
        assertEquals("", d.swap(from = null, current = "for the group", to = "A"))
        // Typing for A, then moving to B: A's text is parked, B starts empty.
        assertEquals("", d.swap(from = "A", current = "for A", to = "B"))
        // Back to the group: its own draft returns.
        assertEquals("for the group", d.swap(from = "B", current = "", to = null))
        // And A's draft is still A's.
        assertEquals("for A", d.swap(from = null, current = "", to = "A"))
        // Same target: nothing changes.
        assertEquals("keep", d.swap(from = "A", current = "keep", to = "A"))
        // A blank draft is not stored.
        assertEquals("", d.swap(from = "A", current = "   ", to = "B"))
        assertEquals("", d.swap(from = "B", current = "", to = "A"))
    }
}
