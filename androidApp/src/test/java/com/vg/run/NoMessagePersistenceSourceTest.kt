package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Owner directive 2026-12-09: message content is NEVER persisted, in any form, sealed or not.
 * The vault side (no message table) is pinned by `LegacyMessageTableRemovalTest`; these pins
 * cover the other places a text could reach the disk:
 *  - the conversation input on both platforms is plain RAM state (`remember` / `@State`), never
 *    saved UI state (`rememberSaveable`, `SavedStateHandle`, `@SceneStorage`, `@AppStorage`);
 *  - a relay-group send keeps its sealed bytes for the post call only: the group record has no
 *    byte field for posts, and `sendLocked` hands `sealed.blob` to the post and the wipe, nowhere else.
 * Comments are stripped first, so prose that names a call cannot satisfy or trip a pin.
 */
class NoMessagePersistenceSourceTest {

    @Test
    fun android_messageInputs_areRamOnly() {
        for (rel in listOf(SourcePins.CONVERSATION_SCREEN, SourcePins.GROUP_CONVERSATION_SCREEN)) {
            val src = SourcePins.stripped(rel)
            assertTrue("$rel: the input is plain remember", src.contains("var inputText by remember { mutableStateOf(\"\") }"))
            assertFalse("$rel: no saved UI state", src.contains("rememberSaveable"))
        }
        val main = File(repoRoot(), "androidApp/src/main/java")
        val users = main.walkTopDown().filter { it.isFile && it.extension == "kt" }
            .filter { stripComments(it.readText()).contains("SavedStateHandle") }
            .map { it.name }.toList()
        assertEquals("no SavedStateHandle anywhere in the app", emptyList<String>(), users)
    }

    @Test
    fun ios_messageInputs_areRamOnly() {
        for (rel in listOf("iosApp/iosApp/ConversationView.swift", "iosApp/iosApp/GroupViews.swift")) {
            val src = SourcePins.stripped(rel)
            assertTrue("$rel: the input is plain @State", Regex("""@State private var inputText\s*=\s*""""").containsMatchIn(src))
            assertFalse("$rel: no @AppStorage", src.contains("@AppStorage"))
            assertFalse("$rel: no @SceneStorage", src.contains("@SceneStorage"))
        }
        val swift = File(repoRoot(), "iosApp/iosApp").walkTopDown().filter { it.isFile && it.extension == "swift" }
            .filter { stripComments(it.readText()).contains("@SceneStorage") }
            .map { it.name }.toList()
        assertEquals("no scene state restoration anywhere in the app", emptyList<String>(), swift)
    }

    @Test
    fun relayGroupRecord_carriesNoPostBytes_andTheSendKeepsTheSealedBytesInRamOnly() {
        val store = SourcePins.stripped("shared/src/commonMain/kotlin/com/vg/run/GroupV2Store.kt")
        assertFalse("the group record has no pending-post list", store.contains("pendingPosts"))
        val post = Regex("""class GroupV2PendingPost\(([^)]*)\)""").find(store)
        assertTrue("a pending-post record, if one comes back, carries no bytes", post == null || !post.groupValues[1].contains("ByteArray"))
        val encoder = functionBody(store, "fun encodeState(", "GroupV2Store.kt")
        assertTrue("the old pending-posts slot is always written empty", encoder.contains("w.u8(0)\n            w.lostList(s.lost, MAX_LOST)"))

        val manager = SourcePins.stripped("shared/src/commonMain/kotlin/com/vg/run/GroupV2Manager.kt")
        assertFalse(manager.contains("pendingPosts"))
        val send = functionBody(manager, "private fun sendLocked(", "GroupV2Manager.kt")
        assertEquals("sealed.blob goes to the post and the wipe only", 2, Regex("""sealed\.blob""").findAll(send).count())
        assertTrue(send.contains("api.post(st.groupId, st.ownSlot, st.memberCap, sealed.version, sealed.blob)"))
        assertTrue(send.contains("sealed.blob.secureWipe()"))
    }
}
