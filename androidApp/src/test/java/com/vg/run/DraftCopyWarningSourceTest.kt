package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Copy / Cut of a draft asks first, in both message composers on both platforms (owner
 * order 2026-12-16). SOURCE-LEVEL: the behaviour on a live field is proven by the
 * instrumented DraftCopyWarningTest (Android); this pins that every composer uses it.
 */
class DraftCopyWarningSourceTest {

    private fun src(path: String) =
        stripComments(File(repoRoot(), path).readText()).filterNot { it.isWhitespace() }

    private val android = "androidApp/src/main/java/com/vg/run/"
    private val ios = "iosApp/iosApp/"

    @Test
    fun android_bothComposersSitInsideTheWarning() {
        for ((file, tag) in listOf(
            "ConversationScreen.kt" to "message_input",
            "GroupConversationScreen.kt" to "group_message_input",
        )) {
            val s = src(android + file)
            val field = s.substringAfter(
                "DraftCopyWarning(text=inputText,onTextChange={inputText=it}){onValueChange->MessageField(", "",
            ).substringBefore("testTag=\"$tag\"", "")
            assertTrue("$file: the composer must sit inside DraftCopyWarning", field.isNotEmpty())
            assertTrue(
                "$file: the field must report its changes through the warning, or a cancelled Cut loses the text",
                field.contains("text=inputText,onValueChange=onValueChange,"),
            )
            assertEquals("$file has one message field", 1, Regex("MessageField\\(").findAll(s).count())
            assertEquals("$file builds no text field of its own", 0, Regex("TextField\\(").findAll(s).count())
        }
        // The one message field (MessageKeys.kt) hands every change on, typed on either keyboard.
        val field = src(android + "MessageKeys.kt")
        // (The app's own keys type through the field's own input connection: the same path.)
        assertTrue(field.contains("value=text,onValueChange=onValueChange,"))
    }

    @Test
    fun android_theClipboardIsWrittenOnlyAfterTheAnswer_withNoHashLeftInAnAlarm() {
        val s = src(android + "DraftCopyWarning.kt")
        val write = "SensitiveClipboard.copy(context,\"message\",text,clearAfterMs=null)"
        assertTrue(s.contains("if(text.isNullOrEmpty()||!gate.ask())return$write"))
        assertFalse("the platform clipboard must not be written directly", s.contains("platform.setClipEntry"))
    }

    @Test
    fun android_noWrapperOfTheClipboardCanCrashTheSelectionToolbar() {
        // Compose's toolbar asks the clipboard for its native manager and throws on anything
        // that is not an AndroidClipboard (a long-press killed the app on 2026-12-23).
        val main = File(repoRoot(), "androidApp/src/main/java")
        val providers = main.walkTopDown().filter { it.extension == "kt" }
            .filter { Regex("LocalClipboard\\s+provides").containsMatchIn(stripComments(it.readText())) }
            .toList()
        assertEquals("only DraftCopyWarning provides a clipboard", listOf("DraftCopyWarning.kt"), providers.map { it.name })
        val s = src(android + "DraftCopyWarning.kt")
        assertTrue("the wrapper must be an AndroidClipboard", s.contains("privateclassWarnedClipboard("))
        assertTrue(s.contains("):AndroidClipboardby(platformClipboardasAndroidClipboard){"))
    }

    @Test
    fun ios_bothComposersUseTheFieldAndShowTheWarning() {
        for (file in listOf("ConversationView.swift", "GroupViews.swift")) {
            val s = src(ios + file)
            assertTrue(file, s.contains("ComposerTextField(text:\$inputText,copyRequest:\$copyRequest,"))
            assertTrue(file, s.contains(".draftCopyWarning(\$copyRequest)"))
            assertFalse("$file: no plain TextField on the draft", s.contains("TextField(L10n.commonMessagePlaceholder"))
        }
    }

    @Test
    fun ios_copyAndCutOnlyAsk() {
        val s = src(ios + "UIComponents.swift")
        val field = s.substringAfter("finalclassDraftTextField:UITextField{").substringBefore("//MARK")
        assertTrue(field.contains("overridefunccopy(_sender:Any?){ask(thenRemove:false)}"))
        assertTrue(field.contains("overridefunccut(_sender:Any?){ask(thenRemove:true)}"))
        assertTrue(
            "the clipboard is written inside the request's copy closure only",
            field.substringAfter("onCopyRequest(DraftCopyRequest(copy:{").substringBefore("},close:")
                .contains("SensitivePasteboard.copy(picked,expiresAfter:nil,clearAfter:nil)"),
        )
        assertFalse("super would write the clipboard", field.contains("super.copy") || field.contains("super.cut"))
        assertTrue("no dragging the text out", s.contains("field.textDragInteraction?.isEnabled=false"))
    }
}
