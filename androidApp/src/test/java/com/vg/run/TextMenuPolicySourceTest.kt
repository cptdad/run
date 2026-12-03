package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Every editable Compose text field offers "Autofill" in its long-press menu, and a
 * request started from there is a MANUAL one: the system hands the Autofill service
 * every text field of the window whether or not the window opted out
 * ([AutofillOptOutSourceTest]), lets it fill them, and afterwards offers to save what
 * was typed. Measured on an emulator with a test Autofill service: the vault
 * passphrase reached the service in clear text that way, and the passphrase field
 * also offered Paste although it must be typed by hand.
 *
 * So the entry is filtered out of every text menu of the app, and the passphrase
 * field has no menu at all. SOURCE-LEVEL (a menu is a property of a live window this
 * JVM tier cannot build); comment-stripped, so prose cannot satisfy the guard.
 */
class TextMenuPolicySourceTest {

    private val dir = File(repoRoot(), "androidApp/src/main/java/com/vg/run")

    private fun main(name: String): String = stripComments(File(dir, name).readText())

    @Test
    fun theFilters_removeTheAutofillEntry_andTheWholeMenu() {
        val src = main("DialogInteraction.kt").filterNot { it.isWhitespace() }
        assertTrue(
            "noAutofillMenuItem() must filter the Autofill entry out of the text menu",
            src.contains("funModifier.noAutofillMenuItem():Modifier=filterTextContextMenuComponents{it.key!=TextContextMenuKeys.AutofillKey}"),
        )
        assertTrue(
            "noTextMenu() must filter every entry out of the text menu",
            src.contains("funModifier.noTextMenu():Modifier=filterTextContextMenuComponents{false}"),
        )
    }

    @Test
    fun activityWindow_filtersTheEntryOnTheNavigationHost() {
        val src = main("MainActivity.kt")
        val body = braceBody(src, src.indexOf(") {", src.indexOf("private fun RunNavHost(")) + 2)
        val hostAt = body.indexOf("NavHost(")
        assertTrue("RunNavHost must call NavHost", hostAt >= 0)
        val args = body.substring(hostAt, body.indexOf(") {", hostAt))
        assertTrue("the NavHost modifier must carry noAutofillMenuItem()", args.contains(".noAutofillMenuItem()"))
    }

    @Test
    fun everyDialogWindow_filtersTheEntryThroughTheSharedRootModifier() {
        val src = main("DialogInteraction.kt")
        val funnel = braceBody(src, src.indexOf('{', src.indexOf("fun Modifier.keepUnlockedOnInteraction()")))
        assertTrue(
            "keepUnlockedOnInteraction() must apply noAutofillMenuItem()",
            funnel.contains("this.noAutofillMenuItem()"),
        )
    }

    /**
     * A window that opts out of Autofill directly, without the shared root modifier,
     * does not get the menu filter: such a surface must hold no text field.
     */
    @Test
    fun aWindowWithoutTheSharedRootModifier_holdsNoTextField() {
        val call = "ExcludeWindowFromAutofill()"
        var seen = 0
        for (file in dir.walkTopDown().filter { it.isFile && it.extension == "kt" && it.name != "DialogInteraction.kt" }) {
            val src = stripComments(file.readText())
            var at = src.indexOf(call)
            while (at >= 0) {
                seen++
                // The block the call sits in: walk back to its unmatched opening brace.
                var depth = 0
                var open = at
                while (open > 0) {
                    open--
                    if (src[open] == '}') depth++
                    if (src[open] == '{') { if (depth == 0) break; depth-- }
                }
                val block = braceBody(src, open)
                assertFalse(
                    "${file.name}: a window that calls $call directly holds a text field; " +
                        "put .noAutofillMenuItem() on its content root or use keepUnlockedOnInteraction()",
                    Regex("TextField\\(").containsMatchIn(block) && !block.contains(".noAutofillMenuItem()"),
                )
                at = src.indexOf(call, at + call.length)
            }
        }
        assertTrue("expected the direct opt-out call sites (lock countdown, settings menu)", seen >= 2)
    }

    @Test
    fun passphraseField_hasNoMenuAtAll() {
        val src = main("PinComponents.kt")
        val fieldAt = src.indexOf("OutlinedTextField(", src.indexOf("NoClipboardTextToolbar) {"))
        assertTrue("the passphrase field must exist under the no-op toolbar", fieldAt >= 0)
        val field = src.substring(fieldAt, src.indexOf("private object NoClipboardTextToolbar"))
        assertTrue("the passphrase field's modifier must carry noTextMenu()", field.contains(".noTextMenu()"))
    }

    /** Switching Compose back to its older menu would bypass the filters above. */
    @Test
    fun nobodySwitchesTheMenuImplementation() {
        for (file in File(repoRoot(), "androidApp/src").walkTopDown().filter { it.isFile && it.extension == "kt" && "/test/" !in it.path }) {
            assertFalse(
                "${file.name} must not set isNewContextMenuEnabled",
                stripComments(file.readText()).contains("isNewContextMenuEnabled"),
            )
        }
    }
}
