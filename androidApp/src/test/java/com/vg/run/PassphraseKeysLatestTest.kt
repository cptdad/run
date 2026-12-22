package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The passphrase typed on the app's own keys must hold every press. Behind the dots a lost
 * or doubled character cannot be seen, and a correct passphrase then counts as a wrong
 * attempt (on the Maximum level a wipe follows the last one).
 *
 * - Two presses handled before one recomposition both land ([PassphraseKeysLatest]).
 * - The "Use the phone's keyboard" way out is off while the keys are off: tapped during a
 *   check it would clear the text the check is about to read.
 * - iPhone counts and deletes by the shared rule (UTF-16 units), not by Swift's joined
 *   characters, and each move prompt starts on the app's keys.
 *
 * Comments are stripped before a source check so prose cannot satisfy it.
 */
class PassphraseKeysLatestTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val ios = "iosApp/iosApp/"

    private fun flat(rel: String): String = SourcePins.stripped(rel).replace(Regex("\\s+"), " ")

    private fun count(text: String, piece: String): Int = text.split(piece).size - 1

    @Test
    fun twoPressesBeforeARecomposition_bothLand() {
        val latest = PassphraseKeysLatest("ab")
        assertEquals("abc", latest.typed("c"))
        // No composition in between: the screen's value is still "ab".
        assertEquals("abcd", latest.typed("d"))
    }

    @Test
    fun deleteAfterAPress_withoutARecomposition_removesThatPress() {
        val latest = PassphraseKeysLatest("ab")
        latest.typed("c")
        assertEquals("ab", latest.deleted())
        assertEquals("a", latest.deleted())
    }

    @Test
    fun theLongestPassphrase_takesNoMore() {
        val full = "x".repeat(CredentialPolicy.MAX_PASSPHRASE_LENGTH)
        val latest = PassphraseKeysLatest(full)
        assertNull(latest.typed("y"))
        assertEquals(full, latest.text)
    }

    @Test
    fun heldDelete_startsOver() {
        val latest = PassphraseKeysLatest("abc")
        assertEquals("", latest.cleared())
        assertEquals("d", latest.typed("d"))
    }

    @Test
    fun aComposition_takesTheScreensTextBack() {
        val latest = PassphraseKeysLatest("abc")
        latest.typed("d")
        // The screen cleared the field (a wrong attempt): the next composition says so.
        latest.text = ""
        assertEquals("e", latest.typed("e"))
    }

    @Test
    fun android_theKeysBuildOnTheLastPress_andEveryCallerTakesEveryChange() {
        val keys = flat(main + "PassphraseKeys.kt")
        assertTrue(keys.contains("val latest = remember { PassphraseKeysLatest(value) } latest.text = value"))
        assertTrue(keys.contains("onKey = { key -> latest.typed(key)?.let(onValueChange) }"))
        assertEquals("no press builds on the composed value", 0, count(keys, "onValueChange(value + key)"))
        // A caller that dropped a change would leave the keys ahead of the field.
        // Read at the keys' own call: the phone-keyboard field of the same screen assigns the
        // same way, and must not stand in for a keys call that stopped handing changes on.
        val callers = mapOf(
            "PinEntryScreen.kt" to listOf("PassphraseKeysArea( value = passphrase, onValueChange = { passphrase = it },"),
            "ChangePinScreen.kt" to listOf("PassphraseKeysArea( value = enteredPhrase, onValueChange = { enteredPhrase = it },"),
            "MoveToNewDeviceScreen.kt" to listOf("PassphraseKeysArea( value = enteredPhrase, onValueChange = { enteredPhrase = it },"),
            // Set-up hands the change on through its body's parameter.
            "PinSetupScreen.kt" to listOf(
                "PassphraseKeysArea( value = phrase, onValueChange = onPhraseChange,",
                "onPhraseChange = { enteredPhrase = it },",
            ),
        )
        for ((file, pieces) in callers) {
            val source = flat(main + file)
            assertEquals("$file has one keys call", 1, count(source, "PassphraseKeysArea("))
            for (piece in pieces) assertTrue("$file hands every change straight to its state: $piece", source.contains(piece))
        }
    }

    @Test
    fun theWayOut_isOffWhileTheKeysAreOff_onBothPlatforms() {
        assertTrue(
            flat(main + "PassphraseKeys.kt")
                .contains("TextButton( onClick = onUsePhoneKeyboard, enabled = enabled, modifier = Modifier.semantics { testTag = \"use_phone_keyboard\" }"),
        )
        assertTrue(
            flat(ios + "PassphraseKeyboardView.swift")
                .contains(".disabled(disabled) .accessibilityIdentifier(\"use_phone_keyboard\")"),
        )
    }

    @Test
    fun iPhone_countsAndDeletesByTheSharedRule() {
        val view = flat(ios + "PassphraseKeyboardView.swift")
        assertTrue(view.contains("text.utf16.count + key.utf16.count <= Int(CredentialPolicy.shared.MAX_PASSPHRASE_LENGTH)"))
        assertTrue(view.contains("onDelete: { text = PassphraseKeysText.deletingLastEntry(text) }"))
        assertTrue(view.contains("OwnKeysEditing.shared.deleteBackward(text: text, selStart: end, selEnd: end).text"))
        assertEquals("no dot count or cut by Swift's joined characters", 0, count(view, "text.count"))
        assertEquals(0, count(view, "text.removeLast()"))
        // No cut or delete by Swift's joined characters anywhere in the file: the cut at the
        // limit keeps everything that stands before it, and the debug builds' typing catcher
        // deletes by the same rule as the delete key.
        assertEquals(0, count(view, "removeLast()"))
        assertTrue(
            view.contains(
                "guard units.count > cap else { return text } var end = cap " +
                    "if end > 0, UTF16.isLeadSurrogate(units[end - 1]) { end -= 1 } " +
                    "return String(decoding: units[..<end], as: UTF16.self)",
            ),
        )
        assertTrue(view.contains("if !s.isEmpty { change(PassphraseKeysText.deletingLastEntry(s)) }"))
    }

    // A hold on the delete key removed the word (or the passphrase) and then, when let go,
    // one more character as an ordinary tap.
    @Test
    fun iPhone_aHeldDeleteKeyIsNotAlsoATap() {
        val view = flat(ios + "PassphraseKeyboardView.swift")
        assertTrue(view.contains("action: { if deletePress.letGoIsATap() { delete() } })"))
        assertTrue(
            view.contains(
                ".simultaneousGesture(LongPressGesture(minimumDuration: 0.6).onEnded { _ in deletePress.held() deleteHeld() })",
            ),
        )
        // The start of a press comes from gesture state, which also falls back when the system
        // takes the touch away: a hold that was cancelled cannot take the next tap with it.
        assertTrue(view.contains("@GestureState private var deleteFingerDown = false"))
        assertTrue(
            view.contains(
                ".simultaneousGesture(DragGesture(minimumDistance: 0) " +
                    ".updating(\$deleteFingerDown) { _, down, _ in if !down { deletePress.begin() } down = true })",
            ),
        )
        assertTrue(view.contains("func begin() { heldThisPress = false }"))
        // In the touch's own callback: a redraw comes too late for a quick tap.
        assertEquals(0, count(view, ".onChange(of: deleteFingerDown)"))
        assertTrue(view.contains("func letGoIsATap() -> Bool { let tap = !heldThisPress heldThisPress = false return tap }"))
        assertEquals("the delete key is the only key with a hold", 1, count(view, "LongPressGesture("))
    }

    @Test
    fun iPhone_eachMovePromptStartsOnTheAppsKeys() {
        val view = flat(ios + "MoveToNewDeviceView.swift")
        assertTrue(
            view.contains(
                "private func openCredentialPrompt(reissue: Bool) { clearCredentialEntry() phoneKeyboard = false " +
                    "ownKeyboardProven = OwnKeyboardStore.proven()",
            ),
        )
    }
}
