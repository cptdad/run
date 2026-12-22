package com.vg.run

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The passphrase is typed on the app's OWN keys (2026-12-19), on both platforms: text typed on
 * the phone's keyboard stays in the keyboard's process after Rún's has ended (measured), and
 * nothing the app does can clear another process.
 *
 * These pins hold the wiring: every screen that takes the passphrase uses the app's keys, the
 * field of the app's keys is not a text field (nothing can start an input method for it), the
 * phone's keyboard is offered only for the CURRENT passphrase of a vault not yet proven
 * typeable, a new passphrase never gets that offer, and a wipe forgets the proof.
 * Comments are stripped first so prose cannot satisfy a check.
 *
 * SOURCE-LEVEL: the screens need a real Android / iOS runtime this JVM tier does not have. The
 * key table itself is unit-tested in shared (PassphraseKeyboardTest); the result on a phone is
 * measured (memory search of the keyboard's process after a lock).
 */
class PassphraseOwnKeyboardSourceTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val ios = "iosApp/iosApp/"

    private val androidKeys = SourcePins.stripped(main + "PassphraseKeys.kt")
    private val androidField = SourcePins.stripped(main + "PinComponents.kt")
    private val iosKeys = SourcePins.stripped(ios + "PassphraseKeyboardView.swift")
    private val iosComponents = SourcePins.stripped(ios + "UIComponents.swift")

    private fun callers(dir: String, ext: String, call: String): Map<String, String> =
        File(repoRoot(), dir).walkTopDown()
            .filter { it.isFile && it.extension == ext }
            .associate { it.name to stripComments(it.readText()) }
            .filterValues { it.contains(call) }
            .also { assertTrue("no $ext caller of $call under $dir: this guard must never scan nothing", it.isNotEmpty()) }

    /** The argument list of every `call(` in [src], up to its closing bracket. */
    private fun argumentLists(src: String, call: String): List<String> {
        val out = mutableListOf<String>()
        var from = src.indexOf(call)
        while (from >= 0) {
            var depth = 0
            var i = from + call.length - 1
            val start = i
            while (i < src.length) {
                when (src[i]) { '(' -> depth++; ')' -> { depth--; if (depth == 0) break } }
                i++
            }
            out += src.substring(start, i + 1)
            from = src.indexOf(call, i)
        }
        return out
    }

    // --- every passphrase screen uses the app's keys -------------------------------------

    @Test
    fun android_everyPassphraseScreenUsesTheOwnKeys_exceptRecovery() {
        val users = callers(main, "kt", "PassphraseInputField(") - "PinComponents.kt"
        // A new screen that takes the passphrase must be added here ON PURPOSE, with its keys.
        assertEquals(
            setOf("PinEntryScreen.kt", "PinSetupScreen.kt", "ChangePinScreen.kt", "MoveToNewDeviceScreen.kt", "RecoveryEntryScreen.kt"),
            users.keys,
        )
        for ((file, src) in users - "RecoveryEntryScreen.kt") {
            val calls = argumentLists(src, "PassphraseInputField(")
            assertTrue(file, calls.isNotEmpty())
            for (c in calls) assertTrue("$file: a passphrase field without the app's keys", c.contains("ownKeyboard = "))
            assertTrue("$file: the keys themselves", src.contains("PassphraseKeysArea("))
            assertTrue("$file: an accepted passphrase is noted", src.contains("OwnKeyboardStore.noteAccepted("))
        }
        // The recovery screen (a PIN level's way back in) stays on the phone's keyboard.
        assertFalse(users.getValue("RecoveryEntryScreen.kt").contains("ownKeyboard"))
    }

    @Test
    fun ios_everyPassphraseScreenUsesTheOwnKeys_exceptRecovery() {
        val users = callers(ios, "swift", "PassphraseField(") - "UIComponents.swift" - "PassphraseKeyboardView.swift"
        assertEquals(
            setOf("PinEntryView.swift", "PinSetupView.swift", "ChangePinView.swift", "MoveToNewDeviceView.swift", "ProtectionLevelView.swift"),
            users.keys,
        )
        for ((file, src) in users - "ProtectionLevelView.swift") {
            val calls = argumentLists(src, "PassphraseField(").filterNot { it.contains("OwnKeyboardPassphraseField") }
            assertTrue(file, calls.isNotEmpty())
            for (c in calls) assertTrue("$file: a passphrase field without the app's keys", c.contains("ownKeyboard: "))
            assertTrue("$file: the keys themselves", src.contains("PassphraseKeysArea("))
            assertTrue("$file: an accepted passphrase is noted", src.contains("OwnKeyboardStore.noteAccepted("))
        }
        assertFalse(users.getValue("ProtectionLevelView.swift").contains("ownKeyboard"))
    }

    // --- the field of the app's keys is not a text field ---------------------------------

    @Test
    fun android_theOwnKeysFileStartsNoInputMethod() {
        for (banned in listOf("TextField(", "BasicTextField", "KeyboardOptions", "KeyboardActions", "LocalSoftwareKeyboardController",
            "LocalTextInputService", "PlatformTextInput", "onKeyEvent", "onPreviewKeyEvent", "ClipboardManager", "LocalClipboard")) {
            assertFalse("PassphraseKeys.kt must not use $banned", androidKeys.contains(banned))
        }
        // The switch in the shared component: own keys first, and it returns before the text field.
        val body = androidField.substringAfter("fun PassphraseInputField(")
        val own = body.indexOf("OwnKeyboardPassphraseField(")
        val text = body.indexOf("OutlinedTextField(")
        assertTrue(own in 0 until text)
        assertTrue(body.substring(own, text).contains("return"))
        assertTrue("phone keyboard unless asked otherwise would be the wrong default to copy", body.contains("ownKeyboard: Boolean = false"))
    }

    @Test
    fun android_programmaticSetTextIsDebugOnly() {
        val field = androidKeys.substringAfter("internal fun OwnKeyboardPassphraseField(").substringBefore("private val KeyHeight")
        assertEquals(1, Regex("""\bsetText\s*\{""").findAll(field).count())
        assertTrue(Regex("""if \(BuildConfig\.DEBUG\) \{\s*setText \{""").containsMatchIn(field))
        // What assistive technology gets: dots, marked as a password. Never the characters.
        assertTrue(field.contains("clearAndSetSemantics"))
        assertTrue(field.contains("password()"))
        assertTrue(field.contains("editableText = AnnotatedString(dots)"))
        assertFalse(field.contains("AnnotatedString(value)"))
    }

    @Test
    fun ios_theOwnKeysTakeNoKeyboardFocusInRelease() {
        // Everything between `#if DEBUG` and its `#else` / `#endif` is the test seam; the rest ships.
        val shipped = Regex("""#if DEBUG.*?(#else|#endif)""", RegexOption.DOT_MATCHES_ALL).replace(iosKeys, "")
        assertTrue("the seam must be found, or this check scans the debug code too", shipped.length < iosKeys.length)
        for (banned in listOf("UITextField", "UITextView", "TextField(", "SecureField(", "TextEditor(", "UIKeyInput", "UITextInput",
            "becomeFirstResponder", "inputView", "UIPasteboard", "FocusState")) {
            assertFalse("release code of PassphraseKeyboardView.swift must not use $banned", shipped.contains(banned))
        }
        // The seam itself exists only in debug builds and shows no keyboard of its own.
        val seam = iosKeys.substringAfter("private struct DebugTypingCatcher")
        assertTrue(seam.contains("override var inputView: UIView? { noKeyboard }"))
        assertTrue(Regex("""#if DEBUG\s*private struct DebugTypingCatcher""").containsMatchIn(iosKeys))
        // The shared component: own keys are a branch of their own, not a text field with a flag.
        val body = iosComponents.substringAfter("struct PassphraseField: View").substringBefore("private struct PasteBlockedSecureField")
        assertTrue(body.contains("if ownKeyboard {"))
        assertTrue(body.contains("OwnKeyboardPassphraseField("))
        assertTrue(body.contains("var ownKeyboard = false"))
    }

    // --- the phone's keyboard: only for a CURRENT passphrase not yet proven ---------------

    @Test
    fun aNewPassphraseIsNeverOfferedThePhoneKeyboard() {
        val androidSetup = SourcePins.stripped(main + "PinSetupScreen.kt")
        assertFalse(androidSetup.contains("offerPhoneKeyboard"))
        assertTrue(androidSetup.contains("ownKeyboard = true"))
        val iosSetup = SourcePins.stripped(ios + "PinSetupView.swift")
        assertFalse(iosSetup.contains("offerPhoneKeyboard"))
        assertTrue(iosSetup.contains("ownKeyboard: true"))

        // Change: only the step that asks for the current passphrase, and choosing the new one
        // puts the app's keys back.
        val androidChange = SourcePins.stripped(main + "ChangePinScreen.kt")
        assertTrue(androidChange.contains("offerPhoneKeyboard = step == ChangeStep.ENTER_CURRENT && !ownKeyboardProven"))
        assertTrue(Regex("""phoneKeyboard = false\s*step = ChangeStep\.CHOOSE_NEW""").containsMatchIn(androidChange))
        val iosChange = SourcePins.stripped(ios + "ChangePinView.swift")
        assertTrue(iosChange.contains("offerPhoneKeyboard: step == .enterCurrent && !ownKeyboardProven"))
        assertTrue(Regex("""phoneKeyboard = false\s*step = \.chooseNew""").containsMatchIn(iosChange))
    }

    @Test
    fun theOfferDependsOnTheProof_andChoosingItClearsWhatWasTyped() {
        for (file in listOf("PinEntryScreen.kt", "MoveToNewDeviceScreen.kt")) {
            val src = SourcePins.stripped(main + file)
            assertTrue(file, src.contains("val ownKeyboardProven = remember { OwnKeyboardStore.proven(context) }"))
            assertTrue(file, src.contains("offerPhoneKeyboard = !ownKeyboardProven"))
        }
        for (file in listOf("PinEntryView.swift", "MoveToNewDeviceView.swift")) {
            val src = SourcePins.stripped(ios + file)
            assertTrue(file, src.contains("@State private var ownKeyboardProven = OwnKeyboardStore.proven()"))
            assertTrue(file, src.contains("offerPhoneKeyboard: !ownKeyboardProven"))
        }
        // Switching keyboards starts the entry over: nothing typed on one is carried to the other.
        for (file in listOf("PinEntryScreen.kt", "ChangePinScreen.kt", "MoveToNewDeviceScreen.kt")) {
            assertTrue(file, Regex("""onUsePhoneKeyboard = \{ \w+ = ""; phoneKeyboard = true \}""").containsMatchIn(SourcePins.stripped(main + file)))
        }
        for (file in listOf("PinEntryView.swift", "ChangePinView.swift", "MoveToNewDeviceView.swift")) {
            assertTrue(file, Regex("""onUsePhoneKeyboard: \{ \w+ = ""; phoneKeyboard = true \}""").containsMatchIn(SourcePins.stripped(ios + file)))
        }
    }

    // --- the proof: plain storage, never logged, forgotten by a wipe ----------------------

    @Test
    fun theProofIsOneFlag_keptTruthfully_neverLogged_andAWipeForgetsIt() {
        val androidStore = androidKeys.substringAfter("object OwnKeyboardStore").substringBefore("internal fun OwnKeyboardPassphraseField(")
        assertTrue(androidStore.contains("const val PREFS_NAME = \"passphrase_keyboard\""))
        assertTrue(androidStore.contains("getBoolean(KEY_PROVEN, false)"))
        assertTrue("both directions: a passphrase that does not fit takes the proof away",
            androidStore.contains("val fits = PassphraseKeyboard.canType(passphrase)") &&
                androidStore.contains("putBoolean(KEY_PROVEN, fits).commit()"))
        val iosStore = iosKeys.substringAfter("enum OwnKeyboardStore").substringBefore("struct OwnKeyboardPassphraseField")
        assertTrue(iosStore.contains("IosUserDefaultsKeys.shared.OWN_KEYBOARD_PROVEN"))
        assertTrue(iosStore.contains("PassphraseKeyboard.shared.canType(passphrase: passphrase)"))
        assertTrue(iosStore.contains("UserDefaults.standard.removeObject(forKey: key)"))
        for (src in listOf(androidStore, iosStore)) {
            assertFalse(src.contains("platformLog"))
            assertFalse(src.contains("Log."))
            assertFalse(src.contains("LogBuffer"))
            assertFalse(src.contains("print("))
            assertFalse("never vault state", src.contains("KeyValueStore"))
        }
        val wipe = SourcePins.stripped(SourcePins.WIPE_ROUTINE)
        val list = wipe.substring(wipe.indexOf("private val PREFS_FILES = listOf("), wipe.indexOf("private val torResidueProven"))
        assertTrue(list.contains("OwnKeyboardStore.PREFS_NAME,"))
        assertTrue(IosUserDefaultsKeys.OWN_KEYBOARD_PROVEN in IosUserDefaultsKeys.all)
        assertTrue(SourcePins.stripped(ios + "AppState.swift").contains("OwnKeyboardStore.forget()"))
    }

    // --- one table, both platforms --------------------------------------------------------

    @Test
    fun bothPlatformsDrawTheSharedTable_withTheSameTestIds() {
        assertTrue(androidKeys.contains("PassphraseKeyboard.groups"))
        assertTrue(iosKeys.contains("PassphraseKeyboard.shared.groups"))
        for (id in listOf("pk_page", "pk_delete", "pk_space", "pk_done", "pk_group_", "passphrase_keys", "use_phone_keyboard")) {
            assertTrue("Android: $id", androidKeys.contains("\"$id"))
            assertTrue("iOS: $id", iosKeys.contains("\"$id"))
        }
        // A character key's id (`pk_u<hex>`) comes from the one shared rule.
        assertTrue(androidKeys.contains("testTag = ComposerKeyboard.keyId(key)"))
        assertTrue(iosKeys.contains(".accessibilityIdentifier(ComposerKeyboard.shared.keyId(key: key))"))
        // Left to right in every language, like a physical keyboard.
        assertTrue(androidKeys.contains("LocalLayoutDirection provides LayoutDirection.Ltr"))
        assertTrue(iosKeys.contains(".environment(\\.layoutDirection, .leftToRight)"))
        // The length cap of the old field holds for the keys too.
        assertTrue(androidKeys.contains("CredentialPolicy.MAX_PASSPHRASE_LENGTH"))
        assertTrue(iosKeys.contains("CredentialPolicy.shared.MAX_PASSPHRASE_LENGTH"))
    }
}
