package com.vg.run

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * On the Maximum level EVERY text field is typed on the app's OWN keys (owner decisions
 * 2026-12-19), on both platforms: what is typed on a keyboard that is another process stays
 * in that process after Rún has closed (measured on Android: the whole draft and the last
 * word of a sent message), and the app cannot clear another process.
 *
 * These pins hold the one mechanism per platform and its wiring. Android: one scope around
 * the whole app and one in every dialog hold a field's input session on the strict level, so
 * the phone's keyboard is never connected to it. iPhone: every UITextField / UITextView
 * answers the question "what is shown in place of the system keyboard" with the app's keys.
 * On both, the level is read through the one shared policy at the moment a field asks, and
 * the only way out is the lock screen's "Use the phone's keyboard". Comments are stripped
 * first so prose cannot satisfy a check.
 *
 * SOURCE-LEVEL: the screens need a real Android / iOS runtime this JVM tier does not have.
 * The key table and the editing rules are unit-tested in shared (ComposerKeyboardTest); the
 * result on a phone is measured (memory search of the keyboard's process after a lock).
 */
class OwnKeysInputSourceTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val ios = "iosApp/iosApp/"

    private val androidInput = SourcePins.stripped(main + "OwnKeysInput.kt")
    private val iosInput = SourcePins.stripped(ios + "OwnKeysInput.swift")

    private fun repoRoot(): File {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "settings.gradle.kts").exists()) dir = dir.parentFile
        return dir ?: error("repo root not found")
    }

    private fun sources(dir: String, extension: String): List<Pair<String, String>> =
        File(repoRoot(), dir).walkTopDown().filter { it.isFile && it.extension == extension }
            .map { it.name to SourcePins.stripped(it.relativeTo(repoRoot()).path) }.toList()

    // --- Android ---------------------------------------------------------------------------

    @Test
    fun android_theScopeHoldsTheSessionOnTheStrictLevel_andHandsItOnOtherwise() {
        val scope = androidInput.substringAfter("internal fun OwnKeysScope(").substringBefore("private class PhoneKeyboardRequest(")
        assertTrue(scope.contains("InterceptPlatformTextInput("))
        assertTrue(
            "strict, and not the request of a field the user chose the phone's keyboard for: held; else handed on unchanged",
            scope.contains("if (request !is PhoneKeyboardRequest && strict()) session.hold(request)") &&
                scope.contains("else next.startInputMethod(request)"),
        )
        // The exception belongs to ONE field's request, never to the window: another field
        // on screen at the same time (a screen change) stays on the app's keys.
        val wayOut = androidInput.substringAfter("internal fun PhoneKeyboard(").substringBefore("private fun OwnKeysFor(")
        assertTrue(wayOut.contains("next.startInputMethod(if (allow) PhoneKeyboardRequest(request) else request)"))
        assertFalse("no count of fields, no flag on the window", androidInput.contains("phoneKeyboardFields"))
        val hold = androidInput.substringAfter("suspend fun hold(").substringBefore("fun type(")
        assertTrue("the app opens the field's own connection itself", hold.contains("request.createInputConnection(info)"))
        assertTrue("and keeps the request for as long as the field keeps its session", hold.contains("awaitCancellation()"))
        assertFalse("a held request is never handed to the platform", hold.contains("startInputMethod"))
    }

    @Test
    fun android_theKeysTypeThroughTheConnection_withTheSharedRules() {
        val session = androidInput.substringAfter("internal class OwnKeysSession").substringBefore("internal fun OwnKeysScope(")
        assertTrue(session.contains("connection?.commitText(key, 1)"))
        assertTrue(session.contains("OwnKeysEditing::deleteBackward"))
        assertTrue(session.contains("OwnKeysEditing::deleteWordBackward"))
        assertTrue(androidInput.contains("groups = ComposerKeyboard.groups,"))
    }

    @Test
    fun android_oneScopeAroundTheApp_andOneInEveryDialog() {
        val activity = SourcePins.stripped(main + "MainActivity.kt")
        val provider = activity.indexOf("CompositionLocalProvider(LocalOwnKeysStrict provides { viewModel.ownKeysStrictNow() }) {")
        val scope = activity.indexOf("OwnKeysScope {", provider)
        val screens = activity.indexOf("RunNavHost(", scope)
        val panel = activity.indexOf("OwnKeysWindowPanel()", screens)
        assertTrue("the screens sit inside the scope, the keys after them", provider in 0 until scope && scope < screens && screens < panel)

        val dialog = SourcePins.stripped(main + "RuneDialog.kt").substringAfter("fun RuneDialog(")
        val inDialog = dialog.indexOf("OwnKeysScope {")
        assertTrue("a dialog is its own window: its own scope, its own keys", inDialog >= 0 && dialog.indexOf("OwnKeysInCard()", inDialog) > inDialog)

        // A dialog that is not RuneDialog would be covered by the activity's scope for the
        // holding, but would have no keys: none may hold a text field.
        for ((name, src) in sources("androidApp/src/main/java", "kt")) {
            if (name == "RuneDialog.kt" || !Regex("""\bDialog\(""").containsMatchIn(src)) continue
            assertFalse("$name: a text field in a window of its own needs OwnKeysScope + OwnKeysInCard", src.contains("TextField("))
        }
    }

    @Test
    fun android_theLevelIsReadWhenAFieldAsks_throughTheSharedPolicy() {
        assertTrue(
            SourcePins.stripped(main + "RunViewModel.kt").contains(
                "fun ownKeysStrictNow(): Boolean =\n        ComposerKeyboardPolicy.isStrict(vaultSelector.protectionLevelForEnforcement())",
            ),
        )
    }

    @Test
    fun android_everyScreenMakesRoomForEitherKeyboard() {
        for ((name, src) in sources("androidApp/src/main/java", "kt")) {
            assertFalse("$name: use typingPadding(), which also makes room for the app's keys", src.contains("imePadding()"))
        }
        val padding = androidInput.substringAfter("internal fun Modifier.typingPadding()")
        assertTrue(padding.contains("windowInsetsPadding(WindowInsets.ime.union(WindowInsets(bottom = ownKeys)))"))
    }

    @Test
    fun android_theOnlyWayOutIsTheLockScreensChoice() {
        val users = sources("androidApp/src/main/java", "kt")
            .filter { (name, src) -> name != "OwnKeysInput.kt" && src.contains("PhoneKeyboard(") }.map { it.first }
        assertEquals("only the passphrase field may ask for the phone's keyboard", listOf("PinComponents.kt"), users)
        assertTrue(SourcePins.stripped(main + "PinComponents.kt").contains("PhoneKeyboard(allowed = phoneKeyboard) {"))
        // Only where the CURRENT passphrase is typed, and only by the user's own choice.
        for (file in listOf("PinEntryScreen.kt", "ChangePinScreen.kt", "MoveToNewDeviceScreen.kt")) {
            val src = SourcePins.stripped(main + file)
            assertTrue("$file: the user's own choice, nothing else", src.contains("phoneKeyboard = phoneKeyboard,"))
            assertTrue(file, src.contains("onUsePhoneKeyboard = {"))
        }
        val recovery = SourcePins.stripped(main + "RecoveryEntryScreen.kt")
        assertTrue(recovery.contains("phoneKeyboard = phoneKeyboard,"))
        assertTrue(
            "recovery takes the current passphrase: the same offer, until the keys are proven",
            recovery.contains("passphraseMode && viewModel.ownKeysStrictNow() && !OwnKeyboardStore.proven(keysContext)") &&
                recovery.contains("if (offerPhoneKeyboard && !phoneKeyboard) {") &&
                recovery.contains("onClick = { credential = \"\"; phoneKeyboard = true; focusManager.clearFocus() },") &&
                recovery.contains("enabled = !processing,"),
        )
        // The counted attempt checks what was submitted, whatever is typed or cleared meanwhile.
        assertTrue(recovery.contains("recoverWithCode(submittedCode, submittedCredential)"))
        assertTrue(
            "read before the coroutine that spends the attempt",
            recovery.indexOf("val submittedCredential = credential") in 0 until recovery.indexOf("scope.launch {"),
        )
        assertTrue(recovery.contains("if (passphraseMode) OwnKeyboardStore.noteAccepted(keysContext, submittedCredential)"))
        val others = sources("androidApp/src/main/java", "kt")
            .filter { (name, src) -> name !in setOf("PinEntryScreen.kt", "ChangePinScreen.kt", "MoveToNewDeviceScreen.kt", "RecoveryEntryScreen.kt", "PinComponents.kt") && src.contains("phoneKeyboard =") }
        assertEquals("no other screen may pass the choice", emptyList<String>(), others.map { it.first })
    }

    @Test
    fun android_aDialogsKeysGoAwayOnBack_andItsBodyLeavesThemRoom() {
        val inCard = androidInput.substringAfter("internal fun OwnKeysInCard()").substringBefore("internal fun Modifier.typingPadding()")
        assertTrue("Back first puts the keys away, it does not close the dialog", inCard.contains("BackHandler { focus.clearFocus() }"))
        val dialog = SourcePins.stripped(main + "RuneDialog.kt")
        // How it behaves in a short window is OwnKeysShortWindowTest's (on a device); here
        // only that every dialog goes through the tested card, and the body's own scroll
        // is off where the card around it scrolls.
        assertTrue(
            "the dialog shows the tested card",
            dialog.substringAfter("fun RuneDialog(").substringBefore("internal fun RuneDialogCard(").contains("RuneDialogCard("),
        )
        assertEquals("one place shows a dialog's card", 1, Regex("""(?<!fun )RuneDialogCard\(""").findAll(dialog).count())
        assertTrue(dialog.contains("RuneCardBody(scrolls = !keysUp) {"))
        assertTrue(SourcePins.stripped(main + "ContactListScreen.kt").contains("RuneCardBody(scrolls = false) {"))
        assertTrue(
            "an overlay with a text field scrolls its card",
            dialog.contains("if (imePadding) Modifier.verticalScroll(rememberScrollState()).then(cardModifier) else cardModifier"),
        )
        assertTrue(
            "the recovery form and its actions scroll as one when there is no room",
            SourcePins.stripped(main + "RecoveryEntryScreen.kt")
                .contains("Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).heightIn(min = maxHeight)"),
        )
        assertTrue("the add-contact screen makes room too", SourcePins.stripped(main + "AddContactScreen.kt").contains(".typingPadding()"))
    }

    // --- iPhone ----------------------------------------------------------------------------

    @Test
    fun ios_everyTextFieldAnswersWithTheAppsKeysOnTheStrictLevel() {
        assertTrue(iosInput.contains("exchange(UITextField.self, original, #selector(getter: UITextField.run_ownKeysInputView))"))
        assertTrue(iosInput.contains("exchange(UITextView.self, original, #selector(getter: UITextView.run_ownKeysInputView))"))
        assertTrue(iosInput.contains("let original = #selector(getter: UIResponder.inputView)"))
        val keys = iosInput.substringAfter("fileprivate static func keys(for responder: UIResponder) -> UIView? {").substringBefore("extension UITextField")
        assertTrue(keys.contains("if let field = responder as? PhoneKeyboardField, field.allowsPhoneKeyboard { return nil }"))
        assertTrue(keys.contains("return strict() ? OwnKeysInputView.shared : nil"))
        assertEquals(
            "both kinds of field ask, and fall back to their own answer",
            2, Regex("""@objc var run_ownKeysInputView: UIView\? \{ OwnKeysInput\.keys\(for: self\) \?\? self\.run_ownKeysInputView \}""").findAll(iosInput).count(),
        )
    }

    @Test
    fun ios_installedAtStart_withTheLevelReadWhenAFieldAsks() {
        val state = SourcePins.stripped(ios + "AppState.swift")
        val strict = state.indexOf("OwnKeysInput.strict = { [weak self] in self?.controller.ownKeysComposer() ?? true }")
        assertTrue(strict >= 0 && state.indexOf("OwnKeysInput.install()", strict) > strict)
        assertTrue("unset = strict", iosInput.contains("static var strict: () -> Bool = { true }"))
        assertTrue(
            SourcePins.stripped("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt").contains(
                "fun ownKeysComposer(): Boolean = ComposerKeyboardPolicy.isStrict(vaultSelector.protectionLevelForEnforcement())",
            ),
        )
    }

    @Test
    fun ios_theKeysTypeIntoTheFieldBeingEdited_withTheSharedRules() {
        assertTrue(iosInput.contains("OwnKeys(groups: ComposerKeyboard.shared.groups,"))
        assertTrue(iosInput.contains("input?.insertText(key)"))
        assertTrue(iosInput.contains("input?.deleteBackward()"))
        assertTrue(iosInput.contains("OwnKeysEditing.shared.deleteWordBackward(text: text, selStart: Int32(start), selEnd: Int32(end))"))
        assertTrue("the owner of the field hears of every change", iosInput.contains("field.sendActions(for: .editingChanged)") && iosInput.contains("view.delegate?.textViewDidChange?(view)"))
    }

    @Test
    fun ios_theOnlyWayOutIsTheLockScreensChoice() {
        val conforming = sources("iosApp/iosApp", "swift").filter { (_, src) -> Regex(""":[^{\n]*\bPhoneKeyboardField\b[^{\n]*\{""").containsMatchIn(src) && !src.contains("protocol PhoneKeyboardField") || Regex("""class \w+: [^{\n]*PhoneKeyboardField""").containsMatchIn(src) }.map { it.first }
        assertEquals("only the passphrase field may keep the system keyboard", listOf("UIComponents.swift"), conforming)
        val components = SourcePins.stripped(ios + "UIComponents.swift")
        assertTrue(components.contains("final class PasteBlockedTextField: UITextField, PhoneKeyboardField {"))
        assertTrue(components.contains("field.allowsPhoneKeyboard = phoneKeyboard"))
        for (file in listOf("PinEntryView.swift", "ChangePinView.swift", "MoveToNewDeviceView.swift")) {
            assertTrue("$file: the user's own choice, nothing else", SourcePins.stripped(ios + file).contains("ownKeyboard: !phoneKeyboard, phoneKeyboard: phoneKeyboard"))
        }
        val recovery = SourcePins.stripped(ios + "ProtectionLevelView.swift")
        assertTrue(
            "recovery takes the current passphrase: the same offer, until the keys are proven",
            recovery.contains("offerPhoneKeyboard = passphraseMode && appState.controller.ownKeysComposer() && !OwnKeyboardStore.proven()") &&
                recovery.contains("@State private var offerPhoneKeyboard = false") &&
                recovery.contains("if passphrase { OwnKeyboardStore.noteAccepted(submitted) }") &&
                recovery.contains("if offerPhoneKeyboard && !phoneKeyboard {") &&
                recovery.contains("Button(L10n.pinUsePhoneKeyboard) { credential = \"\"; phoneKeyboard = true }") &&
                recovery.contains("phoneKeyboard: phoneKeyboard)"),
        )
        assertTrue("a choice made while typing takes effect at once", components.contains("if field.isFirstResponder { field.reloadInputViews() }"))
        val others = sources("iosApp/iosApp", "swift")
            .filter { (name, src) -> name !in setOf("PinEntryView.swift", "ChangePinView.swift", "MoveToNewDeviceView.swift", "ProtectionLevelView.swift", "UIComponents.swift") && src.contains("phoneKeyboard:") }
        assertEquals("no other screen may pass the choice", emptyList<String>(), others.map { it.first })
    }
}
