package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Guards "keyboard privacy scales with the protection tier" (product decision
 * 2026-09-20; shared decision = [ComposerKeyboardPolicy]).
 *
 * Before this feature, BOTH message composers hardcoded
 * `KeyboardType.Password` unconditionally — private/no-suggestions, but
 * Gboard/Samsung Keyboard both drop the emoji key in password mode, so
 * Android users had NO emoji at all regardless of the chosen protection
 * tier. This wires a per-tier branch into `RunViewModel` and both composer
 * screens, mirroring exactly how [PeriodicReauthLockSourceTest] guards the
 * re-auth wiring: `RunViewModel`/`ConversationScreen`/`GroupConversationScreen`
 * need a live vault this module's unit-test tier can't provide (no
 * Robolectric, no mocking framework here), so the decision is checked
 * structurally. Bodies are scanned with comments STRIPPED so prose that
 * merely names a call can neither satisfy nor trip a guard.
 *
 * Since 2026-12-19 the strict branch is the app's OWN keys on Android: the
 * phone's keyboard is never connected to the message field at MAXIMUM, so it
 * can neither learn nor keep plaintext message words. `KeyboardType.Password`
 * stays on that field as the second line.
 */
class ComposerKeyboardSourceTest {

    private val viewModel: String by lazy {
        SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
    }
    private val conversationScreen: String by lazy {
        SourcePins.stripped(SourcePins.CONVERSATION_SCREEN)
    }
    private val groupConversationScreen: String by lazy {
        SourcePins.stripped(SourcePins.GROUP_CONVERSATION_SCREEN)
    }
    private val conversationView: String by lazy {
        stripComments(File(repoRoot(), "iosApp/iosApp/ConversationView.swift").readText())
    }
    private val groupViews: String by lazy {
        stripComments(File(repoRoot(), "iosApp/iosApp/GroupViews.swift").readText())
    }
    private val uiComponents: String by lazy {
        stripComments(File(repoRoot(), "iosApp/iosApp/UIComponents.swift").readText())
    }

    // -----------------------------------------------------------------------
    // 1. Android: RunViewModel exposes the flag and (re)computes it through
    //    the shared policy on every unlock
    // -----------------------------------------------------------------------

    @Test
    fun runViewModel_exposesTheFlagDefaultingStrict() {
        assertTrue(
            "RunViewModel must expose strictComposerKeyboard as a Boolean, defaulting true " +
                "(fail toward strict before the first onVaultOpened runs)",
            viewModel.contains("var strictComposerKeyboard: Boolean = true"),
        )
    }

    @Test
    fun onVaultOpened_recomputesThroughTheSharedPolicy() {
        // The tier decisions moved into onVaultOpened's applySessionPolicy() (R5 it3).
        assertTrue(
            "onVaultOpened must apply the session policy",
            viewModel.functionBody("    fun onVaultOpened(openedVault: VaultDatabase) {").contains("applySessionPolicy()"),
        )
        val fn = viewModel.functionBody("    private fun applySessionPolicy() {")
        assertTrue(
            "onVaultOpened must route through ComposerKeyboardPolicy.isStrict(...) reading " +
                "vaultSelector.protectionLevelForEnforcement() — the same tamper-aware accessor " +
                "ReauthPolicy.isEnabled uses just above it. Body was:\n$fn",
            fn.contains(
                "strictComposerKeyboard =",
            ) && fn.contains(
                "ComposerKeyboardPolicy.isStrict(vaultSelector.protectionLevelForEnforcement())",
            ),
        )
    }

    // -----------------------------------------------------------------------
    // 2. Android: both composers hand the shared flag to the one message field
    //    (MessageKeys.kt). Strict = the app's own keys, never the phone's
    //    keyboard (owner decision 2026-12-19); the rest is pinned by
    //    OwnKeysInputSourceTest.
    // -----------------------------------------------------------------------

    @Test
    fun conversationScreen_branchesOnTheSharedFlag() {
        assertTrue(
            "ConversationScreen must read viewModel.strictComposerKeyboard",
            conversationScreen.contains("val strictKeyboard = viewModel.strictComposerKeyboard"),
        )
        assertTrue(
            "the 1:1 composer must be the shared MessageField, told the flag",
            conversationScreen.contains("ownKeys = strictKeyboard,") &&
                conversationScreen.contains("testTag = \"message_input\","),
        )
        assertFalse(
            "ConversationScreen must not build a text field of its own: the message field is MessageField",
            conversationScreen.contains("BasicTextField("),
        )
    }

    @Test
    fun groupConversationScreen_branchesOnTheSharedFlagIdentically() {
        assertTrue(
            "GroupConversationScreen must read viewModel.strictComposerKeyboard, mirroring " +
                "the 1:1 composer",
            groupConversationScreen.contains("val strictKeyboard = viewModel.strictComposerKeyboard"),
        )
        assertTrue(
            "the group composer must be the shared MessageField, told the flag",
            groupConversationScreen.contains("ownKeys = strictKeyboard,") &&
                groupConversationScreen.contains("testTag = \"group_message_input\","),
        )
        assertFalse(
            "GroupConversationScreen must not build a text field of its own: the message field is MessageField",
            groupConversationScreen.contains("BasicTextField("),
        )
    }

    @Test
    fun messageField_keepsBothKeyboardModes() {
        val field = SourcePins.stripped("androidApp/src/main/java/com/vg/run/MessageKeys.kt")
        assertTrue(
            "the non-strict branch must use KeyboardType.Text with autocorrect off (the " +
                "no-learning flags come from the NoPersonalizedLearning wrapper, pinned by " +
                "NoPersonalizedLearningSourceTest)",
            field.contains("KeyboardOptions(keyboardType = KeyboardType.Text, autoCorrectEnabled = false)"),
        )
        assertTrue(
            "the strict field keeps KeyboardType.Password under the held input session: if the " +
                "phone's keyboard were ever connected, it must be in its no-learning mode",
            field.contains("KeyboardOptions(keyboardType = KeyboardType.Password)"),
        )
    }

    // -----------------------------------------------------------------------
    // 3. iOS: NO tier branch in the keyboard SETTINGS — the no-learning composer at every tier (user
    //    decision 2026-09-21, reverting the 2026-09-20 split for iOS only).
    //    .textContentType(.password) is the only modifier that keeps the field
    //    out of QuickType learning, and iOS keeps its emoji key in that mode,
    //    so there is nothing to trade. Both composers must be UNCONDITIONAL.
    //    (Since 2026-12-19 the Maximum level also takes the system keyboard away
    //    and types on the app's own keys: MessageOwnKeysSourceTest.)
    // -----------------------------------------------------------------------

    @Test
    fun conversationView_isUnconditionalPasswordModeAtEveryTier() {
        val fn = conversationView.functionBody("    private var inputBar: some View {")
        assertFalse(
            "ConversationView.inputBar must NOT read strictComposerKeyboard() — iOS has no tier branch. Body was:\n$fn",
            fn.contains("strictComposerKeyboard()"),
        )
        assertTrue(
            "ConversationView.inputBar's message_input must be the shared no-learning " +
                "composer field. Body was:\n$fn",
            fn.filterNot { it.isWhitespace() }.contains(
                "ComposerTextField(text:\$inputText,copyRequest:\$copyRequest,identifier:\"message_input\"){sendMessage()}",
            ),
        )
        assertNoLearningComposerStyleIsUnconditional()
    }

    @Test
    fun groupViews_isUnconditionalPasswordModeAtEveryTier() {
        val fn = groupViews.functionBody("    private var inputBar: some View {")
        assertFalse(fn.contains("strictComposerKeyboard()"))
        assertTrue(
            "GroupViews.inputBar's group_message_input must be the shared no-learning " +
                "composer field. Body was:\n$fn",
            fn.filterNot { it.isWhitespace() }.contains(
                "ComposerTextField(text:\$inputText,copyRequest:\$copyRequest,identifier:\"group_message_input\"," +
                    "disabled:composerLocked){sendMessage()}",
            ),
        )
        assertNoLearningComposerStyleIsUnconditional()
    }

    /**
     * Both composers get the password content type through the shared
     * `ComposerTextField`: its UITextField must carry all three no-learning
     * settings, set once and never branching on the tier flag.
     */
    private fun assertNoLearningComposerStyleIsUnconditional() {
        val field = uiComponents.substringAfter("struct ComposerTextField: View {")
            .substringBefore("final class DraftTextField: UITextField {")
        assertFalse(
            "the composer field must NOT read strictComposerKeyboard — iOS has no tier branch. It was:\n$field",
            field.contains("strictComposerKeyboard"),
        )
        val make = field.functionBody("    func makeUIView(context: Context) -> DraftTextField {")
        assertFalse(
            "the keyboard settings must be unconditional (no if/? branch). Body was:\n$make",
            make.contains(" if ") || make.contains(" ? "),
        )
        assertTrue(make.contains("field.textContentType = .password"))
        assertTrue(make.contains("field.autocapitalizationType = .none"))
        assertTrue(make.contains("field.autocorrectionType = .no"))
        assertEquals("nothing may change the content type later", 1, Regex("textContentType =").findAll(field).count())
    }

    /**
     * The create-group name field (`group_name_input`) is a secret-style
     * field, not a message composer, and must be left unconditional — only
     * the two message-input fields get the tier branch. Scoped to a window
     * ending at its own a11y identifier (rather than a whole-function-body
     * walk) since it sits inline in `CreateGroupView.body`, not its own
     * computed property.
     */
    @Test
    fun createGroupNameField_stillUnconditionalNeverReferencesTheFlag() {
        val idAt = groupViews.indexOf(".accessibilityIdentifier(\"group_name_input\")")
        assertTrue("precondition: group_name_input must still exist", idAt >= 0)
        val windowStart = maxOf(0, idAt - 600)
        val window = groupViews.substring(windowStart, idAt)
        assertTrue(
            "precondition: the create-group name field must stay a plain unconditional " +
                ".textContentType(.password) — it names a real circle, but is not a message " +
                "composer, so it is out of scope for this tier split. Window was:\n$window",
            window.contains(".textContentType(.password)"),
        )
        assertTrue(
            "the create-group name field must NOT reference strictComposerKeyboard — that " +
                "gate is for message composers only. Window was:\n$window",
            !window.contains("strictComposerKeyboard"),
        )
    }

    // -----------------------------------------------------------------------

    /** See [PeriodicReauthLockSourceTest] — same walk, same fail-loud contract. */
    private fun String.functionBody(signature: String): String {
        val start = indexOf(signature)
        assertTrue("precondition: `$signature` must exist", start >= 0)
        val indent = signature.takeWhile { it == ' ' }
        val closer = "\n$indent}"
        val end = indexOf(closer, start)
        assertTrue("precondition: `$signature` must be closed", end > start)
        return substring(start, end)
    }
}
