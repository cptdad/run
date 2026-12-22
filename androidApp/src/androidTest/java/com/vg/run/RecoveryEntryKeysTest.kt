package com.vg.run

import android.app.Application
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.requiredHeight
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import java.io.File
import java.io.FileOutputStream

/**
 * The recovery screen of a vault on the Maximum level, the real screen over a real
 * (passphrase) vault: the recovery code is typed on the app's own keys, the way out to the
 * phone's keyboard is offered for the current passphrase alone, and Recover and Back are
 * within reach: at the bottom when there is room, by scrolling when the keys leave little.
 */
class RecoveryEntryKeysTest {

    @get:Rule
    val rule = createComposeRule()

    private val app: Application
        get() = InstrumentationRegistry.getInstrumentation().targetContext.applicationContext as Application

    private lateinit var viewModel: RunViewModel
    private var cancelled by mutableStateOf(0)

    private fun clean() {
        app.deleteDatabase(DB_NAME)
        PREFS.forEach { app.deleteSharedPreferences(it) }
    }

    @Before
    fun aVaultOnTheMaximumLevel() {
        clean()
        viewModel = RunViewModel(app)
        assertTrue(
            "a passphrase vault on the Maximum level is set up",
            viewModel.vaultSelector.setRealCredential(PASSPHRASE, passphraseMode = true, level = ProtectionLevel.MAXIMUM),
        )
        assertTrue("its fields are typed on the app's keys", viewModel.ownKeysStrictNow())
        assertTrue("it is opened with a passphrase", viewModel.vaultSelector.isPassphraseMode())
    }

    @After
    fun tearDown() {
        clean()
        ProcessWipeCover.resetForTest()
    }

    /** The screen as the app shows it: under the app's one keys scope, the keys beside it. */
    private fun show(height: Dp?) {
        rule.setContent {
            CompositionLocalProvider(LocalOwnKeysStrict provides { viewModel.ownKeysStrictNow() }) {
                val window = if (height == null) Modifier.fillMaxSize() else Modifier.fillMaxWidth().requiredHeight(height)
                Box(window.testTag("window")) {
                    OwnKeysScope {
                        RecoveryEntryScreen(viewModel = viewModel, onRecovered = {}, onCancel = { cancelled++ })
                        OwnKeysWindowPanel()
                    }
                }
            }
        }
        rule.waitForIdle()
    }

    private fun count(tag: String): Int = rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().size

    private fun node(tag: String): SemanticsNode = rule.onNodeWithTag(tag).fetchSemanticsNode()

    /** Nothing of [node] is cut off by what it sits in: what shows is all of it. */
    private fun assertWhole(what: String, node: SemanticsNode) {
        val shown = node.boundsInRoot
        assertEquals("$what: full height shows", node.size.height.toFloat(), shown.height, 1f)
        assertEquals("$what: full width shows", node.size.width.toFloat(), shown.width, 1f)
        assertEquals("$what: shows where it is laid out", node.positionInRoot.y, shown.top, 1f)
    }

    /** For a person to look at; `adb pull` it from the app's external files folder. */
    private fun picture(name: String) {
        val bitmap = rule.onRoot().captureToImage().asAndroidBitmap()
        val out = File(app.getExternalFilesDir(null)!!, "$name.png")
        FileOutputStream(out).use { bitmap.compress(android.graphics.Bitmap.CompressFormat.PNG, 100, it) }
    }

    @Test
    fun withRoom_recoverAndBackSitAtTheBottom_andNoKeysShow() {
        show(height = null)
        assertEquals("no keys before a field is typed in", 0, count("passphrase_keys"))
        val window = node("window").boundsInRoot
        val recover = rule.onNodeWithTag("recovery_submit_button").assertIsDisplayed().fetchSemanticsNode()
        val back = rule.onNodeWithTag("recovery_cancel_button").assertIsDisplayed().fetchSemanticsNode()
        assertWhole("Recover", recover)
        assertWhole("Back", back)
        assertTrue("Back is below Recover", back.positionInRoot.y >= recover.boundsInRoot.bottom - 1f)
        val gap = window.bottom - back.boundsInRoot.bottom
        assertTrue("Back sits at the bottom of the window ($gap px above it)", gap >= 0f && gap < window.height * 0.15f)
        val code = node("recovery_code_input")
        assertTrue("the fields are well above the actions", code.boundsInRoot.bottom < recover.positionInRoot.y - window.height * 0.15f)
        picture("recovery-room")
    }

    @Test
    fun inAShortWindow_theCodeIsTypedOnTheKeys_andTheActionsAreReachedBySwiping() {
        show(height = 480.dp)
        rule.onNodeWithTag("recovery_code_input").performClick()
        rule.waitUntil(5_000) { count("passphrase_keys") == 1 }
        // The alphabet the keys open on follows the device's language.
        rule.onNodeWithTag("pk_group_latin").performClick()
        rule.onNodeWithTag("pk_u0061").performClick()
        rule.onNodeWithTag("pk_u0062").performClick()
        rule.waitForIdle()
        val typed = node("recovery_code_input").config[SemanticsProperties.EditableText].text
        assertEquals("the code is typed on the app's keys", "ab", typed.lowercase())

        val window = node("window").boundsInRoot
        val keys = node("passphrase_keys")
        assertWhole("the keys", keys)
        assertTrue("the keys end inside the window", keys.boundsInRoot.bottom <= window.bottom + 1f)
        val code = rule.onNodeWithTag("recovery_code_input").assertIsDisplayed().fetchSemanticsNode()
        assertWhole("the code field", code)
        assertTrue("the code field sits above the keys", code.boundsInRoot.bottom <= keys.positionInRoot.y + 1f)
        picture("recovery-keys")

        // A user's swipes on the screen itself, between the window's top and the keys.
        val keysTop = keys.positionInRoot.y
        val room = keysTop - window.top
        assertTrue("some of the screen shows above the keys ($room px)", room > 40f)
        fun backBottom(): Float = node("recovery_cancel_button").let { it.positionInRoot.y + it.size.height }
        // Each starts just above the field with the caret when that one is in view: a drag
        // that starts ON the focused field does not scroll what is around it.
        fun swipe() {
            val caretField = node("recovery_code_input").positionInRoot.y - window.top
            val from = if (caretField - 10f in 60f..room) caretField - 10f else room * 0.85f
            rule.onNodeWithTag("window").performTouchInput { swipeUp(startY = from, endY = 10f) }
            rule.waitForIdle()
        }
        var swipes = 0
        while (swipes < 40 && backBottom() > keysTop) {
            swipe(); swipes++
        }
        assertTrue("the actions started below the keys, so this was a real scroll", swipes > 0)
        val back = rule.onNodeWithTag("recovery_cancel_button").assertIsDisplayed().fetchSemanticsNode()
        assertWhole("Back", back)
        assertTrue("Back sits above the keys", back.boundsInRoot.bottom <= keysTop + 1f)
        picture("recovery-keys-scrolled")
        rule.onNodeWithTag("recovery_cancel_button").performClick()
        rule.waitForIdle()
        assertEquals(1, cancelled)
    }

    @Test
    fun thePhoneKeyboardIsOfferedForThePassphraseAlone_andTakingItRemovesTheOffer() {
        show(height = null)
        assertEquals("offered while the app's keys are not proven on this phone", 1, count("use_phone_keyboard"))
        rule.onNodeWithTag("use_phone_keyboard").performScrollTo().performClick()
        rule.waitForIdle()
        assertEquals("taken: the offer is gone", 0, count("use_phone_keyboard"))
        assertEquals("the passphrase field is still there", 1, count("recovery_credential_input"))
        // The recovery code stays on the app's keys.
        rule.onNodeWithTag("recovery_code_input").performScrollTo().performClick()
        rule.waitUntil(5_000) { count("passphrase_keys") == 1 }
    }

    private companion object {
        const val DB_NAME = "run.db"
        val PREFS = listOf(
            "db_key_prefs", "vault_selector_prefs", "pin_attempts_prefs", "inactivity_prefs", OwnKeyboardStore.PREFS_NAME,
        )
        const val PASSPHRASE = "seven quiet herons cross the frozen bay at dawn"
    }
}
