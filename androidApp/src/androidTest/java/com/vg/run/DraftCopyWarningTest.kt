package com.vg.run

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.ExperimentalTestApi
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performKeyInput
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.longClick
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.performTextInputSelection
import androidx.compose.ui.test.pressKey
import androidx.compose.ui.test.withKeyDown
import androidx.compose.ui.input.key.Key
import androidx.compose.ui.text.TextRange
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * Copy / Cut of a draft, on the real text field: nothing reaches the clipboard before
 * Continue, and Cancel leaves the draft as it was. Synthetic text only.
 */
@OptIn(ExperimentalTestApi::class)
class DraftCopyWarningTest {

    @Rule
    @JvmField
    val composeRule = createComposeRule()

    private var draft by mutableStateOf("alpha beta gamma")

    private val clipboard: ClipboardManager
        get() = InstrumentationRegistry.getInstrumentation().targetContext
            .getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    private fun clip(): String? = composeRule.runOnUiThread {
        clipboard.primaryClip?.getItemAt(0)?.text?.toString()
    }

    @Before
    fun showTheField() {
        composeRule.setContent {
            DraftCopyWarning(text = draft, onTextChange = { draft = it }) { onValueChange ->
                BasicTextField(value = draft, onValueChange = onValueChange, modifier = Modifier.testTag("field"))
            }
        }
        composeRule.onNodeWithTag("field").performClick()
        composeRule.runOnUiThread { clipboard.setPrimaryClip(ClipData.newPlainText("", "untouched")) }
        select(6, 10)   // "beta"
    }

    private fun select(from: Int, to: Int) {
        composeRule.onNodeWithTag("field").performTextInputSelection(TextRange(from, to))
        composeRule.waitForIdle()
    }

    private fun key(key: Key) {
        composeRule.onNodeWithTag("field").performKeyInput { withKeyDown(Key.CtrlLeft) { pressKey(key) } }
        composeRule.waitForIdle()
    }

    private fun tap(tag: String) {
        composeRule.onNodeWithTag(tag).performClick()
        composeRule.waitForIdle()
    }

    private fun assertAsked() {
        composeRule.onNodeWithTag("draft_copy_warning").assertExists()
        assertEquals("nothing may reach the clipboard before the answer", "untouched", clip())
    }

    @Test
    fun copy_writesOnlyAfterContinue_flaggedSensitive() {
        composeRule.onNodeWithTag("field").performSemanticsAction(SemanticsActions.CopyText)
        composeRule.waitForIdle()
        assertAsked()
        tap("draft_copy_continue")
        assertEquals("beta", clip())
        assertEquals("alpha beta gamma", draft)
        val extras = composeRule.runOnUiThread { clipboard.primaryClipDescription?.extras }
        assertTrue(extras?.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE) == true)
        composeRule.onNodeWithTag("draft_copy_warning").assertDoesNotExist()
    }

    @Test
    fun copy_cancelled_changesNothing() {
        key(Key.C)
        assertAsked()
        tap("draft_copy_cancel")
        assertEquals("untouched", clip())
        assertEquals("alpha beta gamma", draft)
    }

    @Test
    fun cut_writesOnlyAfterContinue_andRemovesTheText() {
        key(Key.X)
        assertAsked()
        tap("draft_copy_continue")
        assertEquals("beta", clip())
        assertEquals("alpha  gamma", draft)
    }

    @Test
    fun cut_cancelled_putsTheTextBack() {
        composeRule.onNodeWithTag("field").performSemanticsAction(SemanticsActions.CutText)
        composeRule.waitForIdle()
        assertAsked()
        tap("draft_copy_cancel")
        assertEquals("untouched", clip())
        assertEquals("alpha beta gamma", draft)
    }

    @Test
    fun cancellingACopy_neverBringsBackTextDeletedEarlier() {
        key(Key.Backspace)   // deletes the selected "beta" (a word-delete with Ctrl)
        val afterDelete = draft
        assertTrue(afterDelete != "alpha beta gamma")
        select(0, 5)
        key(Key.C)
        assertAsked()
        tap("draft_copy_cancel")
        assertEquals(afterDelete, draft)
    }

    @Test
    fun longPress_opensTheSelectionToolbarWithoutCrashing() {
        // The toolbar asks the clipboard for its native manager; a plain Clipboard wrapper
        // threw IllegalArgumentException here (2026-12-23). Reaching the assertion is the test.
        composeRule.onNodeWithTag("field").performTouchInput { longClick() }
        composeRule.waitForIdle()
        composeRule.onNodeWithTag("field").assertExists()
        assertEquals("untouched", clip())
    }
}
