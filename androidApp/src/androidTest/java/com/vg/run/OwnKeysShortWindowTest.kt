package com.vg.run

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.requiredHeight
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTouchInput
import androidx.compose.ui.test.swipeUp
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test

/**
 * A dialog typed in on the app's own keys, in a window too short for all of it (a phone on
 * its side, a split screen): the keys stay whole and in view, and both the field being
 * typed in and the dialog's actions can be brought into view and used above them. The body
 * is taller than the height a dialog's body is held to, so a body that scrolled by itself
 * would swallow the swipes the second test makes.
 */
class OwnKeysShortWindowTest {

    @get:Rule
    val rule = createComposeRule()

    private val fields = mutableStateListOf<String>().apply { repeat(FIELDS) { add("") } }
    private var cancelled by mutableStateOf(0)

    @Before
    fun showADialogCardInAShortWindow() {
        rule.setContent {
            CompositionLocalProvider(LocalOwnKeysStrict provides { true }) {
                Box(Modifier.fillMaxWidth().requiredHeight(400.dp).testTag("window")) {
                    RuneDialogCard(
                        title = "A long form",
                        message = "More above the fields than the window can show at once.",
                        actions = listOf(
                            RuneDialogAction(label = "Cancel", testTag = "cancel", onClick = { cancelled++ }),
                            RuneDialogAction(label = "Save", testTag = "save", onClick = {}),
                        ),
                    ) {
                        fields.forEachIndexed { i, text ->
                            BasicTextField(
                                value = text,
                                onValueChange = { fields[i] = it },
                                modifier = Modifier.fillMaxWidth().height(48.dp).testTag("field$i"),
                            )
                        }
                    }
                }
            }
        }
    }

    private fun count(tag: String): Int = rule.onAllNodes(hasTestTag(tag)).fetchSemanticsNodes().size

    /** Brings the keys up on the first field (in view from the start), then moves to [field]. */
    private fun focus(field: String) {
        rule.onNodeWithTag("field0").performClick()
        rule.waitUntil(5_000) { count("passphrase_keys") == 1 }
        if (field != "field0") {
            rule.onNodeWithTag(field).performScrollTo().performClick()
            rule.waitForIdle()
        }
        // The alphabet the keys open on follows the device's language.
        rule.onNodeWithTag("pk_group_latin").performClick()
        rule.waitForIdle()
    }

    /** Nothing of [node] is cut off by what it sits in: what shows is all of it. */
    private fun assertWhole(what: String, node: SemanticsNode) {
        val shown = node.boundsInRoot
        assertEquals("$what: full height shows", node.size.height.toFloat(), shown.height, 1f)
        assertEquals("$what: full width shows", node.size.width.toFloat(), shown.width, 1f)
        assertEquals("$what: shows where it is laid out", node.positionInRoot.y, shown.top, 1f)
    }

    private fun keysWholeInTheWindow() {
        val window = rule.onNodeWithTag("window").fetchSemanticsNode().boundsInRoot
        val keys = rule.onNodeWithTag("passphrase_keys").fetchSemanticsNode()
        assertWhole("the keys", keys)
        assertTrue("the keys end inside the window", keys.positionInRoot.y + keys.size.height <= window.bottom + 1f)
        assertTrue("the keys start inside the window", keys.positionInRoot.y >= window.top - 1f)
        assertWhole("the bottom row", rule.onNodeWithTag("pk_done").fetchSemanticsNode())
        assertWhole("the top row", rule.onNodeWithTag("pk_u0071").fetchSemanticsNode())
    }

    @Test
    fun theFieldIsTypedOnTheKeys_andStaysInViewAboveThem() {
        focus("field${FIELDS - 1}")
        rule.onNodeWithTag("pk_u0061").performClick()
        rule.onNodeWithTag("pk_u0062").performClick()
        rule.waitForIdle()
        assertEquals("ab", fields[FIELDS - 1])
        keysWholeInTheWindow()
        val keys = rule.onNodeWithTag("passphrase_keys").fetchSemanticsNode()
        val field = rule.onNodeWithTag("field${FIELDS - 1}").performScrollTo().assertIsDisplayed().fetchSemanticsNode()
        assertWhole("the field", field)
        assertTrue("the field sits above the keys", field.boundsInRoot.bottom <= keys.positionInRoot.y + 1f)
    }

    @Test
    fun swipingTheBodyBringsTheActionsIntoReach_withTheKeysUp() {
        focus("field0")
        assertEquals("the actions start out of view", 0, rule.onAllNodes(hasTestTag("cancel")).fetchSemanticsNodes()
            .count { it.boundsInRoot.height > 0f })
        // A user's swipes, on the body itself: no jump straight to the action. The very
        // first one must already move the actions up: a body that scrolled by itself would
        // take it and leave them where they were.
        fun cancelTop(): Float = rule.onNodeWithTag("cancel").fetchSemanticsNode().positionInRoot.y
        // Swipes stay in what shows of the body: between the window's top and the keys.
        val windowTop = rule.onNodeWithTag("window").fetchSemanticsNode().positionInRoot.y
        val keysTop = rule.onNodeWithTag("passphrase_keys").fetchSemanticsNode().positionInRoot.y
        val room = keysTop - windowTop
        assertTrue("some of the body shows above the keys ($room px)", room > 40f)
        // Each starts just above the field with the caret when that one is in view: a drag
        // that starts ON the focused field does not scroll what is around it.
        fun swipe() {
            val caretField = rule.onNodeWithTag("field0").fetchSemanticsNode().positionInRoot.y - windowTop
            val from = if (caretField - 10f in 80f..room) caretField - 10f else room * 0.85f
            rule.onNodeWithTag("window").performTouchInput { swipeUp(startY = from, endY = 15f) }
            rule.waitForIdle()
        }
        val before = cancelTop()
        swipe()
        val after = cancelTop()
        assertTrue("the first swipe on the body moves the actions up (room $room px, $before -> $after)", after < before - 10f)
        var swipes = 1
        while (swipes < 60 && cancelTop() + rule.onNodeWithTag("cancel").fetchSemanticsNode().size.height > keysTop) {
            swipe(); swipes++
        }
        val cancel = rule.onNodeWithTag("cancel").assertIsDisplayed().fetchSemanticsNode()
        assertWhole("the action", cancel)
        val keys = rule.onNodeWithTag("passphrase_keys").fetchSemanticsNode()
        assertTrue("the action sits above the keys", cancel.boundsInRoot.bottom <= keys.positionInRoot.y + 1f)
        rule.onNodeWithTag("cancel").performClick()
        rule.waitForIdle()
        assertEquals(1, cancelled)
        keysWholeInTheWindow()
    }

    private companion object {
        /** Enough fields to pass the height a dialog's body is held to (0.55 of the screen). */
        const val FIELDS = 14
    }
}
