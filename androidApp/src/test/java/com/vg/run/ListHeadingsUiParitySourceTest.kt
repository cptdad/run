package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Headings in the contact list (docs/plan-contact-list-headings-2026-12-06.md): both contact
 * lists expose the SAME accessibility ids (the e2e suite keys on them) and run every heading
 * edit through the shared [ListHeadings] operations. The Android code lives in
 * ContactListScreen.kt (screen) and ContactListEdits.kt (the vault calls).
 *
 * SOURCE-LEVEL (the screens need a live vault this JVM tier cannot build); comments are
 * stripped first so prose cannot satisfy a check.
 */
class ListHeadingsUiParitySourceTest {

    private val android = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN) + "\n" +
        SourcePins.stripped("androidApp/src/main/java/com/vg/run/ContactListEdits.kt")
    private val ios = SourcePins.stripped("iosApp/iosApp/ContactListView.swift")

    private val fixedIds = listOf(
        "list_heading_menu_new_name", "list_heading_menu_up", "list_heading_menu_down",
        "list_heading_menu_remove", "contact_menu_move_to", "move_to_none", "move_to_new",
    )

    @Test
    fun bothListsExposeTheFixedIds() {
        for (id in fixedIds) {
            assertTrue("Android \"$id\"", android.contains("\"$id\""))
            assertTrue("iOS \"$id\"", ios.contains("\"$id\""))
        }
    }

    @Test
    fun bothBuildTheHeadingIdsFromTheHeadingId() {
        assertTrue(android.contains("\"list_heading_\${"))
        assertTrue(ios.contains("\"list_heading_\\("))
        assertTrue(android.contains("\"move_to_heading_\${"))
        assertTrue(ios.contains("\"move_to_heading_\\("))
    }

    @Test
    fun bothCallTheSharedOperations() {
        val androidCalls = listOf(
            "ListHeadings.setFolded(", "ListHeadings.moveMember(", "ListHeadings.newHeading(",
            "ListHeadings.newName(", "ListHeadings.moveHeadingUp(", "ListHeadings.moveHeadingDown(",
            "ListHeadings.removeHeading(", "ListHeadings.read(",
        )
        for (c in androidCalls) assertTrue("Android $c", android.contains(c))
        val iosCalls = listOf(
            "setFolded\\(vault:", "moveMember\\(vault:", "[nN]ewHeading\\(vault", "[nN]ewName\\(vault:",
            "moveHeadingUp\\(vault:", "moveHeadingDown\\(vault:", "removeHeading\\(vault:",
        )
        for (c in iosCalls) assertTrue("iOS $c", Regex(c).containsMatchIn(ios))
    }

    @Test
    fun theHeadingsTravelInTheListSnapshot_andTheListIsLaidOutByTheSharedRule() {
        val state = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ContactListState.kt")
        assertTrue(state.contains("val headings: ListHeadingsState"))
        assertTrue(android.contains("headingsState.layout("))
        // The relay code never names the headings (ListHeadingsRelayIsolationSourceTest pins the shared side).
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        assertFalse(vm.contains("ListHeadings."))
    }
}
