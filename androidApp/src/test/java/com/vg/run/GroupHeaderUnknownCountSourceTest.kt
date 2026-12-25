package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A group whose roster is not known yet (invited to a relay group, the admin's phone has not
 * added us so far) has a member count of 0. Neither platform may print that as "0 members":
 * every place that shows the count shows nothing for 0.
 * SOURCE-LEVEL; comments are stripped first.
 */
class GroupHeaderUnknownCountSourceTest {
    private val androidConversation = SourcePins.stripped(SourcePins.GROUP_CONVERSATION_SCREEN)
    private val androidInfo = SourcePins.stripped(SourcePins.GROUP_INFO_SCREEN)
    private val ios = SourcePins.stripped("iosApp/iosApp/GroupViews.swift")

    private fun count(haystack: String, needle: String) = haystack.split(needle).size - 1

    @Test
    fun androidShowsNoCountForAnUnknownRoster() {
        assertTrue(androidConversation.contains(
            "if (memberCount <= 0) \"\" else {"))
        assertTrue(androidConversation.contains(
            "val members = pluralStringResource(R.plurals.group_info_members, memberCount, memberCount)"))
        assertTrue(androidInfo.contains(
            "if (shownMembers.isEmpty()) \"\" else pluralStringResource(R.plurals.group_info_members, shownMembers.size, shownMembers.size)"))
        // No other, unguarded use of the count text.
        assertEquals(1, count(androidConversation, "R.plurals.group_info_members"))
        assertEquals(1, count(androidInfo, "R.plurals.group_info_members"))
    }

    @Test
    fun iosShowsNoCountForAnUnknownRoster() {
        assertTrue(ios.contains("subtitle = n <= 0 ? \"\" : counted"))
        // The older (non-relay) group: the empty roster is handled before either count line.
        val emptyFirst = ios.indexOf("if members.isEmpty {")
        val firstCount = ios.indexOf("L10n.groupInfoMembers(members.count)")
        assertTrue(emptyFirst in 0 until firstCount)
        // One chain: the count lines can never run after the empty branch.
        assertTrue(Regex("""if members\.isEmpty \{\s+subtitle = ""\s+\} else if resolved < members\.count \{""").containsMatchIn(ios))
        // relay: the plain count and the one with the invited count; the older group: two lines.
        assertEquals(4, count(ios, "L10n.groupInfoMembers("))
    }
}
