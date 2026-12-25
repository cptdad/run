package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The group conversation's "joined, waiting for the admin" line, the "nobody else is in the
 * group" delivery mark and the invited count in the header. The count is a pure function; the
 * rest is SOURCE-LEVEL (comments stripped) with both platforms pinned.
 */
class GroupConversationUxFixesTest {
    private val android = SourcePins.stripped(SourcePins.GROUP_CONVERSATION_SCREEN)
    private val ios = SourcePins.stripped("iosApp/iosApp/GroupViews.swift")
    private val strings = java.io.File(repoRoot(), "androidApp/src/main/res/values/strings_groups.xml").readText()

    @Test
    fun invitedCountSkipsMembersAndRepeats() {
        assertEquals(0, groupHeaderInvitedCount(emptyList(), emptySet()))
        assertEquals(2, groupHeaderInvitedCount(listOf("a", "b"), emptySet()))
        assertEquals(1, groupHeaderInvitedCount(listOf("a", "b"), setOf("a")))
        assertEquals(1, groupHeaderInvitedCount(listOf("a", "a"), setOf("z")))
    }

    @Test
    fun englishTexts() {
        assertTrue(strings.contains(">You have joined. You can write once the admin has opened Rún. Nothing more is needed from you.<"))
        assertTrue(strings.contains(">Not delivered: nobody else is in the group.<"))
        assertTrue(strings.contains(">%1\$s, %2\$d invited<"))
        assertFalse(strings.contains("Waiting for the admin to add you"))
    }

    @Test
    fun nobodyMarkKeepsIdAndColourOnBothPlatforms() {
        assertTrue(android.contains("text = stringResource(R.string.group_delivery_nobody),"))
        assertFalse(android.contains("\"\${delivery.delivered}/\${delivery.total}\""))
        assertTrue(ios.contains("Text(L10n.groupDeliveryNobody).font(.runeCaption2).foregroundColor(.red)"))
        assertFalse(ios.contains("Text(\"\\(delivered)/\\(total)\")"))
    }

    @Test
    fun headerUsesInvitedCountOnBothPlatforms() {
        assertTrue(android.contains("R.string.group_header_members_invited, members, invitedCount"))
        assertTrue(ios.contains("L10n.groupHeaderMembersInvited(L10n.groupInfoMembers(n), invitedNow)"))
        assertTrue(android.contains("group?.isAdmin == true && invitedCount > 0"))
        assertTrue(ios.contains("group.isAdmin && invitedNow > 0"))
    }
}
