package com.vg.run

import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * G-01: both group info screens list a member whose removal is under way (dimmed, no actions)
 * through the shared accessor, under the same id prefix and the same string.
 * SOURCE-LEVEL; comments are stripped first.
 */
class GroupInfoBeingRemovedSourceTest {
    private val android = SourcePins.stripped(SourcePins.GROUP_INFO_SCREEN)
    private val ios = SourcePins.stripped("iosApp/iosApp/GroupViews.swift") + "\n" +
        SourcePins.stripped("iosApp/iosApp/AppState+Conversations.swift")

    @Test
    fun bothScreensAskTheSharedAccessor() {
        assertTrue(android.contains("relayGroupMembersBeingRemoved("))
        assertTrue(ios.contains("relayGroupMembersBeingRemoved(groupId"))
    }

    @Test
    fun bothUseTheSameIdAndString() {
        assertTrue(android.contains("\"group_member_removing_\$idx\""))
        assertTrue(ios.contains("\"group_member_removing_\\(index)\""))
        assertTrue(android.contains("R.string.group_info_member_being_removed"))
        assertTrue(ios.contains("L10n.groupInfoMemberBeingRemoved"))
    }
}
