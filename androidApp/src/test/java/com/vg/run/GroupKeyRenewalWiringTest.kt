package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Android wiring of the admin's "Renew keys" control on the group info screen (source-level). */
class GroupKeyRenewalWiringTest {

    private val screen: String by lazy { SourcePins.stripped(SourcePins.GROUP_INFO_SCREEN) }

    @Test
    fun theSectionIsAdminOnlyAndRelayOnly() {
        val section = screen.substringAfter("val keys = keyStatus").substringBefore("items(shownMembers")
        assertTrue(section.contains("if (relay && group.isAdmin && keys != null)"))
        val row = screen.substringAfter("val keyState = ").substringBefore("if (keyLine != null)")
        assertTrue(row.contains("relay && group.isAdmin && !member.isSelf"))
    }

    @Test
    fun theThreeIdsArePresent() {
        for (tag in listOf("group_renew_keys", "group_renew_keys_result")) {
            assertTrue(tag, screen.contains("testTag(\"$tag\")"))
        }
        // One id per state, the same four words as on iOS (GroupViews.swift keyStatusLine).
        assertTrue(screen.contains("testTag(\"group_member_key_status_\" + (keyState?.state?.name?.lowercase() ?: \"none\"))"))
        val ios = SourcePins.text("iosApp/iosApp/GroupViews.swift")
        assertTrue(ios.contains(".accessibilityIdentifier(\"group_member_key_status_\" + line.tag)"))
        for (word in listOf("renewed", "waiting", "cannot", "conflict")) assertTrue(word, ios.contains(", \"$word\")"))
    }

    @Test
    fun theCallAndTheStatusReadRunOffTheMainThread() {
        assertTrue(screen.contains("viewModel.runGroupOpInBackground("))
        assertTrue(screen.contains("renewRelayGroupMemberKeys(groupId)"))
        val read = screen.substringAfter("keyStatus = kotlinx.coroutines.withContext(").substringBefore("}\n")
        assertTrue(read.contains("Dispatchers.IO"))
        assertTrue(read.contains("relayGroupKeyRenewal(groupId)"))
        assertFalse("never called straight from a click", screen.substringAfter(".clickable(enabled = canRenew) {").substringBefore("runGroupOpInBackground").contains("renewRelayGroupMemberKeys"))
    }

    @Test
    fun theButtonIsDisabledWhileTheCallRuns() {
        assertTrue(screen.contains("val canRenew = !renewing && !working"))
        assertTrue(screen.contains(".clickable(enabled = canRenew)"))
    }

    @Test
    fun nothingIsLogged() {
        val section = screen.substringAfter("val keys = keyStatus").substringBefore("items(shownMembers")
        assertFalse(section.contains("LogBuffer") || section.contains("Log."))
    }
}
