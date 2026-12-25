package com.vg.run

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Device run 2026-12-23: a Join tap whose accept was refused put the same invitation dialog back
 * at once, with no word, so Join seemed to do nothing. Both platforms now read the four-way
 * outcome (GroupManager.acceptRelayGroupInviteOutcome) and never drop a refusal: "read first"
 * opens the group's conversation with one line saying why, "try later" / "failed" say the join
 * did not go through; the invitation stays as a row in both. SOURCE-LEVEL: the drawing is
 * checked by build and e2e.
 */
class GroupInviteJoinOutcomeParitySourceTest {

    private val android = stripComments(File(repoRoot(), "androidApp/src/main/java/com/vg/run/ContactListScreen.kt").readText())
    private val androidConv = stripComments(File(repoRoot(), "androidApp/src/main/java/com/vg/run/GroupConversationScreen.kt").readText())
    private val ios = stripComments(File(repoRoot(), "iosApp/iosApp/ContactListView.swift").readText())
    private val iosState = stripComments(File(repoRoot(), "iosApp/iosApp/AppState+Conversations.swift").readText())
    private val iosConv = stripComments(File(repoRoot(), "iosApp/iosApp/GroupViews.swift").readText())

    /** The Join handler: from the outcome call to the end of its result callback. */
    private fun androidJoinHandler(): String {
        val at = android.indexOf("acceptRelayGroupInviteOutcome(id, inviterId)")
        assertTrue("Android Join reads the outcome", at >= 0)
        return android.substring(at, android.indexOf("refreshGroupUnreadCounts()", at))
    }

    private fun iosJoinHandler(): String {
        val at = ios.indexOf("acceptGroupInviteOutcome(groupId: gid, inviterContactId: inviterId)")
        assertTrue("iOS Join reads the outcome", at >= 0)
        return ios.substring(at, ios.indexOf("onChanged()", at))
    }

    @Test
    fun android_readsTheOutcome_andHandlesEveryRefusal() {
        assertFalse("the Boolean accept is gone from the Join handler", android.contains("acceptRelayGroupInvite(id, inviterId)"))
        val h = androidJoinHandler()
        assertTrue(h.contains("GroupInviteAcceptOutcome.JOINED -> Unit"))
        assertTrue(h.contains("GroupInviteAcceptOutcome.READ_FIRST ->"))
        assertTrue("read first opens the group", h.contains("onGroupTapped(id)") && h.contains("noteInviteReadFirst(id)"))
        assertTrue("every other outcome (try later, failed, no answer) says so", h.contains("else ->") && h.contains("groupJoinFailed = true"))
        assertTrue("a refusal keeps the invitation as a row instead of re-presenting it", h.split("deferGroupInvite(key)").size - 1 == 2)
        assertTrue(android.contains("\"group_invite_join_failed_dialog\""))
        assertTrue(android.contains("R.string.contact_list_group_invite_failed"))
    }

    @Test
    fun ios_readsTheOutcome_andHandlesEveryRefusal() {
        assertTrue(iosState.contains("acceptRelayGroupInviteOutcome(groupId: groupId, inviterContactId: inviterContactId)"))
        assertFalse("the Boolean accept is gone", iosState.contains("acceptRelayGroupInvite(groupId:"))
        val h = iosJoinHandler()
        assertTrue(h.contains("if outcome == GroupInviteAcceptOutcome.readFirst"))
        assertTrue("read first opens the group", h.contains("onReadFirst(gid)") && h.contains("appState.inviteReadFirstGroupId = gid"))
        assertTrue("every other refusal says so", h.contains("else if outcome != GroupInviteAcceptOutcome.joined") && h.contains("onJoinFailed()"))
        assertTrue(h.split("appState.deferGroupInvite(inviteKey: key)").size - 1 == 2)
        assertTrue(ios.contains("onReadFirst: { gid in onGroupTapped(gid) }"))
        assertTrue(ios.contains("onJoinFailed: { showGroupJoinFailed = true }"))
        assertTrue(ios.contains("\"group_invite_join_failed_dialog\""))
        assertTrue(ios.contains("L10n.contactListGroupInviteFailed"))
    }

    @Test
    fun bothConversations_showTheReadFirstLine_withTheSameId() {
        assertTrue(androidConv.contains("\"group_invite_read_first_notice\""))
        assertTrue(androidConv.contains("R.string.contact_list_group_invite_read_first"))
        assertTrue(androidConv.contains("viewModel.clearInviteReadFirst(groupId)"))
        assertTrue(iosConv.contains("\"group_invite_read_first_notice\""))
        assertTrue(iosConv.contains("L10n.contactListGroupInviteReadFirst"))
        assertTrue(iosConv.contains("appState.clearInviteReadFirst(groupId: groupId)"))
    }

    @Test
    fun theInviteDialogIdsStay() {
        for (id in listOf("group_invite_dialog", "group_invite_join", "group_invite_later", "group_invite_decline")) {
            assertTrue(id, android.contains("\"$id\""))
            assertTrue(id, ios.contains("\"$id\""))
        }
    }
}
