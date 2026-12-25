package com.vg.run

import java.io.File
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * An admin hand-over that is only PENDING (open, the successor has not acknowledged) shows no
 * failure dialog on "make admin" on either platform, and the choose-admin-then-leave flow does
 * not leave on anything but done. SOURCE-LEVEL: the drawing is checked by build and e2e.
 */
class GroupAdminHandoverPendingParitySourceTest {

    private val android = stripComments(File(repoRoot(), "androidApp/src/main/java/com/vg/run/GroupInfoScreen.kt").readText())
    private val vm = stripComments(File(repoRoot(), "androidApp/src/main/java/com/vg/run/RunViewModel.kt").readText())
    private val ios = stripComments(File(repoRoot(), "iosApp/iosApp/GroupViews.swift").readText())

    @Test
    fun androidMakeAdmin_readsTheOutcome_andSkipsTheDialogOnPending() {
        assertTrue(android.contains("transferAdminOutcome(groupId, id)"))
        assertTrue(android.contains("r != GroupAdminTransferOutcome.DONE && r != GroupAdminTransferOutcome.PENDING"))
        assertFalse("the Boolean façade call is gone from the relay make-admin path", android.contains("transferAdmin(groupId, id) == true"))
    }

    @Test
    fun iosMakeAdmin_readsTheOutcome_andSkipsTheDialogOnPending() {
        assertTrue(ios.contains("transferGroupAdminOutcome(groupId: groupId, newAdminMemberId: member.id)"))
        assertTrue(ios.contains("r != GroupAdminTransferOutcome.done && r != GroupAdminTransferOutcome.pending && isRelay"))
        assertFalse(ios.contains("if !ok && isRelay"))
    }

    @Test
    fun leaveFlow_leavesOnlyOnDone_onBothPlatforms() {
        assertTrue(vm.contains("transferred != GroupAdminTransferOutcome.DONE"))
        assertTrue(ios.contains("transferred == GroupAdminTransferOutcome.done"))
    }

    @Test
    fun bothKeepTheDialogAndPendingLineIds() {
        assertTrue(android.contains("group_transfer_failed_dialog"))
        assertTrue(android.contains("group_handoff_pending"))
        assertTrue(ios.contains("group_handoff_pending"))
    }
}
