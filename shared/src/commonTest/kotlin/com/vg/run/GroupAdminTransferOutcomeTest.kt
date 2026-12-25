package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals

/** The façade's three-way answer for an admin hand-over: done, pending (open, being driven), failed. */
class GroupAdminTransferOutcomeTest {

    @Test
    fun ok_isDone_pending_isPending() {
        assertEquals(GroupAdminTransferOutcome.DONE, adminTransferOutcomeOf(GroupV2OpResult.OK))
        assertEquals(GroupAdminTransferOutcome.PENDING, adminTransferOutcomeOf(GroupV2OpResult.PENDING))
    }

    @Test
    fun everyOtherResult_isFailed() {
        for (r in GroupV2OpResult.entries) {
            if (r == GroupV2OpResult.OK || r == GroupV2OpResult.PENDING) continue
            assertEquals(GroupAdminTransferOutcome.FAILED, adminTransferOutcomeOf(r), r.name)
        }
    }
}
