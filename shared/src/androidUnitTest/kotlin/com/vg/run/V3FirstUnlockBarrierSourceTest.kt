package com.vg.run

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The 3.0 first unlock runs behind a session barrier on both platforms. Android checks the
 * session epoch before it starts the session (RunViewModel.onVaultOpened). This pins the iOS
 * sibling: a lock or wipe while V3FirstUnlock.run works must not end in OPENED.
 */
class V3FirstUnlockBarrierSourceTest {

    private val controller = "shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt"

    @Test
    fun theIosBarrier_checksTheSessionAfterTheSequence_andBothOpensReportARetryableError() {
        val src = File(MlKem768AcvpKatTest.repoRoot(), controller).readText()
        val adopt = src.substringAfter("private fun adoptOpenedVault(opened: VaultDatabase): Boolean {").substringBefore("\n    }\n")
        val run = adopt.indexOf("V3FirstUnlock.run(opened)")
        val check = adopt.indexOf("if (SendSession.shared.sessionEpoch != epoch || vault !== opened)")
        val managers = adopt.indexOf("createSessionManagers(")
        assertTrue(run >= 0 && check > run && managers > check, "the epoch check sits between the sequence and the managers")
        assertEquals(2, src.split("if (!adoptOpenedVault(result.vault)) return UNLOCK_ERROR").size - 1, "unlock and recoverWithCode")
    }
}
