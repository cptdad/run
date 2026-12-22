package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A screen that shows the app's own keys under a passphrase field stays upright (owner
 * 2026-12-21: lying down, the lower key rows fall off the screen, and on the Maximum level
 * there is no other way to type). The count is tested directly; the wiring is pinned on the
 * source, with comments stripped first so prose cannot satisfy a check.
 */
class PortraitHoldTest {

    private val main = "androidApp/src/main/java/com/vg/run/"

    /** Comments stripped and every run of white space made one blank, so line breaks do not matter. */
    private fun flat(rel: String): String = SourcePins.stripped(rel).replace(Regex("\\s+"), " ")

    private fun count(text: String, piece: String): Int = text.split(piece).size - 1

    @Test
    fun theOnlyHolder_letsGoWhenItLeaves() {
        val holds = PortraitHolds()
        holds.enter()
        assertTrue(holds.leave())
    }

    @Test
    fun whenOneScreenReplacesAnother_theFirstToLeaveDoesNotLetGo() {
        val holds = PortraitHolds()
        holds.enter() // the screen being left
        holds.enter() // the screen replacing it, up before the first is gone
        assertFalse("the second screen still shows the keys", holds.leave())
        assertTrue(holds.leave())
    }

    @Test
    fun aLeaveWithNoHolder_doesNotOweTheNextScreenAHold() {
        val holds = PortraitHolds()
        assertTrue(holds.leave())
        holds.enter()
        holds.enter()
        assertFalse("a stray leave must not go below nothing", holds.leave())
        assertTrue(holds.leave())
    }

    @Test
    fun theKeysUnderAPassphraseField_holdTheScreenUpright_onEveryScreenThatShowsThem() {
        val keys = flat(main + "PassphraseKeys.kt")
        assertTrue(
            "the hold lives in the keys' own area, so no screen can show them without it",
            keys.substringAfter("fun PassphraseKeysArea(").substringBefore("Column(").contains("HoldPortraitWhileShown()"),
        )
        // Every screen takes the keys through that area, never the bare keys.
        for (screen in listOf("PinSetupScreen.kt", "PinEntryScreen.kt", "ChangePinScreen.kt", "MoveToNewDeviceScreen.kt")) {
            val text = flat(main + screen)
            assertTrue("$screen shows the keys through the area", text.contains("PassphraseKeysArea("))
            assertEquals("$screen never shows the bare keys", 0, count(text.replace("PassphraseKeysArea(", ""), "PassphraseKeys("))
        }
        assertEquals("the bare keys are shown in one place, the area", 2, count(keys.replace("PassphraseKeysArea(", ""), "PassphraseKeys("))
    }

    @Test
    fun aScreenThatAsksForOrSetsAPassphrase_isUprightFromFirstToLast_notOnlyWhileTheKeysShow() {
        // "Use the phone's keyboard" takes the keys away; a hold that went with them would turn a
        // phone lying down, and the turn rebuilds the screen with the keys back.
        assertTrue(
            "the lock screen",
            flat(main + "PinEntryScreen.kt")
                .contains("val passphraseMode = remember { viewModel.vaultSelector.isPassphraseMode() } if (passphraseMode) HoldPortraitWhileShown()"),
        )
        // A change: before the current PIN is typed, which the turn would throw away.
        assertTrue(
            "a credential change",
            flat(main + "ChangePinScreen.kt").substringAfter("val newIsPassphrase = when (target) {").substringBefore("var step by remember")
                .contains("if (currentIsPassphrase || newIsPassphrase) HoldPortraitWhileShown()"),
        )
    }

    @Test
    fun theFlowsAroundThoseScreens_stayUprightUntilTheyAreOver() {
        // Else a phone lying down turns when the keys leave: between the steps of a set-up, while
        // a level change is written or its recovery code is on show, or as a move's export starts.
        assertTrue(
            "the first set-up",
            flat(main + "PinSetupScreen.kt").substringAfter("fun PinSetupScreen(").substringBefore("var phase by remember")
                .contains("HoldPortraitWhileShown()"),
        )
        assertTrue(
            "the level screen, from the chooser on, so the turn comes before any choice",
            flat(main + "ProtectionLevelSettingsScreen.kt")
                .contains("HoldPortraitWhileShown() var phase by remember { mutableStateOf(LevelChangePhase.PICK) }"),
        )
        // Not behind the vault's kind: that read says "PIN" while the store cannot be read.
        assertTrue(
            "a move to a new device, whatever the vault's kind reads as",
            flat(main + "MoveToNewDeviceScreen.kt").substringAfter("fun MoveToNewDeviceScreen(").substringBefore("val state by")
                .substringAfter(") {").trim() == "HoldPortraitWhileShown()",
        )
    }

    @Test
    fun theIntegrityWarning_isNotAskedAgainByATurnOfTheScreen() {
        // A screen that turns the phone upright restarts the Activity; an answer kept in the
        // screen would be lost with it and the warning would cover the screen the user opened.
        val activity = flat(main + "MainActivity.kt")
        assertTrue(
            activity.contains("val integrityAck by viewModel.integrityAcknowledged.collectAsState() if (viewModel.isDeviceCompromised && !integrityAck) { IntegrityGate(onAck = { viewModel.acknowledgeIntegrityWarning() })"),
        )
        val model = flat(main + "RunViewModel.kt")
        assertTrue(model.contains("private val _integrityAcknowledged = MutableStateFlow(false)"))
        assertTrue(
            "the answer is a yes",
            model.contains("fun acknowledgeIntegrityWarning() { _integrityAcknowledged.value = true }"),
        )
        assertEquals(
            "the answer is given in one place and never taken back",
            1, Regex("_integrityAcknowledged\\.value =").findAll(model).count(),
        )
    }

    @Test
    fun theHold_isAskedForOnEveryEntry_andLetGoOnlyByTheLastHolderOfALivingActivity() {
        val hold = flat(main + "PortraitHold.kt").substringAfter("fun HoldPortraitWhileShown() {")
        assertTrue(
            hold.contains(
                "holds.enter() activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT onDispose {",
            ),
        )
        assertTrue(
            "an activity being rebuilt for the turn keeps the hold, or the screen turns back and forth for ever",
            hold.contains(
                "val last = holds.leave() if (last && !activity.isChangingConfigurations && !activity.isFinishing) " +
                    "{ activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED }",
            ),
        )
        assertEquals("no other place sets the direction", 2, count(flat(main + "PortraitHold.kt"), "requestedOrientation ="))
    }
}
