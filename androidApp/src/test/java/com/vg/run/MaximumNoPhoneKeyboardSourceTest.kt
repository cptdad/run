package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Whoever turns the Maximum level on from now on gets no "Use the phone's keyboard" (owner
 * 2026-12-20). That way out is offered only while the app's keys are not proven to type the
 * passphrase, and every NEW passphrase is chosen on the app's keys (which proves them), so
 * the one way to arrive on Maximum unproven was a level change that KEPT an older
 * passphrase. The shared rule now asks for a new one there (ProtectionUpgradePlanTest);
 * these pins hold that all four tier screens ask that rule, with the stored level and the
 * proof, and that no screen where a new passphrase is chosen offers the way out. Comments
 * are stripped first so prose cannot satisfy a check.
 */
class MaximumNoPhoneKeyboardSourceTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val ios = "iosApp/iosApp/"

    private fun flat(rel: String): String = SourcePins.stripped(rel).replace(Regex("\\s+"), " ")

    private fun count(text: String, piece: String): Int = text.split(piece).size - 1

    private val rule = "ProtectionUpgradePlan.needsCredentialChange( level, vs.credentialKindProven(), " +
        "ProtectionUpgradePlan.alreadyOn(level, vs.protectionLevelProven()), OwnKeyboardStore.proven("

    @Test
    fun android_bothTierScreensAskTheRuleWithTheStoredLevelAndTheProof() {
        for (file in listOf("ProtectionLevelSettingsScreen.kt", "ProtectionLevelMigrationScreen.kt")) {
            val text = flat(main + file)
            assertTrue("$file asks the rule", text.contains(rule))
            assertEquals("$file asks it in one place and never the kind-only form", 1, count(text, "needsCredentialChange("))
        }
    }

    @Test
    fun iPhone_bothTierScreensAskTheRuleThroughTheController() {
        val view = flat(ios + "ProtectionLevelView.swift")
        assertEquals(
            2,
            count(view, "appState.controller.levelChangeNeedsNewCredential( level: level, ownKeysProven: OwnKeyboardStore.proven() )"),
        )
        assertEquals("never the kind-only form", 0, count(view, "needsCredentialChangeForStorage("))
        val controller = flat("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")
        assertTrue(
            controller.contains(
                "return ProtectionUpgradePlan.needsCredentialChange( target, vaultSelector.credentialKindProven(), " +
                    "ProtectionUpgradePlan.alreadyOn(target, vaultSelector.protectionLevelProven()), ownKeysProven, )",
            ),
        )
    }

    @Test
    fun aNewPassphraseIsAlwaysChosenOnTheAppsKeys_withNoWayOut() {
        // Set-up: the app's keys, and the offer is not even passed.
        val setup = flat(main + "PinSetupScreen.kt")
        assertTrue(setup.contains("ownKeyboard = true,"))
        assertEquals(0, count(setup, "offerPhoneKeyboard"))
        val iosSetup = flat(ios + "PinSetupView.swift")
        assertTrue(iosSetup.contains("ownKeyboard: true)"))
        assertEquals(0, count(iosSetup, "offerPhoneKeyboard"))
        // Change: offered at the step of the CURRENT passphrase only, and only unproven.
        assertTrue(
            flat(main + "ChangePinScreen.kt").contains("offerPhoneKeyboard = step == ChangeStep.ENTER_CURRENT && !ownKeyboardProven,"),
        )
        assertTrue(
            flat(ios + "ChangePinView.swift").contains("offerPhoneKeyboard: step == .enterCurrent && !ownKeyboardProven,"),
        )
        // And what is set there is noted as typed on the app's keys.
        // Noted the moment THIS vault is made, before anything else: never before (a set-up
        // refused because a vault is already there must not vouch for that vault's
        // passphrase) and with nothing in between that could end the app first.
        assertTrue(
            setup.contains(
                "val ok = viewModel.vaultSelector.setRealCredential(credential, level.usesPassphrase, baseLevel) " +
                    "if (ok && level.usesPassphrase) OwnKeyboardStore.noteAccepted(context, credential)",
            ),
        )
        assertEquals(1, count(setup, "OwnKeyboardStore.noteAccepted("))
        assertTrue(
            iosSetup.contains(
                "appState.setRealCredentialWithLevel(credential, passphraseMode: usesPassphrase, level: baseLevel) { ok in " +
                    "if ok && usesPassphrase { OwnKeyboardStore.noteAccepted(credential) } guard ok else {",
            ),
        )
        assertEquals(1, count(iosSetup, "OwnKeyboardStore.noteAccepted("))
        assertTrue(flat(main + "ChangePinScreen.kt").contains("OwnKeyboardStore.noteAccepted(context, cred)"))
        assertTrue(flat(ios + "ChangePinView.swift").contains("if newIsPassphrase { OwnKeyboardStore.noteAccepted(cred) }"))
    }
}
