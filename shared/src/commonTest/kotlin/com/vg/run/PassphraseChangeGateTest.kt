package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * [PassphraseChangeGate]: a vault on the strict level whose passphrase the app's own keys
 * cannot type must choose a new one (owner decision 2026-12-22). The one decision both
 * platforms route on, so every combination of its two inputs is listed here. The vault's
 * credential mode is not an input: see [PassphraseChangeGate.mustChange].
 */
class PassphraseChangeGateTest {

    @Test
    fun mustChange_onlyWhenBothHold_everyCombination() {
        // The one forced case: the strict level, and a passphrase the keys cannot type.
        assertTrue(PassphraseChangeGate.mustChange(strictLevel = true, acceptedLacksKeys = true))
        // A passphrase that fits is never forced, whatever the level.
        assertFalse(PassphraseChangeGate.mustChange(strictLevel = true, acceptedLacksKeys = false))
        assertFalse(PassphraseChangeGate.mustChange(strictLevel = false, acceptedLacksKeys = false))
        // A lower level is never forced.
        assertFalse(PassphraseChangeGate.mustChange(strictLevel = false, acceptedLacksKeys = true))
        for (strict in listOf(false, true)) {
            for (lacks in listOf(false, true)) {
                assertEquals(
                    strict && lacks,
                    PassphraseChangeGate.mustChange(strictLevel = strict, acceptedLacksKeys = lacks),
                    "strict=$strict lacks=$lacks",
                )
            }
        }
    }

    @Test
    fun lacksKeys_isTheOppositeOfCanType_fromTheCredentialInHand() {
        // Typed on the app's keys: fits.
        for (fits in listOf("correct horse battery staple", "Åsa väljer sex ord!", "пароль из шести слов", "123456", "")) {
            assertTrue(PassphraseKeyboard.canType(fits), fits)
            assertFalse(PassphraseChangeGate.lacksKeys(fits), fits)
        }
        // A character without a key (Greek, an emoji, a letter typed as base + separate accent).
        for (lacks in listOf("six words and one λ", "correct horse 🐎", "cafe\u0301 au lait")) {
            assertFalse(PassphraseKeyboard.canType(lacks), lacks)
            assertTrue(PassphraseChangeGate.lacksKeys(lacks), lacks)
        }
    }

    @Test
    fun aPassphraseCanClearTheFloor_andStillLackKeys() {
        // The vaults this gate is for: a strong passphrase, chosen on the phone's keyboard,
        // with a character the app's keys do not have. (Also the fixture of the walk in
        // e2e-tests/tests/adhoc/passphrase-forced-change.spec.ts; "€" would not do, it has a key.)
        val old = "velvet harbor quantum sparrow lantern meadow ¥"
        assertTrue(CredentialPolicy.meetsFloor(old))
        assertTrue(PassphraseChangeGate.lacksKeys(old))
        assertFalse(PassphraseChangeGate.lacksKeys("price in € and £"))
        // …and what that walk changes it to fits the keys and clears the floor too.
        val new = "copper meadow violin harvest window anchor"
        assertTrue(CredentialPolicy.meetsFloor(new))
        assertFalse(PassphraseChangeGate.lacksKeys(new))
    }

    @Test
    fun aPin_neverSetsTheFact() {
        // The digits have keys, so a PIN always fits and a PIN vault is never held. This is
        // why the decision does not ask for the vault's credential mode.
        for (d in '0'..'9') assertFalse(PassphraseChangeGate.lacksKeys(d.toString().repeat(6)))
        for (pin in listOf("000000", "123456", "987654", "111111")) {
            assertFalse(PassphraseChangeGate.lacksKeys(pin), pin)
            assertFalse(PassphraseChangeGate.mustChange(strictLevel = true, acceptedLacksKeys = PassphraseChangeGate.lacksKeys(pin)), pin)
        }
    }

    @Test
    fun oneCharacterWithoutAKey_isEnough_whereverItStands() {
        val base = "correct horse battery staple"
        for (at in listOf(0, base.length / 2, base.length)) {
            assertTrue(PassphraseChangeGate.lacksKeys(base.substring(0, at) + "λ" + base.substring(at)))
        }
    }
}
