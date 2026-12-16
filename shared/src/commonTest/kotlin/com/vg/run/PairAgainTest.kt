package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The two shared "Pair again" rules both screens call ([PairAgain]); neither platform hardcodes them. */
class PairAgainTest {

    @Test
    fun carryOver_isTheAliasAndTheMemoryNoteOnly() {
        val old = ContactRecord(
            "c-old", ByteArray(32) { 1 }, trustLevel = 3, alias = "Quiet Fox", aliasLastRotated = 99L,
            mnemonic = "met at the harbour", outboundCounter = 7, inboundCounter = 8,
            vouchedByContactId = "introducer", vouchedAt = 5L,
        )
        assertEquals(PairAgainCarryOver("Quiet Fox", "met at the harbour"), PairAgain.carryOver(old))
    }

    @Test
    fun carryOver_recordsWhichPairingTheOldContactUses() {
        // Since the older-pairing sunset every save without the one-time key exchange is refused,
        // so no "requires current" rule is left to pass to the save; the flag is informational.
        val older = ContactRecord("c-old", ByteArray(32), 1, "Plain Owl", 0L)
        val current = older.copy(ratchetBootstrapV3 = true)
        assertFalse(PairAgain.carryOver(older).wasCurrent)
        assertTrue(PairAgain.carryOver(current).wasCurrent)
    }

    @Test
    fun carryOver_ofAContactWithoutANote_hasAnEmptyNote() {
        val old = ContactRecord("c-old", ByteArray(32), 1, "Plain Owl", 0L)
        assertEquals("", PairAgain.carryOver(old).mnemonic)
    }

    @Test
    fun replacesOld_onlyWhenTheNewContactWasSaved() {
        assertTrue(PairAgain.replacesOld(PairingSaveOutcome.SAVED_V3))
        assertFalse(PairAgain.replacesOld(PairingSaveOutcome.SAVED_LEGACY), "never returned since the sunset; replaces nothing")
        assertFalse(PairAgain.replacesOld(PairingSaveOutcome.INVALID_CODE))
        assertFalse(PairAgain.replacesOld(PairingSaveOutcome.INBOX_IN_USE))
        assertFalse(PairAgain.replacesOld(PairingSaveOutcome.START_AGAIN))
        assertFalse(PairAgain.replacesOld(PairingSaveOutcome.OLDER_REFUSED), "D-02: a refused older pairing saved nothing")
        // Every outcome is decided, so a new enum value cannot slip through unreviewed.
        assertEquals(1, PairingSaveOutcome.entries.count { PairAgain.replacesOld(it) })
    }

    @Test
    fun theOldContactGoes_onlyWhenTheNewOneIsSaved_andItsPairingIsComplete() {
        val saved = PairingSaveOutcome.SAVED_V3
        assertTrue(PairAgain.retireDue(saved, atDoneStep = true, awaitingScanBack = false, announcePending = false))
        assertFalse(PairAgain.retireDue(PairingSaveOutcome.SAVED_LEGACY, atDoneStep = true, awaitingScanBack = false, announcePending = false))
        assertFalse(PairAgain.retireDue(PairingSaveOutcome.OLDER_REFUSED, atDoneStep = true, awaitingScanBack = false, announcePending = false))
        // Saved, but this phone still waits for the other one's scan-back: the user can cancel
        // or start again (the new contact is deleted), so the old one stays.
        assertFalse(PairAgain.retireDue(saved, atDoneStep = true, awaitingScanBack = true, announcePending = false))
        assertFalse(PairAgain.retireDue(saved, atDoneStep = false, awaitingScanBack = false, announcePending = false))
        assertFalse(PairAgain.retireDue(null, atDoneStep = true, awaitingScanBack = false, announcePending = false), "nothing saved")
        // This phone scanned the full code and its announce is not through yet: the other
        // phone cannot complete the pairing, so the old contact stays.
        assertFalse(PairAgain.retireDue(saved, atDoneStep = true, awaitingScanBack = false, announcePending = true))
        for (notSaved in listOf(PairingSaveOutcome.INVALID_CODE, PairingSaveOutcome.INBOX_IN_USE, PairingSaveOutcome.START_AGAIN))
            assertFalse(PairAgain.retireDue(notSaved, atDoneStep = true, awaitingScanBack = false, announcePending = false), notSaved.name)
    }
}
