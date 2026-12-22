package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// PassphraseKeyboard: the app's own keyboard for the passphrase.
//
// The load-bearing rule: a character is never REMOVED. A vault is moved to the
// app's keyboard for good once one accepted passphrase proved typeable; taking a
// key away afterwards would lock that vault's owner out.
// ---------------------------------------------------------------------------

class PassphraseKeyboardTest {

    /**
     * Every character the keyboard could type when this test was last updated. Add to it
     * when keys are added. NEVER delete from it: a deletion here means a key was removed,
     * and someone's passphrase can no longer be typed.
     */
    private val pinned: String =
        " " +
            "qwertyuiopasdfghjklzxcvbnm" + "QWERTYUIOPASDFGHJKLZXCVBNM" +
            "åäöæøüßñçœéèêëáàâíîïóôòúùûÿšž" + "ÅÄÖÆØÜẞÑÇŒÉÈÊËÁÀÂÍÎÏÓÔÒÚÙÛŸŠŽ" +
            "йцукенгшщзхфывапролджэячсмитьбюёъ" + "ЙЦУКЕНГШЩЗХФЫВАПРОЛДЖЭЯЧСМИТЬБЮЁЪ" +
            "љњертѕуиопшасдфгхјклчќзџцвбнмѓжѐѝ" + "ЉЊЕРТЅУИОПШАСДФГХЈКЛЧЌЗЏЦВБНМЃЖЀЍ" +
            "ضصثقفغعهخحجشسيبلاتنمكطذءؤرىةوزظد" + "ئأإآپچژگکی" +
            "\u064E\u064B\u064F\u064C\u0650\u064D\u0651\u0652" + "\u200C" + "،؛؟«»٪٫٬ـ" +
            "١٢٣٤٥٦٧٨٩٠" + "۱۲۳۴۵۶۷۸۹۰" +
            "1234567890" + "-/:;()&@\"'" + ".,?!_+=" + "[]{}#%^*<>" + "\\|~$`€£¿¡§" + "–—…°•"

    @Test
    fun noCharacterWasRemoved() {
        val missing = pinned.filterNot { PassphraseKeyboard.canType(it.toString()) }
        assertEquals("", missing, "these characters lost their key")
    }

    @Test
    fun thePinnedSetIsTheWholeKeyboard() {
        // A new key must be added to [pinned], or the next removal of it would go unseen.
        val unpinned = PassphraseKeyboard.typeableCharacters() - pinned.toSet()
        assertEquals(emptySet(), unpinned, "add the new keys to the pinned set")
    }

    @Test
    fun everyKeyTypesOneCharacter() {
        // canType checks character by character and the delete key removes one character,
        // so a key that typed two would be half-deleted.
        for (g in PassphraseKeyboard.groups) for (p in g.pages) for (k in p.rows.flatten() + p.beside) {
            assertEquals(1, k.length, "key '$k' in ${g.id}")
        }
    }

    @Test
    fun everyAsciiCharacterAPasswordCanHoldHasAKey() {
        for (c in ' '..'~') assertTrue(PassphraseKeyboard.canType(c.toString()), "no key for '$c'")
    }

    @Test
    fun aPhraseWithACharacterWithoutAKeyIsNotTypeable() {
        assertTrue(PassphraseKeyboard.canType("Correct häst batteri 42!"))
        assertTrue(PassphraseKeyboard.canType("кот ѓурѓа ёж"))
        assertTrue(PassphraseKeyboard.canType("مرحبا می‌خواهم ۱۲"))
        assertTrue(PassphraseKeyboard.canType(""))
        assertFalse(PassphraseKeyboard.canType("smile 🙂"))
        assertFalse(PassphraseKeyboard.canType("ελληνικά"))
        assertFalse(PassphraseKeyboard.canType("tab\there"))
        // A base letter plus a separate accent mark: no key for the mark.
        assertFalse(PassphraseKeyboard.canType("e\u0301"))
    }

    @Test
    fun casedGroupsHaveTwoPagesOfTheSameShape() {
        for (g in PassphraseKeyboard.groups.filter { it.hasCase }) {
            assertEquals(2, g.pages.size, g.id)
            val (lower, upper) = g.pages
            assertEquals(lower.rows.map { it.size }, upper.rows.map { it.size }, g.id)
            assertEquals(lower.beside.size, upper.beside.size, g.id)
            // Each capital sits where its small letter sits.
            val pairs = (lower.rows.flatten() + lower.beside).zip(upper.rows.flatten() + upper.beside)
            for ((l, u) in pairs) assertEquals(l, u.lowercase(), "${g.id}: $u is not the capital of $l")
        }
    }

    @Test
    fun noRowIsWiderThanElevenKeys() {
        // Eleven keys is what still leaves a finger-sized key on a 360 dp wide phone.
        for (g in PassphraseKeyboard.groups) for (p in g.pages) {
            assertEquals(3, p.rows.size, g.id)
            for (r in p.rows) assertTrue(r.size <= 11, "${g.id}: a row of ${r.size}")
            // The third row shares its width with the page key and the delete key.
            assertTrue(p.rows[2].size <= 10, "${g.id}: a third row of ${p.rows[2].size}")
            assertTrue(p.beside.size <= 2, g.id)
        }
    }

    @Test
    fun groupIdsAreUniqueAndTheOpeningGroupExists() {
        val ids = PassphraseKeyboard.groups.map { it.id }
        assertEquals(ids.size, ids.toSet().size)
        for (tag in listOf("en", "sv", "de", "fr", "es", "nb", "da", "fi", "so", "ar", "fa", "fa-IR", "ru", "mk", "mk_MK", "", "zz")) {
            assertTrue(PassphraseKeyboard.initialGroupId(tag) in ids, tag)
        }
        assertEquals("cyrillic_ru", PassphraseKeyboard.initialGroupId("ru"))
        assertEquals("cyrillic_mk", PassphraseKeyboard.initialGroupId("mk-MK"))
        assertEquals("arabic", PassphraseKeyboard.initialGroupId("ar"))
        assertEquals("persian", PassphraseKeyboard.initialGroupId("fa-IR"))
        assertEquals("latin", PassphraseKeyboard.initialGroupId("sv"))
    }

    @Test
    fun labelsDifferOnlyWhereTheCharacterHasNoPicture() {
        assertEquals("a", PassphraseKeyboard.label("a"))
        assertEquals("ZWNJ", PassphraseKeyboard.label(PassphraseKeyboard.ZWNJ))
        assertEquals("\u0640\u064E", PassphraseKeyboard.label("\u064E"))
        assertEquals("ـ", PassphraseKeyboard.label("ـ"))
    }
}
