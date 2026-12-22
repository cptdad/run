package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ComposerKeyboardTest {

    @Test
    fun theAlphabetsAreThePassphraseKeyboardsAndTheEmojiComeLast() {
        assertEquals(PassphraseKeyboard.groups.map { it.id } + "emoji", ComposerKeyboard.groups.map { it.id })
    }

    @Test
    fun theEmojiNeverBecomePassphraseCharacters() {
        // A passphrase must stay typeable on the passphrase keys alone.
        ComposerKeyboard.emoji.pages.flatMap { it.rows.flatten() }.forEach {
            assertFalse(PassphraseKeyboard.canType(it), "emoji key must not be a passphrase character")
        }
    }

    @Test
    fun emojiPagesFitTheKeyRows() {
        ComposerKeyboard.emoji.pages.forEach { page ->
            assertEquals(3, page.rows.size)
            assertTrue(page.rows[0].size <= 10 && page.rows[1].size <= 10 && page.rows[2].size <= 9)
            assertTrue(page.beside.isEmpty())
        }
    }

    @Test
    fun everyEmojiKeyIsOneCharacterAndHasItsOwnTestId() {
        val keys = ComposerKeyboard.emoji.pages.flatMap { it.rows.flatten() }
        keys.forEach { key ->
            // One code point, or one code point and the "draw as a picture" mark.
            val units = key.length
            val first = if (key[0].isHighSurrogate()) 2 else 1
            assertTrue(units == first || (units == first + 1 && key.last() == '\uFE0F'), "not one character: $key")
        }
        assertEquals(keys.size, keys.map { ComposerKeyboard.keyId(it) }.toSet().size)
    }

    @Test
    fun keyIdsOfPlainCharactersAreFourHexDigits() {
        assertEquals("pk_u0061", ComposerKeyboard.keyId("a"))
        assertEquals("pk_u0436", ComposerKeyboard.keyId("ж"))
        assertEquals("pk_u1f600", ComposerKeyboard.keyId("😀"))
        assertEquals("pk_u2764", ComposerKeyboard.keyId("\u2764\uFE0F"))
    }

    private fun assertEdit(text: String, caret: Int, edit: OwnKeysEditing.Edit) {
        assertEquals(text, edit.text)
        assertEquals(caret, edit.caret)
    }

    @Test
    fun aKeyTypesAtTheCaret() {
        assertEdit("abc", 3, OwnKeysEditing.insert("ab", 2, 2, "c"))
        assertEdit("aXb", 2, OwnKeysEditing.insert("ab", 1, 1, "X"))
        assertEdit("Xab", 1, OwnKeysEditing.insert("ab", 0, 0, "X"))
        assertEdit("a\nb", 2, OwnKeysEditing.insert("ab", 1, 1, ComposerKeyboard.NEW_LINE))
        assertEdit("a😀b", 3, OwnKeysEditing.insert("ab", 1, 1, "😀"))
    }

    @Test
    fun aKeyReplacesTheSelectionWhicheverWayItWasDragged() {
        assertEdit("aXd", 2, OwnKeysEditing.insert("abcd", 1, 3, "X"))
        assertEdit("aXd", 2, OwnKeysEditing.insert("abcd", 3, 1, "X"))
    }

    @Test
    fun offsetsOutsideTheTextAreBroughtIn() {
        assertEdit("abX", 3, OwnKeysEditing.insert("ab", 9, 9, "X"))
        assertEdit("Xab", 1, OwnKeysEditing.insert("ab", -4, -4, "X"))
        assertEdit("a", 1, OwnKeysEditing.deleteBackward("ab", 9, 9))
    }

    @Test
    fun deleteTakesOneCharacterBeforeTheCaret() {
        assertEdit("ab", 2, OwnKeysEditing.deleteBackward("abc", 3, 3))
        assertEdit("ac", 1, OwnKeysEditing.deleteBackward("abc", 2, 2))
        assertEdit("abc", 0, OwnKeysEditing.deleteBackward("abc", 0, 0))
        assertEdit("", 0, OwnKeysEditing.deleteBackward("", 0, 0))
    }

    @Test
    fun deleteNeverLeavesHalfACharacter() {
        assertEdit("a", 1, OwnKeysEditing.deleteBackward("a😀", 3, 3))
        // The red heart is the heart sign and a mark: both go in one step.
        assertEdit("a", 1, OwnKeysEditing.deleteBackward("a\u2764\uFE0F", 3, 3))
        // A Persian non-joiner is a character of its own.
        assertEdit("می", 2, OwnKeysEditing.deleteBackward("می\u200C", 3, 3))
    }

    // A draft can be pasted, so it can hold pictures the keys do not type.
    @Test
    fun deleteTakesAPastedPictureOfSeveralPartsAsAWhole() {
        val flagSE = "\uD83C\uDDF8\uD83C\uDDEA"
        val flagNO = "\uD83C\uDDF3\uD83C\uDDF4"
        val woman = "\uD83D\uDC69"
        val laptop = "\uD83D\uDCBB"
        val thumb = "\uD83D\uDC4D"
        val tone = "\uD83C\uDFFD"
        fun afterDelete(text: String): String = OwnKeysEditing.deleteBackward(text, text.length, text.length).text

        // A flag is two flag letters.
        assertEquals("a", afterDelete("a$flagSE"))
        // Two flags in a row: only the last one goes.
        assertEquals("a$flagSE", afterDelete("a$flagSE$flagNO"))
        // A flag letter left alone after a flag goes alone.
        assertEquals("a$flagSE", afterDelete("a$flagSE\uD83C\uDDF3"))
        // Parts held together by a joiner: a profession, with and without a skin tone.
        assertEquals("a", afterDelete("a$woman\u200D$laptop"))
        assertEquals("a", afterDelete("a$woman$tone\u200D$laptop"))
        // A family of three.
        assertEquals("", afterDelete("$woman\u200D$woman\u200D\uD83D\uDC67"))
        // The rainbow flag: a flag, a mark, a joiner, a rainbow.
        assertEquals("a", afterDelete("a\uD83C\uDFF3\uFE0F\u200D\uD83C\uDF08"))
        // A skin tone goes with its picture; the picture before it stays.
        assertEquals(thumb, afterDelete("$thumb$thumb$tone"))
        // A key cap: digit, mark, frame.
        assertEquals("a", afterDelete("a1\uFE0F\u20E3"))
        // The caret counts in the same units as the text.
        assertEdit("ab", 1, OwnKeysEditing.deleteBackward("a${flagSE}b", 5, 5))
        // A skin tone after a picture drawn "as a picture" still goes with it.
        assertEquals("a", afterDelete("a\u261D\uFE0F$tone"))
        // The flag of England: a black flag, five tag letters, an end tag.
        val england = "\uD83C\uDFF4\uDB40\uDC67\uDB40\uDC62\uDB40\uDC65\uDB40\uDC6E\uDB40\uDC67\uDB40\uDC7F"
        assertEquals("x ", afterDelete("x $england"))
        assertEquals("x $england", afterDelete("x $england$england"))
    }

    @Test
    fun deleteTakesNothingAlongThatIsNoPartOfThePicture() {
        val tone = "\uD83C\uDFFD"
        val laptop = "\uD83D\uDCBB"
        fun afterDelete(text: String): String = OwnKeysEditing.deleteBackward(text, text.length, text.length).text

        // A skin tone standing alone goes alone: not the line break or the letter before it.
        assertEquals("a\n", afterDelete("a\n$tone"))
        assertEquals("a", afterDelete("a$tone"))
        // A rare ideograph (outside the basic plane) is a letter: a picture joined after it goes alone.
        assertEquals("\uD840\uDC00\u200D", afterDelete("\uD840\uDC00\u200D$laptop"))
        // An end tag with no flag before it goes alone.
        assertEquals("ab", afterDelete("ab\uDB40\uDC7F"))
        // Tag letters after something that is no black flag: only the end tag goes.
        assertEquals("a\uDB40\uDC67", afterDelete("a\uDB40\uDC67\uDB40\uDC7F"))
    }

    @Test
    fun deleteKeepsLettersApartThatAJoinerOnlyShapes() {
        // Persian "heh" kept in its joining form by a joiner, then a letter: one letter goes.
        assertEdit("\u0647\u200D", 2, OwnKeysEditing.deleteBackward("\u0647\u200D\u0627", 3, 3))
        // A joiner after a picture with nothing joined to it goes alone.
        assertEdit("\uD83D\uDC69", 2, OwnKeysEditing.deleteBackward("\uD83D\uDC69\u200D", 3, 3))
        // A picture after a joiner that follows a letter is not joined to the letter.
        assertEdit("a\u200D", 2, OwnKeysEditing.deleteBackward("a\u200D\uD83D\uDCBB", 4, 4))
    }

    @Test
    fun deleteRemovesTheSelection() {
        assertEdit("ad", 1, OwnKeysEditing.deleteBackward("abcd", 1, 3))
        assertEdit("ad", 1, OwnKeysEditing.deleteWordBackward("abcd", 3, 1))
    }

    @Test
    fun heldDeleteTakesTheWordBeforeTheCaret() {
        assertEdit("one ", 4, OwnKeysEditing.deleteWordBackward("one two", 7, 7))
        assertEdit("one ", 4, OwnKeysEditing.deleteWordBackward("one two  ", 9, 9))
        assertEdit("", 0, OwnKeysEditing.deleteWordBackward("one", 3, 3))
        assertEdit("one o", 4, OwnKeysEditing.deleteWordBackward("one two", 6, 6))
        assertEdit("one", 0, OwnKeysEditing.deleteWordBackward("one", 0, 0))
    }
}
