package com.vg.run

/**
 * The keys of the app's OWN keyboard for MESSAGES on the Maximum level (owner decision
 * 2026-12-19, after the passphrase got its own keys).
 *
 * Why: what is typed on the phone's keyboard stays in the keyboard's process after Rún's own
 * process has ended. Measured on a rooted Android image with the platform keyboard: the whole
 * draft and the last word of a sent message were readable there after the lock. The app
 * cannot clear another process, so on Maximum a message is not handed to one.
 *
 * The alphabets are the passphrase keyboard's ([PassphraseKeyboard.groups]) and a small page
 * of emoji is added. Nothing here decides what a passphrase may hold: that stays with
 * [PassphraseKeyboard.canType].
 */
object ComposerKeyboard {

    private fun emojiRow(vararg keys: String): List<String> = keys.toList()

    /**
     * Every key is one character with a picture of its own, except the red heart, which is
     * the heart sign followed by the "draw as a picture" mark ([OwnKeysEditing.deleteBackward]
     * takes both in one step).
     */
    val emoji: PassphraseKeyboard.Group = PassphraseKeyboard.Group(
        id = "emoji", label = "\u263A", hasCase = false,
        pages = listOf(
            PassphraseKeyboard.Page(
                listOf(
                    emojiRow("😀", "😁", "😂", "🤣", "😊", "😍", "😘", "😉", "😎", "🤔"),
                    emojiRow("😢", "😭", "😡", "😱", "😴", "🤗", "🙄", "😬", "😇", "🥰"),
                    emojiRow("😅", "😆", "🙂", "🙃", "😐", "😔", "😳", "🤯", "🥳"),
                ),
            ),
            PassphraseKeyboard.Page(
                listOf(
                    emojiRow("👍", "👎", "👏", "🙏", "💪", "👋", "🤝", "👌", "🤞", "🙌"),
                    emojiRow("\u2764\uFE0F", "🧡", "💛", "💚", "💙", "💜", "🖤", "💔", "💕", "💯"),
                    emojiRow("🔥", "✨", "🎉", "👀", "💀", "🤷", "🤦", "💩", "🚀"),
                ),
            ),
        ),
    )

    /** The passphrase keyboard's alphabets, then the emoji. */
    val groups: List<PassphraseKeyboard.Group> = PassphraseKeyboard.groups + emoji

    /** What the new-line key types. */
    const val NEW_LINE = "\n"

    /**
     * The number in a key's test id (`pk_u<hex>`): its first character's code point, at least
     * four hex digits. `pk_u0061` is "a", `pk_u1f600` the first emoji.
     */
    fun keyId(key: String): String {
        val first = key[0]
        val codePoint =
            if (first.isHighSurrogate() && key.length > 1 && key[1].isLowSurrogate()) {
                0x10000 + ((first.code - 0xD800) shl 10) + (key[1].code - 0xDC00)
            } else {
                first.code
            }
        return "pk_u" + codePoint.toString(16).padStart(4, '0')
    }
}

/**
 * What a key press does to a text with a caret (or a selection). Offsets are UTF-16 units,
 * the unit both platforms' text fields count in.
 */
object OwnKeysEditing {

    /** The text after the edit and where the caret stands in it. */
    class Edit(val text: String, val caret: Int)

    private fun String.clampRange(selStart: Int, selEnd: Int): Pair<Int, Int> {
        val a = minOf(selStart, selEnd).coerceIn(0, length)
        val b = maxOf(selStart, selEnd).coerceIn(0, length)
        return a to b
    }

    /** Types [key] at the caret, in place of the selection when there is one. */
    fun insert(text: String, selStart: Int, selEnd: Int, key: String): Edit {
        val (a, b) = text.clampRange(selStart, selEnd)
        return Edit(text.substring(0, a) + key + text.substring(b), a + key.length)
    }

    /** One step back from [i]: over both halves of a character outside the basic plane. */
    private fun stepBack(text: String, i: Int): Int =
        if (i >= 2 && text[i - 1].isLowSurrogate() && text[i - 2].isHighSurrogate()) i - 2 else i - 1

    /** "Draw as a picture / as text", and the key-cap frame: they belong to the character before. */
    private fun isAttachedMark(c: Char): Boolean = c == '\uFE0F' || c == '\uFE0E' || c == '\u20E3'

    /** The character that starts at [i], both halves when it lies outside the basic plane. */
    private fun codePointAt(text: String, i: Int): Int {
        val hi = text[i]
        if (hi.isHighSurrogate() && i + 1 < text.length && text[i + 1].isLowSurrogate()) {
            return 0x10000 + ((hi.code - 0xD800) shl 10) + (text[i + 1].code - 0xDC00)
        }
        return hi.code
    }

    private fun isSkinTone(codePoint: Int): Boolean = codePoint in 0x1F3FB..0x1F3FF
    private fun isFlagLetter(codePoint: Int): Boolean = codePoint in 0x1F1E6..0x1F1FF
    private const val JOINER = '\u200D'

    /**
     * Symbols and pictures: arrows, signs, dingbats and the emoji planes. Not everything above
     * them: the rare ideographs further up are letters.
     */
    private fun isPicture(codePoint: Int): Boolean = codePoint in 0x1F000..0x1FAFF || codePoint in 0x2190..0x2BFF

    /**
     * One part of a picture back from [end]: a character with the marks and skin tone after it.
     * A skin tone belongs to the picture before it; after anything else (a letter, a line
     * break) it stands alone and goes alone.
     */
    private fun partStart(text: String, end: Int): Int {
        var from = stepBack(text, end)
        while (from > 0) {
            if (isAttachedMark(text[from])) {
                from = stepBack(text, from)
            } else if (isSkinTone(codePointAt(text, from))) {
                var base = stepBack(text, from)
                while (base > 0 && isAttachedMark(text[base])) base = stepBack(text, base)
                if (!isPicture(codePointAt(text, base))) break
                from = base
            } else {
                break
            }
        }
        return from
    }

    private const val TAG_FLAG = 0x1F3F4
    private const val TAG_END = 0xE007F
    private fun isTagLetter(codePoint: Int): Boolean = codePoint in 0xE0020..0xE007E

    /**
     * The flag of a part of a country (England, Scotland, Wales): a black flag, invisible tag
     * letters and an end tag. Where it starts when it ends at [end], else -1.
     */
    private fun tagFlagStart(text: String, end: Int): Int {
        if (end < 2 || codePointAt(text, end - 2) != TAG_END) return -1
        var i = end - 2
        var letters = 0
        while (i >= 2 && isTagLetter(codePointAt(text, i - 2))) {
            i -= 2
            letters++
        }
        return if (letters > 0 && i >= 2 && codePointAt(text, i - 2) == TAG_FLAG) i - 2 else -1
    }

    /**
     * Where the one visible character before [end] starts. The keys type single characters,
     * but a pasted draft can hold pictures made of several: parts held together by a joiner
     * (a profession, a family), a skin tone, and flags (two flag letters each, or a black flag
     * with tag letters).
     */
    private fun visibleCharacterStart(text: String, end: Int): Int {
        val tagFlag = tagFlagStart(text, end)
        if (tagFlag >= 0) return tagFlag
        var from = partStart(text, end)
        // Joined parts: only between two pictures. In running text (Persian, Indic scripts)
        // the same joiner shapes letters, and each letter there is a character of its own.
        while (from >= 2 && text[from - 1] == JOINER && isPicture(codePointAt(text, from))) {
            val before = partStart(text, from - 1)
            if (!isPicture(codePointAt(text, before))) break
            from = before
        }
        if (from == end - 2 && isFlagLetter(codePointAt(text, from))) {
            // Flag letters pair up from the start of their run: an even run ends in a whole flag.
            var letters = 0
            var i = end
            while (i >= 2 && text[i - 2].isHighSurrogate() && isFlagLetter(codePointAt(text, i - 2))) {
                letters++
                i -= 2
            }
            if (letters % 2 == 0) from = end - 4
        }
        return from
    }

    /**
     * The delete key: removes the selection, else the one visible character before the caret.
     * Never half a character; a "draw as a picture / as text" mark goes together with the
     * character it belongs to, and a picture made of several parts goes as a whole.
     */
    fun deleteBackward(text: String, selStart: Int, selEnd: Int): Edit {
        val (a, b) = text.clampRange(selStart, selEnd)
        if (a != b) return Edit(text.removeRange(a, b), a)
        if (a == 0) return Edit(text, 0)
        val from = visibleCharacterStart(text, a)
        return Edit(text.removeRange(from, a), from)
    }

    /**
     * The delete key held down: removes the selection, else the word before the caret with
     * the blanks between it and the caret.
     */
    fun deleteWordBackward(text: String, selStart: Int, selEnd: Int): Edit {
        val (a, b) = text.clampRange(selStart, selEnd)
        if (a != b) return Edit(text.removeRange(a, b), a)
        var from = a
        while (from > 0 && text[from - 1].isWhitespace()) from--
        while (from > 0 && !text[from - 1].isWhitespace()) from--
        return Edit(text.removeRange(from, a), from)
    }
}
