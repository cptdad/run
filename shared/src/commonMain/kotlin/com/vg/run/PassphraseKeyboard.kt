package com.vg.run

/**
 * The keys of the app's OWN keyboard for the passphrase (owner decision 2026-12-19).
 *
 * Why it exists: text typed on the phone's keyboard stays in the KEYBOARD's process after
 * Rún's own process has ended. Measured on a rooted Android image with the platform keyboard:
 * three of six passphrase words were still readable in the keyboard's memory after the lock,
 * and minutes later. Nothing the app does can clear another process, so the passphrase is not
 * handed to one: the keys below are drawn by the app and the characters never leave it.
 *
 * One table for both platforms (Android: PassphraseKeyboard.kt in androidApp; iPhone:
 * PassphraseKeyboardView.swift), so a passphrase chosen on one can be typed on the other
 * after a device move.
 *
 * The rule that keeps people from being locked out: a character is NEVER removed from this
 * table. A vault whose passphrase was chosen with the phone's keyboard keeps the phone's
 * keyboard until one accepted entry has shown that every character of it is here
 * ([canType]); from then on the app's keyboard is used. `PassphraseKeyboardTest` pins the
 * set of characters.
 *
 * A passphrase that does NOT fit keeps the phone's keyboard only until its next unlock on the
 * strict level: that session must choose a new passphrase, on these keys, before anything
 * else ([PassphraseChangeGate], owner decision 2026-12-22).
 */
object PassphraseKeyboard {

    /** What the space bar types. */
    const val SPACE = " "

    /**
     * Zero-width non-joiner: part of ordinary Persian spelling, so a Persian passphrase is
     * likely to hold it. It has no picture of its own, see [label].
     */
    const val ZWNJ = "\u200C"

    /**
     * One screenful of keys: three rows, and the keys that sit beside the space bar.
     * Every entry is what the key TYPES; what it shows is [label] of it.
     */
    class Page(val rows: List<List<String>>, val beside: List<String> = emptyList()) {
        internal val keys: List<String> get() = rows.flatten() + beside
    }

    /**
     * One alphabet (or the digits and signs).
     *
     * @property id      stable name, used in test ids (`pk_group_<id>`)
     * @property label   what the chooser shows for it
     * @property pages   the screenfuls the page key walks through, in order
     * @property hasCase true when there are exactly two pages and the second is the capital
     *                   letters of the first: the page key is then a shift key, and one typed
     *                   capital goes back to the small letters
     */
    class Group(val id: String, val label: String, val pages: List<Page>, val hasCase: Boolean)

    private fun row(keys: String): List<String> = keys.map { it.toString() }

    private fun cased(
        id: String,
        label: String,
        lower: List<String>,
        upper: List<String>,
        besideLower: String = "",
        besideUpper: String = "",
    ) = Group(
        id = id,
        label = label,
        pages = listOf(
            Page(lower.map(::row), row(besideLower)),
            Page(upper.map(::row), row(besideUpper)),
        ),
        hasCase = true,
    )

    // Arabic and Persian share the second and third screenful.
    private val arabicMarks = row("\u064E\u064B\u064F\u064C\u0650\u064D\u0651\u0652") + ZWNJ
    private val arabicSigns = row("،؛؟«»٪٫٬ـ")
    private val arabicDigits = Page(listOf(row("١٢٣٤٥٦٧٨٩٠"), row("۱۲۳۴۵۶۷۸۹۰"), emptyList()))

    /** Every group, in the order the chooser shows them. */
    val groups: List<Group> = listOf(
        cased(
            "latin", "ABC",
            lower = listOf("qwertyuiop", "asdfghjkl", "zxcvbnm"),
            upper = listOf("QWERTYUIOP", "ASDFGHJKL", "ZXCVBNM"),
        ),
        cased(
            "latin_more", "ÅÉÜ",
            lower = listOf("åäöæøüßñçœ", "éèêëáàâíîï", "óôòúùûÿšž"),
            upper = listOf("ÅÄÖÆØÜẞÑÇŒ", "ÉÈÊËÁÀÂÍÎÏ", "ÓÔÒÚÙÛŸŠŽ"),
        ),
        cased(
            "cyrillic_ru", "АБВ",
            lower = listOf("йцукенгшщзх", "фывапролджэ", "ячсмитьбю"),
            upper = listOf("ЙЦУКЕНГШЩЗХ", "ФЫВАПРОЛДЖЭ", "ЯЧСМИТЬБЮ"),
            besideLower = "ёъ",
            besideUpper = "ЁЪ",
        ),
        cased(
            "cyrillic_mk", "ЉЊЏ",
            lower = listOf("љњертѕуиопш", "асдфгхјклчќ", "зџцвбнмѓж"),
            upper = listOf("ЉЊЕРТЅУИОПШ", "АСДФГХЈКЛЧЌ", "ЗЏЦВБНМЃЖ"),
            besideLower = "ѐѝ",
            besideUpper = "ЀЍ",
        ),
        Group(
            id = "arabic", label = "عربي", hasCase = false,
            pages = listOf(
                Page(listOf(row("ضصثقفغعهخحج"), row("شسيبلاتنمكط"), row("ذءؤرىةوزظد"))),
                Page(listOf(row("ئأإآپچژگکی"), arabicMarks, arabicSigns)),
                arabicDigits,
            ),
        ),
        Group(
            id = "persian", label = "فارسی", hasCase = false,
            pages = listOf(
                Page(listOf(row("ضصقفغعهخحجچ"), row("شسیبلاتنمکگ"), row("ظطژزرذدپوث")), beside = listOf(ZWNJ)),
                Page(listOf(row("ئأإآءؤةيكى"), arabicMarks, arabicSigns)),
                arabicDigits,
            ),
        ),
        Group(
            id = "signs", label = "123", hasCase = false,
            pages = listOf(
                Page(listOf(row("1234567890"), row("-/:;()&@\"'"), row(".,?!_+="))),
                Page(listOf(row("[]{}#%^*<>"), row("\\|~$`€£¿¡§"), row("«»–—…°•"))),
            ),
        ),
    )

    /**
     * What a key shows. Only keys whose character has no picture of its own differ from what
     * they type: a lone vowel mark is drawn on a short line, the non-joiner by its name.
     */
    fun label(key: String): String = when {
        key == ZWNJ -> "ZWNJ"
        key.length == 1 && key[0] in '\u064B'..'\u0652' -> "\u0640" + key
        else -> key
    }

    /** What the page key shows on a group without capital letters: where you are. */
    fun pageLabel(group: Group, page: Int): String = "${page + 1}/${group.pages.size}"

    /**
     * The group a keyboard opens on for an app language tag ("sv", "ru", "fa-IR", …): the
     * alphabet of that language. Every group stays one tap away whatever this answers.
     */
    fun initialGroupId(languageTag: String): String =
        when (languageTag.substringBefore('-').substringBefore('_').lowercase()) {
            "ru" -> "cyrillic_ru"
            "mk" -> "cyrillic_mk"
            "ar" -> "arabic"
            "fa" -> "persian"
            else -> "latin"
        }

    private val typeable: Set<Char> =
        (groups.flatMap { g -> g.pages.flatMap { it.keys } } + SPACE)
            .flatMap { it.toList() }
            .toSet()

    /**
     * True when every character of [passphrase] has a key here, so the app's keyboard can be
     * the ONLY way to type it. Checked character by character (UTF-16 unit): a letter typed
     * as a base letter plus a separate accent mark has no key and answers false, which keeps
     * that vault on the phone's keyboard.
     */
    fun canType(passphrase: String): Boolean = passphrase.all { it in typeable }

    /** Every character the keyboard can type, for the test that pins the set. */
    internal fun typeableCharacters(): Set<Char> = typeable
}
