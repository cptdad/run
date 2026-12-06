package com.vg.run

import kotlin.concurrent.Volatile

/**
 * Which runestone pictures the app shows (owner request 2026-12-06: the relay decides).
 *
 * The app carries EVERY look and layer (`assets/runestone/packed/`, copied into both apps by
 * scripts/sync-runestone-assets.sh); the relay only says which of them to show ([RelayTheme]).
 *
 * - A LOOK is a full set of the nine runestone pictures ([TILES]): `default`, `winter`,
 *   `deep-winter`.
 * - A LAYER is something put on top of a look. It can have pictures (drawn over the look's
 *   picture, one per tile, painted for particular looks) and it can be drawn by the app
 *   (`RunestoneEffects` on both platforms): `snowfall` is drawn only and fits every look;
 *   `lantern` is a snow lantern painted for `deep-winter`, whose candle light the app makes
 *   flicker; `presents` is Christmas presents round the foot of the stone, painted for
 *   `deep-winter`; `lucia` is a Lucia crown on the stone, painted for `deep-winter`, with
 *   candle flames drawn by the app. A layer with pictures is left out on a look it has no
 *   pictures for.
 * - A layer can belong to ONE DAY of the year ([RunestoneThemes.LAYER_DAY]: `lucia` is 13
 *   December). It is then shown only on that day by the phone's own calendar, however long
 *   the theme that names it holds: the relay names it once and the day brings it.
 *
 * WHAT IS SHOWN, in this order:
 * 1. the relay's theme, kept from the last session that got one ([RelayTheme.Answer.stored]),
 *    while its signed end date has not passed and this app has the look;
 * 2. otherwise the theme the app was built with (the `THEME` file both apps carry, written by
 *    the sync script from `assets/runestone/THEME`).
 *
 * The kept theme lives OUTSIDE the vault, in plain app storage, because the passphrase screen
 * shows the runestone before anything is unlocked. It is one short line that is the same on
 * every phone (an end date, a look, layer names): nothing about the user, the vault or the
 * phone. It is never logged.
 */
class RunestoneChoice internal constructor(val look: String, val layers: List<String>) {
    /** The layers of this choice that have pictures for [look], in the order they are drawn. */
    val pictureLayers: List<String> = layers.filter { RunestoneThemes.LAYER_LOOKS[it]?.contains(look) == true }
    /** Gently falling snow, drawn by the app. */
    val snowfall: Boolean get() = RunestoneThemes.SNOWFALL in layers
    /** The flicker of the candle in the snow lantern, drawn by the app where the lantern is painted. */
    val flame: Boolean get() = RunestoneThemes.LANTERN in pictureLayers
    /** The flames of the candles in the Lucia crown, drawn by the app where the crown is painted. */
    val candles: Boolean get() = RunestoneThemes.LUCIA in pictureLayers
    /** One string per distinct picture set, for a picture cache. */
    val pictureKey: String get() = (listOf(look) + pictureLayers).joinToString("+")

    override fun equals(other: Any?): Boolean = other is RunestoneChoice && other.look == look && other.layers == layers
    override fun hashCode(): Int = 31 * look.hashCode() + layers.hashCode()
}

object RunestoneThemes {
    const val DEFAULT_LOOK: String = "default"
    internal const val SNOWFALL: String = "snowfall"
    internal const val LANTERN: String = "lantern"
    internal const val LUCIA: String = "lucia"

    /** Every look this app carries. scripts/art/pack-themes.py LOOKS; RunestoneThemeAssetsTest holds them together. */
    val LOOKS: List<String> = listOf(DEFAULT_LOOK, "winter", "deep-winter")

    /** Every layer this app knows: the looks it has pictures for, or null for a layer that is drawn only. */
    internal val LAYER_LOOKS: Map<String, Set<String>?> =
        mapOf(SNOWFALL to null, LANTERN to setOf("deep-winter"), "presents" to setOf("deep-winter"), LUCIA to setOf("deep-winter"))

    /**
     * Layers that belong to one day of the year, as month * 100 + day ([localMonthDay]): shown
     * only on that day (owner 2026-12-06: the Lucia crown "på lucia"). A DEBUG build shows them
     * on every day, so they can be looked at and tested beforehand.
     */
    internal val LAYER_DAY: Map<String, Int> = mapOf(LUCIA to 1213)
    val LAYERS: List<String> get() = LAYER_LOOKS.keys.toList()

    /** The nine pictures of a look, by the names the screens ask for. */
    val TILES: List<String> = listOf(
        "runestone_dim", "runestone_dim_ring", "runestone_dim_forcefield",
        "runestone_bright", "runestone_bright_ring", "runestone_bright_forcefield",
        "runestone_bright_and_lit", "runestone_bright_and_lit_ring", "runestone_bright_and_lit_forcefield",
    )

    /** Where a look's picture is, under the folder both apps carry (`runestone/` / `Runestone/`). */
    fun lookPath(look: String, tile: String): String = "look/$look/$tile.webp"

    /** Where a layer's picture for [look] is, under the same folder. */
    fun layerPath(layer: String, look: String, tile: String): String = "layer/$layer/$look/$tile.webp"

    /** The looks [layer] has pictures for; empty for a layer that is drawn only or unknown. */
    fun layerLooks(layer: String): List<String> = LAYER_LOOKS[layer]?.toList() ?: emptyList()

    /** [look] with the [layers] this app knows, in the given order, none twice. Null when the app has no such look. */
    fun choice(look: String, layers: List<String>): RunestoneChoice? {
        if (look !in LOOKS) return null
        return RunestoneChoice(look, layers.filter { it in LAYER_LOOKS }.distinct())
    }

    /**
     * The theme the app was built with, from the text of the bundled `THEME` file: the look,
     * then the layers, separated by spaces or line breaks. Anything unreadable is the default look.
     */
    fun builtIn(themeFileText: String?): RunestoneChoice {
        val words = themeFileText?.split(' ', '\n', '\r', '\t')?.filter { it.isNotEmpty() } ?: emptyList()
        return words.firstOrNull()?.let { choice(it, words.drop(1)) } ?: RunestoneChoice(DEFAULT_LOOK, emptyList())
    }

    /** What to show now: the kept relay theme [stored] while it holds, else [builtIn]. */
    fun current(stored: String?, builtIn: RunestoneChoice): RunestoneChoice =
        current(stored, builtIn, currentTimeMillis() / 1000, localMonthDay(), dayBound = !isDebugBuild)

    /** [monthDay]: today as month * 100 + day. [dayBound] false: a layer of one day is shown on every day. */
    internal fun current(
        stored: String?, builtIn: RunestoneChoice, nowSeconds: Long, monthDay: Int = 0, dayBound: Boolean = true,
    ): RunestoneChoice {
        val named = kept(stored, nowSeconds) ?: builtIn
        if (!dayBound) return named
        val today = named.layers.filter { layer -> LAYER_DAY[layer]?.let { it == monthDay } ?: true }
        return if (today.size == named.layers.size) named else RunestoneChoice(named.look, today)
    }

    private fun kept(stored: String?, nowSeconds: Long): RunestoneChoice? {
        if (stored == null || stored.length > MAX_STORED_CHARS) return null
        val parts = stored.split('|')
        if (parts.size != 3) return null
        val ends = parts[0].toLongOrNull() ?: return null
        if (ends <= nowSeconds) return null
        return choice(parts[1], parts[2].split(',').filter { it.isNotEmpty() })
    }

    /** The one line kept between sessions: `<end, Unix seconds>|<look>|<layer,layer>`. */
    internal fun stored(endsSeconds: Long, choice: RunestoneChoice): String =
        "$endsSeconds|${choice.look}|${choice.layers.joinToString(",")}"

    private const val MAX_STORED_CHARS = 400
}

/**
 * The relay's say in which theme is shown: one signed document in a response header.
 *
 * The relay puts a header named `theme` on its answer to `GET /` (the reachability probe, also the
 * pre-unlock warm-up request and the first request of every session), the way the advertised app
 * version travels. The transport lets it through [relayResponseHeaderMap]; [note] remembers it
 * and [answer] reads it. The value is either `-` ("none published") or, like the notice
 * ([RelayNotice]),
 *
 *   {"v":1,"doc":"<base64url of the signed bytes>","sig":"<base64url Ed25519 signature, 64 bytes>"}
 *
 * and the signed bytes are flat JSON with string values only:
 *
 *   {"theme":"1","ends":"1798761600","look":"deep-winter","layers":"snowfall,lantern"}
 *
 * - `theme`: the format, `1`.
 * - `ends`: Unix seconds after which every app goes back to the theme it was built with, also
 *   a phone that never reaches the relay again. A seasonal look therefore ends by itself.
 * - `look`: one of [RunestoneThemes.LOOKS]. An app that does not have the look shows the theme
 *   it was built with.
 * - `layers`: layer names with commas between; may be left out. A layer this app does not know
 *   is left out; the rest is shown.
 *
 * WHAT EACH CASE DOES ([Answer]): a theme that verifies is kept and shown from now on; `-` and a
 * verified theme this app cannot show both forget the kept one, so the built-in theme is back;
 * no header at all (an older relay, an error page from a proxy in front, a failed request), a
 * failed signature or a broken value changes nothing.
 *
 * SIGNED with the notice's keys ([RelayNotice.trustedKeys]: production key in a release build,
 * dev key in a debug build), by `scripts/notice/publish-theme.mjs`. The two kinds of document
 * cannot stand in for each other: each reader refuses a field it does not know, a theme has no
 * `notice` field and a notice no `theme` field. The relay only hands the value out. What a
 * hostile relay can do: withhold the theme, or hand out any theme the owner really signed whose
 * end date has not passed. It cannot make the app show anything else, and all it can ever pick
 * from is the pictures the app already carries.
 *
 * NOTHING ABOUT THE PHONE IS SENT: the app makes no request of its own for this, and every app
 * gets the same bytes. The latch needs no vault, so a theme can arrive before unlock. Log lines
 * are fixed phrases.
 */
object RelayTheme {
    internal const val MAX_BODY_CHARS: Int = MAX_RELAY_THEME_HEADER_CHARS
    internal const val MAX_DOC_BYTES: Int = 2 * 1024
    internal const val MAX_LAYERS: Int = 12
    private const val NONE_PUBLISHED = "-"
    private const val TAG = "Theme"
    private val KNOWN_FIELDS = setOf("theme", "ends", "look", "layers")

    /**
     * What the relay said. [changed] false: keep whatever is stored. [changed] true: replace
     * it with [stored] (null = forget it, the built-in theme is shown).
     */
    class Answer internal constructor(val changed: Boolean, val stored: String?)

    private val UNCHANGED = Answer(changed = false, stored = null)
    private val FORGET = Answer(changed = true, stored = null)

    // The latest `theme` header value seen in this process; null = none seen yet.
    @Volatile private var seen: String? = null

    /** Remembers the `theme` header of a relay answer, if it carries one. Nothing else. */
    internal fun note(headers: Map<String, String>) {
        val v = headers[RELAY_THEME_HEADER_KEY] ?: return
        seen = v
    }

    /** Test hooks: what [note] kept, and forgetting it. */
    internal fun noted(): String? = seen
    internal fun clearNoted() { seen = null }

    /** What the latest noted header says; never throws. */
    fun answer(): Answer = answer(seen, RelayNotice.trustedKeys(), currentTimeMillis() / 1000)

    internal fun answer(value: String?, keys: List<ByteArray>, nowSeconds: Long): Answer {
        if (value == null) return UNCHANGED
        if (value == NONE_PUBLISHED) { platformLog(TAG, "theme: none published"); return FORGET }
        return try {
            read(value, nowSeconds, keys).also {
                when {
                    !it.changed -> platformLogWarn(TAG, "theme: refused")
                    it.stored == null -> platformLog(TAG, "theme: not one this app can show")
                    else -> platformLog(TAG, "theme: taken")
                }
            }
        } catch (e: Exception) {
            platformLogWarn(TAG, "theme: refused")
            UNCHANGED
        }
    }

    /** Verifies and reads a theme header value. */
    internal fun read(body: String, nowSeconds: Long, keys: List<ByteArray>): Answer {
        if (body.length > MAX_BODY_CHARS) return UNCHANGED
        val outer = try { parseTopLevelJson(body) } catch (_: Exception) { return UNCHANGED }
        if (outer["v"]?.text != "1") return UNCHANGED
        val docB64 = outer["doc"]?.takeIf { it.isString }?.text ?: return UNCHANGED
        val sigB64 = outer["sig"]?.takeIf { it.isString }?.text ?: return UNCHANGED
        val sig = GroupV2Wire.decodeBase64UrlStrict(sigB64, RelayNotice.SIGNATURE_BYTES) ?: return UNCHANGED
        if (docB64.isEmpty() || docB64.length % 4 == 1) return UNCHANGED
        val docBytes = GroupV2Wire.decodeBase64UrlStrict(docB64, docB64.length * 3 / 4) ?: return UNCHANGED
        if (docBytes.size > MAX_DOC_BYTES) return UNCHANGED
        // The signature first: not one byte of the document is read before it verifies.
        if (keys.none { it.size == 32 && ed25519Verify(it, docBytes, sig) }) return UNCHANGED

        // From here on the document is the owner's: one this app cannot show means "the built-in theme".
        val doc = try { parseTopLevelJson(docBytes.decodeToString(throwOnInvalidSequence = true)) } catch (_: Exception) { return FORGET }
        if (doc.keys.any { it !in KNOWN_FIELDS } || doc.values.any { !it.isString }) return FORGET
        if (doc["theme"]?.text != "1") return FORGET
        val ends = doc["ends"]?.text?.let { digits(it) } ?: return FORGET
        if (ends <= nowSeconds) return FORGET
        val look = doc["look"]?.text ?: return FORGET
        val layers = doc["layers"]?.text?.split(',')?.filter { it.isNotEmpty() } ?: emptyList()
        if (layers.size > MAX_LAYERS) return FORGET
        val choice = RunestoneThemes.choice(look, layers) ?: return FORGET
        return Answer(changed = true, stored = RunestoneThemes.stored(ends, choice))
    }

    /** ASCII digits only, at most 12 of them. */
    private fun digits(s: String): Long? {
        if (s.isEmpty() || s.length > 12) return null
        var n = 0L
        for (c in s) { if (c !in '0'..'9') return null; n = n * 10 + (c - '0') }
        return n
    }
}
