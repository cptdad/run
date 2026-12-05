package com.vg.run

/**
 * The info window: one signed notice from the people who make Rún, fetched from the relay once
 * per session and shown once per notice (owner request 2026-12-03).
 *
 * `GET <relay>/notice` answers 204 (nothing published) or
 *
 *   {"v":1,"doc":"<base64url of the signed bytes>","sig":"<base64url Ed25519 signature, 64 bytes>"}
 *
 * and the signed bytes are flat JSON with string values only:
 *
 *   {"notice":"7","until":"1798761600","en":"…","sv":"…"}
 *
 * - `notice`: the notice's number. A notice is shown only if its number is HIGHER than the last
 *   one this vault showed ([META_KEY]), so a text is shown once, and an older notice served
 *   again is ignored.
 * - `until`: Unix seconds after which every app ignores the notice.
 * - one text per language code the app ships; `en` is what a language without its own text shows.
 *   A text key is two or three lower-case letters, which neither of the two other fields is, so
 *   no language code can ever select a field that is not a text.
 *
 * WHO A NOTICE IS FOR (owner request 2026-12-05) is part of the signed bytes, and the app decides:
 *
 *   {"notice":"8","ends":"1798761600","from":"2.0.8","upto":"2.1.3","platform":"ios","level":"secure,maximum","en":"…"}
 *
 * - `from` / `upto`: the lowest and the highest app version that shows the notice, both included
 *   (the `MAJOR.MINOR.PATCH` grammar of [parseAppVersion]). Either may be left out.
 * - `platform`: `android` or `ios`. Left out: both.
 * - `level`: the protection levels that show it, by the names the app shows (`decent`, `secure`,
 *   `maximum`), one to three of them with commas between. Left out: every level.
 * - `debug`: `on` (only phones where Debug mode, the user's consent to send debug logs, is on)
 *   or `off` (only phones where it is off). Left out: both.
 * - `ends`: the end date under another name. A notice carries `until` or `ends`, never both.
 *   The apps before this (2.0.5–2.0.7) read `until` only and know nothing of the three fields
 *   above, nor `level` or `debug`: they show every `until` notice to everyone and refuse an `ends` notice. So the tool
 *   writes `ends` exactly when those apps are outside the chosen range, and refuses a choice
 *   that would split them.
 * - A notice with a field this app does not know is not shown: whatever a later version adds to
 *   say who a notice is for, an app that cannot read it stays silent instead of guessing.
 * A notice for other apps is skipped WITHOUT being recorded as shown ([META_KEY] stays).
 *
 * THE WINDOW'S TITLE (owner request 2026-12-05) may be signed too: `title-en`, `title-sv`, … one
 * per language, next to that language's text. The title shown is the one in the language of the
 * text shown; a notice without one keeps the app's own title ("A message from Rún"), as do the
 * apps before this, which do not read titles. One line, at most [MAX_TITLE_CHARS] characters,
 * plain like the text.
 *
 * THE RELAY IS NOT TRUSTED WITH THE TEXT. A window the app itself opens is believed by its
 * reader, so a relay that could write into it would be a way to tell every user to "install
 * this update" or "type your passphrase here". The app shows only what verifies against a
 * public key compiled into it; the private key is never on a relay host
 * (`scripts/notice/publish-notice.mjs`). What a hostile relay can still do: withhold a notice,
 * or serve one that was really signed and has not run out to a vault that has not shown it or a
 * newer one. It cannot write one, alter one, or show one twice.
 *
 * A release build trusts [PROD_KEY] only, a debug build [DEV_KEY] only. The dev key's private
 * half is derived from a public string (it is no secret: tests and the dev relay need to sign),
 * which is exactly why no release build may trust it, and why a notice signed for testing can
 * never be served to a store app.
 *
 * NOTHING ABOUT THE PHONE IS SENT: no language, no version, no platform, no last-seen id. Every
 * app gets the same bytes, and picks its language and decides whether the notice is for it here. The text is shown as plain text (no link is made
 * tappable, no markup is read), and line breaks are the only control characters let through.
 *
 * Log lines are fixed phrases: neither the id nor a word of the text is logged.
 */
object RelayNotice {
    const val PATH: String = "/notice"
    /** `_meta` key: the id of the newest notice this vault has shown. It dies with the vault. */
    const val META_KEY: String = "notice_seen"
    const val MAX_TEXT_CHARS: Int = 1200
    const val MAX_TITLE_CHARS: Int = 60
    internal const val MAX_DOC_BYTES: Int = 20 * 1024
    internal const val MAX_BODY_CHARS: Int = 30 * 1024
    internal const val MAX_ID: Long = 999_999_999L
    internal const val SIGNATURE_BYTES: Int = 64
    internal const val FETCH_TIMEOUT_SECONDS: Int = 30
    private const val TAG = "Notice"

    internal const val PROD_KEY: String = "wOXTpt53ZkIziUC2_HpPpa50vCY-6yN2yeA43yG1V8A"
    internal const val DEV_KEY: String = "P6KongV4LmDFs_P7RDpaQI4EroiCjNtH56ojTS0j0OU"

    internal const val PLATFORM_ANDROID: String = "android"
    internal const val PLATFORM_IOS: String = "ios"
    /** Every field of the signed document that is not a text. A notice with any other is not shown. */
    private val KNOWN_FIELDS = setOf("notice", "until", "ends", "from", "upto", "platform", "level", "debug")
    private const val TITLE_PREFIX = "title-"
    /** The protection levels by the names a notice uses for them: the ones the app shows, not the stored ones. */
    private val LEVEL_NAMES = mapOf(
        "decent" to ProtectionLevel.CASUAL, "secure" to ProtectionLevel.PRIVATE, "maximum" to ProtectionLevel.MAXIMUM,
    )

    /**
     * A notice that verified, is in date, and has a text for this app. Not yet checked against
     * what was shown, nor against who it is for ([isFor]).
     */
    class Notice internal constructor(
        val id: Long, val text: String, internal val until: Long,
        internal val from: AppVersion? = null, internal val upto: AppVersion? = null, internal val platform: String? = null,
        internal val levels: Set<ProtectionLevel>? = null,
        /** True: only where Debug mode is on. False: only where it is off. Null: both. */
        internal val debugMode: Boolean? = null,
        /** The signed title in the language of [text], or null: the window then keeps the app's own title. */
        val title: String? = null,
    )

    /** The keys this build trusts: never both. */
    internal fun trustedKeys(debugBuild: Boolean = isDebugBuild): List<ByteArray> =
        listOfNotNull(GroupV2Wire.decodeBase64UrlStrict(if (debugBuild) DEV_KEY else PROD_KEY, 32))

    /**
     * The whole client side in one call, for the platform's session start: fetch, verify, and
     * answer the notice to show now, or null (nothing published, nothing new, anything wrong).
     * Blocking (one relay round trip); never throws.
     */
    /**
     * [level]: this vault's protection level, or null when it cannot be read now (a notice that
     * names levels then waits). [debugMode]: whether Debug mode is on ([DebugMode.isEnabled]).
     */
    fun fetchToShow(
        http: RelayHttp?, relayBaseUrl: String, vault: VaultDatabase?, language: String,
        appVersion: String, platform: String, level: ProtectionLevel?, debugMode: Boolean,
    ): Notice? =
        fetchToShow(http, relayBaseUrl, vault, language, trustedKeys(), currentTimeMillis() / 1000, appVersion, platform, level, debugMode)

    internal fun fetchToShow(
        http: RelayHttp?, relayBaseUrl: String, vault: VaultDatabase?, language: String, keys: List<ByteArray>, nowSeconds: Long,
        appVersion: String, platform: String, level: ProtectionLevel?, debugMode: Boolean = false,
    ): Notice? {
        if (http == null || vault == null || relayBaseUrl.isEmpty()) return null
        return try {
            val r = http.get(relayBaseUrl.trimEnd('/') + PATH, emptyMap(), FETCH_TIMEOUT_SECONDS)
            val body = r.body
            if (r.code != 200 || body == null) {
                if (r.code == 204 || r.code == 404) platformLog(TAG, "notice: none published")
                return null
            }
            val notice = parse(body, language, nowSeconds, keys)
            if (notice == null) { platformLogWarn(TAG, "notice: refused"); return null }
            if (!isFor(notice, appVersion, platform, level, debugMode)) { platformLog(TAG, "notice: for other apps"); return null }
            if (!isNew(vault, notice)) { platformLog(TAG, "notice: shown before"); return null }
            platformLog(TAG, "notice: one to show")
            notice
        } catch (e: Exception) {
            platformLogWarn(TAG, "notice: not fetched: ${e::class.simpleName}")
            null
        }
    }

    /** Verifies and reads a `/notice` body. Null for anything that is not a notice this build may show now. */
    internal fun parse(body: String, language: String, nowSeconds: Long, keys: List<ByteArray>): Notice? {
        if (body.length > MAX_BODY_CHARS) return null
        val outer = parseTopLevelJson(body)
        if (outer["v"]?.text != "1") return null
        val docB64 = outer["doc"]?.takeIf { it.isString }?.text ?: return null
        val sigB64 = outer["sig"]?.takeIf { it.isString }?.text ?: return null
        val sig = GroupV2Wire.decodeBase64UrlStrict(sigB64, SIGNATURE_BYTES) ?: return null
        if (docB64.isEmpty() || docB64.length % 4 == 1) return null
        val docBytes = GroupV2Wire.decodeBase64UrlStrict(docB64, docB64.length * 3 / 4) ?: return null
        if (docBytes.size > MAX_DOC_BYTES) return null
        // The signature first: not one byte of the document is read before it verifies.
        if (keys.none { it.size == 32 && ed25519Verify(it, docBytes, sig) }) return null

        val doc = try { parseTopLevelJson(docBytes.decodeToString(throwOnInvalidSequence = true)) } catch (_: Exception) { return null }
        if (doc.keys.any { it !in KNOWN_FIELDS && !isLanguageKey(it) && !isTitleKey(it) }) return null
        val id = wholeNumber(doc["notice"]) ?: return null
        // One end date, under one of its two names (see the header): both, or neither, is no notice.
        if (doc.containsKey("until") == doc.containsKey("ends")) return null
        val until = wholeNumber(doc["until"] ?: doc["ends"]) ?: return null
        if (id < 1 || id > MAX_ID || until <= nowSeconds) return null
        // Who it is for. A field that is there but unreadable refuses the notice: never "everyone".
        val from = doc["from"]?.let { (if (it.isString) parseAppVersion(it.text) else null) ?: return null }
        val upto = doc["upto"]?.let { (if (it.isString) parseAppVersion(it.text) else null) ?: return null }
        if (from != null && upto != null && from.isNewerThan(upto)) return null
        val platform = doc["platform"]?.let {
            if (it.isString && (it.text == PLATFORM_ANDROID || it.text == PLATFORM_IOS)) it.text else return null
        }
        // The levels: one to three known names, none twice. Anything else refuses the notice.
        val levels = doc["level"]?.let { v ->
            val names = if (v.isString) v.text.split(',') else return null
            val set = names.map { LEVEL_NAMES[it] ?: return null }.toSet()
            if (set.size != names.size) return null
            set
        }
        val debug = doc["debug"]?.let { v ->
            when (if (v.isString) v.text else null) { "on" -> true; "off" -> false; else -> return null }
        }
        val own = if (isLanguageKey(language)) doc[language]?.takeIf { it.isString } else null
        val shownLanguage = if (own != null) language else "en"
        val raw = (own ?: doc["en"]?.takeIf { it.isString })?.text ?: return null
        val text = plain(raw) ?: return null
        // The title in the language of the text shown, never another one's. There but unreadable: no notice.
        val title = doc[TITLE_PREFIX + shownLanguage]?.let { v ->
            (if (v.isString) plain(v.text, MAX_TITLE_CHARS, lineBreaks = false) else null) ?: return null
        }
        return Notice(id, text, until, from, upto, platform, levels, debug, title)
    }

    /**
     * True when [notice] is meant for this app: its platform, its protection level, its Debug
     * mode setting, and its version inside the notice's range. A notice with a version range is not for an app whose
     * own version cannot be read, and one that names levels is not for a vault whose level
     * cannot be read now ([level] null).
     */
    internal fun isFor(notice: Notice, appVersion: String, platform: String, level: ProtectionLevel?, debugMode: Boolean = false): Boolean {
        if (notice.platform != null && notice.platform != platform) return false
        if (notice.debugMode != null && notice.debugMode != debugMode) return false
        if (notice.levels != null && (level == null || level !in notice.levels)) return false
        if (notice.from == null && notice.upto == null) return true
        val own = parseAppVersion(appVersion) ?: return false
        if (notice.from != null && notice.from.isNewerThan(own)) return false
        if (notice.upto != null && own.isNewerThan(notice.upto)) return false
        return true
    }

    /**
     * False once [notice] has passed its end date. Asked again when the window is about to open:
     * a notice can wait behind another dialog for a long time after it was fetched (review of
     * 0c029ef), and its signed end date holds there too.
     */
    fun isCurrent(notice: Notice): Boolean = isCurrent(notice, currentTimeMillis() / 1000)

    internal fun isCurrent(notice: Notice, nowSeconds: Long): Boolean = notice.until > nowSeconds

    /** True when [notice] is newer than everything this vault has shown. An unreadable vault answers false. */
    internal fun isNew(vault: VaultDatabase, notice: Notice): Boolean = try {
        val seen = vault.getMeta(META_KEY)
        seen == null || (digits(seen) ?: 0L) < notice.id
    } catch (_: Exception) { false }

    /**
     * The user closed the window of [notice]: it is never shown again. Never lowers the stored
     * id, and never throws (a lost write only shows the notice once more).
     */
    fun markShown(vault: VaultDatabase?, notice: Notice) {
        try {
            if (vault == null) return
            val seen = vault.getMeta(META_KEY)?.let { digits(it) } ?: 0L
            if (notice.id > seen) vault.putMeta(META_KEY, notice.id.toString())
        } catch (_: Exception) { }
    }

    private fun isLanguageKey(s: String): Boolean = s.length in 2..3 && s.all { it in 'a'..'z' }

    private fun isTitleKey(s: String): Boolean = s.startsWith(TITLE_PREFIX) && isLanguageKey(s.substring(TITLE_PREFIX.length))

    private fun wholeNumber(v: JsonScalar?): Long? = if (v == null || !v.isString) null else digits(v.text)

    /** ASCII digits only, at most 12 of them: no sign, no space, no other script's digits. */
    private fun digits(s: String): Long? {
        if (s.isEmpty() || s.length > 12) return null
        var n = 0L
        for (c in s) { if (c !in '0'..'9') return null; n = n * 10 + (c - '0') }
        return n
    }

    /**
     * The text as the window shows it: trimmed, line breaks kept, and refused outright when it is
     * empty, too long, or carries any other control character or a character that reorders or
     * hides text (the bidirectional overrides and isolates, zero-width marks). A signed text is
     * the owner's, so this guards against a slip of the tool, not against an attacker.
     */
    internal fun plain(raw: String, maxChars: Int = MAX_TEXT_CHARS, lineBreaks: Boolean = true): String? {
        val t = raw.replace("\r\n", "\n").trim()
        if (t.isEmpty()) return null
        if (!lineBreaks && t.contains('\n')) return null
        var count = 0
        var i = 0
        while (i < t.length) {
            val c = t[i]
            if (c != '\n' && (c < ' ' || c in '\u007f'..'\u009f')) return null
            // Refused: zero-width space, the two direction marks, every direction override and
            // isolate, and the byte-order mark. NOT refused: the zero-width joiner and non-joiner
            // (U+200C, U+200D), which Persian and Arabic spelling needs.
            if (c == '\u200b' || c in '\u200e'..'\u200f' || c in '\u202a'..'\u202e' || c in '\u2066'..'\u2069' || c == '\ufeff') return null
            if (c.isHighSurrogate() && i + 1 < t.length && t[i + 1].isLowSurrogate()) i++
            count++
            i++
        }
        return if (count > maxChars) null else t
    }
}
