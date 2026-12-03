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
 * NOTHING ABOUT THE PHONE IS SENT: no language, no version, no last-seen id. Every app gets the
 * same bytes and picks its language here. The text is shown as plain text (no link is made
 * tappable, no markup is read), and line breaks are the only control characters let through.
 *
 * Log lines are fixed phrases: neither the id nor a word of the text is logged.
 */
object RelayNotice {
    const val PATH: String = "/notice"
    /** `_meta` key: the id of the newest notice this vault has shown. It dies with the vault. */
    const val META_KEY: String = "notice_seen"
    const val MAX_TEXT_CHARS: Int = 1200
    internal const val MAX_DOC_BYTES: Int = 20 * 1024
    internal const val MAX_BODY_CHARS: Int = 30 * 1024
    internal const val MAX_ID: Long = 999_999_999L
    internal const val SIGNATURE_BYTES: Int = 64
    internal const val FETCH_TIMEOUT_SECONDS: Int = 30
    private const val TAG = "Notice"

    internal const val PROD_KEY: String = "wOXTpt53ZkIziUC2_HpPpa50vCY-6yN2yeA43yG1V8A"
    internal const val DEV_KEY: String = "P6KongV4LmDFs_P7RDpaQI4EroiCjNtH56ojTS0j0OU"

    /** A notice that verified, is in date, and has a text for this app. Not yet checked against what was shown. */
    class Notice internal constructor(val id: Long, val text: String, internal val until: Long)

    /** The keys this build trusts: never both. */
    internal fun trustedKeys(debugBuild: Boolean = isDebugBuild): List<ByteArray> =
        listOfNotNull(GroupV2Wire.decodeBase64UrlStrict(if (debugBuild) DEV_KEY else PROD_KEY, 32))

    /**
     * The whole client side in one call, for the platform's session start: fetch, verify, and
     * answer the notice to show now, or null (nothing published, nothing new, anything wrong).
     * Blocking (one relay round trip); never throws.
     */
    fun fetchToShow(http: RelayHttp?, relayBaseUrl: String, vault: VaultDatabase?, language: String): Notice? =
        fetchToShow(http, relayBaseUrl, vault, language, trustedKeys(), currentTimeMillis() / 1000)

    internal fun fetchToShow(
        http: RelayHttp?, relayBaseUrl: String, vault: VaultDatabase?, language: String, keys: List<ByteArray>, nowSeconds: Long,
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
        val id = wholeNumber(doc["notice"]) ?: return null
        val until = wholeNumber(doc["until"]) ?: return null
        if (id < 1 || id > MAX_ID || until <= nowSeconds) return null
        val own = if (isLanguageKey(language)) doc[language]?.takeIf { it.isString } else null
        val raw = (own ?: doc["en"]?.takeIf { it.isString })?.text ?: return null
        val text = plain(raw) ?: return null
        return Notice(id, text, until)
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
    internal fun plain(raw: String): String? {
        val t = raw.replace("\r\n", "\n").trim()
        if (t.isEmpty()) return null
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
        return if (count > MAX_TEXT_CHARS) null else t
    }
}
