package com.vg.run

/**
 * "Later" on a group invitation or an introduction offer, remembered across unlocks.
 *
 * Every lock ends the session, so the RAM-only deferred sets of [GroupInvitePresentation] were
 * empty at each unlock and every pending invitation / offer covered the list again. This keeps
 * the "Later" answers in ONE vault meta row ([META_KEY]): a bounded comma list of TOKENS, one
 * per deferred item, until the item is answered or gone.
 *
 * A token is a domain-separated hash of the item's id ([inviteToken] of the invite key
 * `groupId|inviterContactId`, [offerToken] of the introId), never the id itself: the row only
 * ever needs equality (is this pending item one the user deferred?), and a raw introId is a
 * salt-free preimage of the referred contact's id (see `ReferralManager.doneTokenFor`, same
 * reasoning), a raw invite key names a contact and a group. So a leftover entry links nothing.
 *
 * Lifetime:
 *  * written on "Later" (token added) and on Approve / a session prune (token removed);
 *  * pruned on every [load] against the invite (`grp_v2i:`) and offer (`ref_o:`) records the
 *    vault holds at that moment, so an item answered, withdrawn or expired while locked drops
 *    out by itself; an unreadable key list keeps the row as it is (fail toward keep: the cost is
 *    at most a row instead of a dialog);
 *  * no per-item keys, so no purge-list coupling; NOT carried by a device move
 *    ([MoveMetaPolicy.deniedPrefixes]) — the new phone presents each pending item once again;
 *  * erased with the vault by a wipe.
 *
 * Each platform loads it right after unlock (off the main thread) and does not auto-present a
 * consent dialog until the load finished; the RAM deferred sets are then filled lazily: a
 * pending id whose token is stored joins its set the moment it shows up in the pending list
 * ([invitesDeferredAmong] / [offersDeferredAmong]). Android: `RunViewModel`; iOS: `AppState`.
 *
 * Pure apart from [load] / [save]; ids are plain lists so Swift needs no Kotlin collection glue.
 */
object DeferredConsents {
    /** The one vault meta row. Not matched by any allowed move prefix and denied explicitly. */
    const val META_KEY = "consent_later_v1"

    /** Bound on the stored tokens (oldest dropped first). */
    const val MAX_TOKENS = 128

    private const val TOKEN_BYTES = 18
    private const val TOKEN_CHARS = 24   // base64url of 18 bytes, no padding
    private const val DOMAIN = "run-consent-later|"

    /** The token of a group invitation card ([GroupInvite.inviteKey]). */
    fun inviteToken(inviteKey: String): String = token("g|$inviteKey")

    /** The token of an introduction offer ([ReferralOffer.introId]). */
    fun offerToken(introId: String): String = token("r|$introId")

    private fun token(material: String): String =
        encodeBase64Url(sha256((DOMAIN + material).encodeToByteArray()).copyOfRange(0, TOKEN_BYTES))

    internal fun isToken(s: String): Boolean =
        s.length == TOKEN_CHARS && s.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }

    /** The row's value for [tokens]: well-formed tokens only, de-duplicated, the newest [MAX_TOKENS]. */
    internal fun encode(tokens: Collection<String>): String =
        tokens.filter { isToken(it) }.distinct().takeLast(MAX_TOKENS).joinToString(",")

    /** The tokens in a stored value; malformed entries are skipped, null / blank is empty. */
    fun decode(raw: String?): Set<String> {
        if (raw.isNullOrBlank()) return emptySet()
        return raw.split(',').map { it.trim() }.filter { isToken(it) }.distinct()
            .takeLast(MAX_TOKENS).toCollection(LinkedHashSet())
    }

    /**
     * The tokens of every item the vault still holds as pending, from a meta key list: each
     * received group invite record (`grp_v2i:<groupId>:<inviterContactId>`, invite key
     * `groupId|inviterContactId`) and each stored introduction offer (`ref_o:<introId>`).
     * A decline tombstone shares the invite's key and so keeps its token until it lapses; such
     * an invitation is never presented again anyway.
     */
    fun liveTokens(metaKeys: List<String>): Set<String> {
        val out = HashSet<String>()
        for (k in metaKeys) {
            when {
                k.startsWith(GroupV2MetaKeys.INVITE_PREFIX) -> {
                    val parts = k.removePrefix(GroupV2MetaKeys.INVITE_PREFIX).split(':')
                    if (parts.size == 2 && parts[0].isNotEmpty() && parts[1].isNotEmpty()) {
                        out.add(inviteToken(parts[0] + "|" + parts[1]))
                    }
                }
                k.startsWith(ReferralMetaKeys.OFFER_PREFIX) -> {
                    val id = k.removePrefix(ReferralMetaKeys.OFFER_PREFIX)
                    if (id.isNotEmpty()) out.add(offerToken(id))
                }
            }
        }
        return out
    }

    /** [stored] restricted to [live], order kept. */
    fun prune(stored: Set<String>, live: Set<String>): Set<String> =
        stored.filterTo(LinkedHashSet()) { it in live }

    /** The pending invite keys among [pendingInviteKeys] the user deferred (token in [tokens]). */
    fun invitesDeferredAmong(pendingInviteKeys: List<String>, tokens: Set<String>): List<String> =
        if (tokens.isEmpty()) emptyList() else pendingInviteKeys.filter { inviteToken(it) in tokens }

    /** The pending introIds among [pendingIntroIds] the user deferred (token in [tokens]). */
    fun offersDeferredAmong(pendingIntroIds: List<String>, tokens: Set<String>): List<String> =
        if (tokens.isEmpty()) emptyList() else pendingIntroIds.filter { offerToken(it) in tokens }

    /** [tokens] plus the token of each of [inviteKeys] (newest last). */
    fun addInvites(tokens: Set<String>, inviteKeys: List<String>): Set<String> =
        LinkedHashSet(tokens).apply { inviteKeys.forEach { k -> inviteToken(k).let { remove(it); add(it) } } }

    /** [tokens] plus the token of each of [introIds] (newest last). */
    fun addOffers(tokens: Set<String>, introIds: List<String>): Set<String> =
        LinkedHashSet(tokens).apply { introIds.forEach { k -> offerToken(k).let { remove(it); add(it) } } }

    /** [tokens] without the token of each of [inviteKeys]. */
    fun removeInvites(tokens: Set<String>, inviteKeys: List<String>): Set<String> {
        if (inviteKeys.isEmpty()) return tokens
        val drop = inviteKeys.mapTo(HashSet()) { inviteToken(it) }
        return tokens.filterTo(LinkedHashSet()) { it !in drop }
    }

    /** [tokens] without the token of each of [introIds]. */
    fun removeOffers(tokens: Set<String>, introIds: List<String>): Set<String> {
        if (introIds.isEmpty()) return tokens
        val drop = introIds.mapTo(HashSet()) { offerToken(it) }
        return tokens.filterTo(LinkedHashSet()) { it !in drop }
    }

    /**
     * Reads the row and prunes it against the records the vault holds now ([liveTokens]),
     * writing the pruned row back when anything went. Never throws: an absent or unreadable row
     * is empty (every pending item presents once, as before this row existed); an unreadable
     * key list returns the row unpruned.
     */
    fun load(vault: VaultDatabase): Set<String> {
        val raw = try { vault.getMeta(META_KEY) } catch (_: Throwable) { null } ?: return emptySet()
        val stored = decode(raw)
        val keys = vault.metaKeysOrNull() ?: return stored
        val pruned = prune(stored, liveTokens(keys))
        if (pruned.size != stored.size || encode(stored) != raw) save(vault, pruned)
        return pruned
    }

    /** Writes [tokens] (an empty set deletes the row). Never throws; false when it did not land. */
    fun save(vault: VaultDatabase, tokens: Set<String>): Boolean = try {
        if (tokens.isEmpty()) vault.deleteMeta(META_KEY) else vault.putMeta(META_KEY, encode(tokens))
        true
    } catch (e: Throwable) {
        platformLogWarn("DeferredConsents", "not persisted: ${e::class.simpleName}")
        false
    }
}

/**
 * What the contact list says once an introduction fan-out (one tap on Introduce, one
 * `ReferralManager.startReferral` per chosen contact) has returned. Pure; both platforms.
 */
enum class IntroductionSendOutcome {
    /** No introduction started at all: no line (the "not connected" alert covers it). */
    NONE_STARTED,
    /** Every started introduction has both offers recorded as delivered. */
    SENT,
    /** At least one offer is still owed (sent at a later sweep / the next unlock). */
    SENT_PARTLY;

    companion object {
        /**
         * [started]: introductions that started (a non-null introId); [delivered]: how many of
         * those have both offers recorded as delivered (`ReferralManager.offersDelivered`).
         */
        fun of(started: Int, delivered: Int): IntroductionSendOutcome = when {
            started <= 0 -> NONE_STARTED
            delivered >= started -> SENT
            else -> SENT_PARTLY
        }
    }
}
