package com.vg.run

// ---------------------------------------------------------------------------
// Headings in the contact list (docs/plan-contact-list-headings-2026-12-06.md).
//
// The user may put contacts and chat groups under HEADINGS that fold out and in.
// Everything about it is ONE vault `_meta` singleton, [ListHeadings.META_KEY]
// (`list_headings_v1`), a small versioned JSON document:
//
//   {"v":1,"h":[{"id":"<random>","n":"Asgard","f":0,"m":["<contactId|groupId>",…]},…]}
//
// One key written in one step: no per-contact keys, so no coupling between writes.
// Nothing here is ever sent anywhere (no relay request reads it; pinned by
// ListHeadingsRelayIsolationSourceTest), heading names are DRAWN from
// [ContactAliasGenerator.PLACES], never typed, and no log line carries a heading
// name, a member id or a per-heading count.
//
// The rule every function here keeps: a contact or group can NEVER be hidden by
// this code. [ListHeadingsState.layout] places every id the platform lists exactly
// once — under its heading, or loose — whatever the document says; a document that
// cannot be read is "no headings".
//
// Coupled paths (both platforms, one shared helper):
//  - a contact / group DELETE takes its id out of the document in the SAME
//    transaction as the delete (`DatabaseManager` / `IosVaultDatabase`
//    `deleteContact` + `deleteGroup` call [ListHeadings.purgeActionFor] under
//    [ListHeadings.withDocumentLock]);
//  - "Pair again" carries the old contact's place to the new one
//    ([PairAgain.retire] → [ListHeadings.replaceMember], before the old one's delete);
//  - a device move carries the document (`MoveMetaPolicy.allowedPrefixes`).
// ---------------------------------------------------------------------------

/** One heading: a random [headingId] (not the name), its drawn [name], whether it is folded in, and who is under it. */
class ListHeading internal constructor(
    /** Random (not the name); the platforms build `list_heading_<headingId>` accessibility ids from it. */
    val headingId: String,
    val name: String,
    val folded: Boolean,
    /** Contact ids and chat-group ids, in the order they were put here (the list shows them in ITS order). */
    val memberIds: List<String>,
)

/** One heading as the list shows it: [memberIds] are the listed ids under it, in the order the platform passed. */
class ListLayoutSection internal constructor(
    val heading: ListHeading,
    val memberIds: List<String>,
) {
    val headingId: String get() = heading.headingId
    val name: String get() = heading.name
    val folded: Boolean get() = heading.folded
}

/**
 * The list's arrangement: the headings in their order, each with its listed members, then
 * the [looseIds] (under no heading). Together they hold every distinct id the platform
 * passed, each exactly once.
 */
class ListLayout internal constructor(
    val sections: List<ListLayoutSection>,
    val looseIds: List<String>,
)

/**
 * The headings as one immutable value, with the PURE operations (no vault, unit-testable).
 * Every `with…` answers the new state, the SAME instance when nothing changes, or null
 * when the operation is not possible (unknown heading, malformed id, a bound reached, no
 * free name, no member).
 *
 * A heading with no members does not exist (owner decision 2026-12-06): the constructor
 * drops every empty heading, so every operation, the decode and the delete purge all
 * remove a heading the moment its last member leaves, in the same write.
 */
class ListHeadingsState internal constructor(headings: List<ListHeading>) {

    /** The stored headings in order, none of them empty. */
    val headings: List<ListHeading> = headings.filter { it.memberIds.isNotEmpty() }

    val isEmpty: Boolean get() = headings.isEmpty()

    /** The heading with [headingId], or null. */
    fun heading(headingId: String): ListHeading? = headings.firstOrNull { it.headingId == headingId }

    /** The id of the heading [memberId] is under, or null when it is under none. */
    fun headingOf(memberId: String): String? = headings.firstOrNull { memberId in it.memberIds }?.headingId

    /** The names in use (a new name is drawn among the others). */
    fun takenNames(): List<String> = headings.map { it.name }

    /** True when another heading can be made (a free name and room under the bound). */
    fun canMakeHeading(): Boolean =
        headings.size < ListHeadings.MAX_HEADINGS &&
            ContactAliasGenerator.PLACES.any { it !in takenNames() }

    private fun memberTotal(): Int = headings.sumOf { it.memberIds.size }

    /**
     * A new heading at the end, folded out, with a drawn free place name, with [memberId]
     * moved under it in the same step. A heading is only ever made WITH a member: a null
     * or malformed [memberId] answers null. The heading it leaves goes if it is now empty.
     */
    fun withNewHeading(memberId: String?): ListHeadingsState? {
        if (memberId == null || !ListHeadings.isValidId(memberId)) return null
        if (headings.size >= ListHeadings.MAX_HEADINGS) return null
        val name = ContactAliasGenerator.generatePlace(takenNames()) ?: return null
        val id = newHeadingId() ?: return null
        if (headingOf(memberId) == null && memberTotal() >= ListHeadings.MAX_MEMBERS_TOTAL) return null
        val base = headings.map { h ->
            if (memberId in h.memberIds) h.copyWith(memberIds = h.memberIds - memberId) else h
        }
        return ListHeadingsState(base + ListHeading(id, name, false, listOf(memberId)))
    }

    /** Another free place name for [headingId]. */
    fun withNewName(headingId: String): ListHeadingsState? {
        val target = heading(headingId) ?: return null
        val name = ContactAliasGenerator.generatePlace(takenNames()) ?: return null
        return replaceHeading(target.copyWith(name = name))
    }

    /** [memberId] under [headingId], or under no heading when [headingId] is null. The heading it leaves goes if it is now empty. */
    fun withMemberMoved(memberId: String, headingId: String?): ListHeadingsState? {
        if (!ListHeadings.isValidId(memberId)) return null
        val from = headingOf(memberId)
        if (headingId == null) {
            if (from == null) return this
            return ListHeadingsState(headings.map { if (it.headingId == from) it.copyWith(memberIds = it.memberIds - memberId) else it })
        }
        val target = heading(headingId) ?: return null
        if (from == headingId) return this
        if (target.memberIds.size >= ListHeadings.MAX_MEMBERS_PER_HEADING) return null
        if (from == null && memberTotal() >= ListHeadings.MAX_MEMBERS_TOTAL) return null
        return ListHeadingsState(headings.map {
            when (it.headingId) {
                headingId -> it.copyWith(memberIds = it.memberIds + memberId)
                from -> it.copyWith(memberIds = it.memberIds - memberId)
                else -> it
            }
        })
    }

    /** [headingId] one step up; the first heading stays where it is. */
    fun withHeadingMovedUp(headingId: String): ListHeadingsState? = moveHeading(headingId, -1)

    /** [headingId] one step down; the last heading stays where it is. */
    fun withHeadingMovedDown(headingId: String): ListHeadingsState? = moveHeading(headingId, +1)

    private fun moveHeading(headingId: String, step: Int): ListHeadingsState? {
        val i = headings.indexOfFirst { it.headingId == headingId }
        if (i < 0) return null
        val j = i + step
        if (j !in headings.indices) return this
        val list = headings.toMutableList()
        list[i] = headings[j]
        list[j] = headings[i]
        return ListHeadingsState(list)
    }

    /** The heading goes; its members become loose. Nothing else is deleted. */
    fun withoutHeading(headingId: String): ListHeadingsState? {
        if (heading(headingId) == null) return null
        return ListHeadingsState(headings.filter { it.headingId != headingId })
    }

    /** [headingId] folded in ([folded] true) or out. */
    fun withFolded(headingId: String, folded: Boolean): ListHeadingsState? {
        val target = heading(headingId) ?: return null
        if (target.folded == folded) return this
        return replaceHeading(target.copyWith(folded = folded))
    }

    /** [memberId] leaves its heading (delete of a contact or chat group); an emptied heading goes. */
    fun withoutMember(memberId: String): ListHeadingsState? = withMemberMoved(memberId, null)

    /**
     * [newId] takes [oldId]'s place, at the same position under the same heading ("Pair
     * again"); [newId] leaves any heading it was under. When [oldId] is under no heading,
     * nothing changes.
     */
    fun withMemberReplaced(oldId: String, newId: String): ListHeadingsState? {
        if (!ListHeadings.isValidId(oldId) || !ListHeadings.isValidId(newId)) return null
        if (oldId == newId) return this
        val at = headingOf(oldId) ?: return this
        return ListHeadingsState(headings.map { h ->
            when {
                h.headingId == at -> h.copyWith(memberIds = h.memberIds.filter { it != newId }.map { if (it == oldId) newId else it })
                newId in h.memberIds -> h.copyWith(memberIds = h.memberIds - newId)
                else -> h
            }
        })
    }

    /**
     * Arranges the platform's list. [idsInListOrder] is every listed contact and chat group id,
     * already sorted the way the list shows them (chat groups, then contacts, alphabetical).
     * Answers the headings in order that have at least one LISTED member, each with its listed
     * members IN THE INPUT ORDER, and the ids under no heading in the input order. An id the
     * document names but the list does not have is not shown, and a heading none of whose
     * members is listed is not shown either (it has no rows). An id the list has but no heading
     * names is loose. Every distinct input id appears exactly once (a repeated input id only at
     * its first position).
     *
     * Such a not-shown heading still counts in [headings], [takenNames] and [canMakeHeading]
     * (they describe the stored document): it goes when its last member is deleted.
     */
    fun layout(idsInListOrder: List<String>): ListLayout {
        val headingOfId = HashMap<String, Int>()
        headings.forEachIndexed { index, h ->
            for (m in h.memberIds) if (m !in headingOfId) headingOfId[m] = index
        }
        val perHeading = List(headings.size) { mutableListOf<String>() }
        val loose = mutableListOf<String>()
        val seen = HashSet<String>()
        for (id in idsInListOrder) {
            if (!seen.add(id)) continue
            val index = headingOfId[id]
            if (index == null) loose.add(id) else perHeading[index].add(id)
        }
        val sections = headings.mapIndexedNotNull { i, h -> if (perHeading[i].isEmpty()) null else ListLayoutSection(h, perHeading[i]) }
        return ListLayout(sections, loose)
    }

    private fun replaceHeading(updated: ListHeading): ListHeadingsState =
        ListHeadingsState(headings.map { if (it.headingId == updated.headingId) updated else it })

    private fun newHeadingId(): String? {
        repeat(8) {
            val id = encodeBase64Url(generateSecureRandom(ListHeadings.HEADING_ID_BYTES))
            if (headings.none { it.headingId == id }) return id
        }
        return null
    }

    companion object {
        /** No headings: the flat list as it was before this feature. */
        val EMPTY: ListHeadingsState = ListHeadingsState(emptyList())
    }
}

private fun ListHeading.copyWith(
    name: String = this.name,
    folded: Boolean = this.folded,
    memberIds: List<String> = this.memberIds,
): ListHeading = ListHeading(headingId, name, folded, memberIds)

/** What a contact / group delete does to the headings document (inside its transaction). */
internal sealed class ListHeadingsPurge {
    /** Nothing to do: no document, the id is not in it, or the document could not be read. */
    object Keep : ListHeadingsPurge()
    /** The document is damaged (shows nothing) and names the deleted id: it goes whole. */
    object DeleteDocument : ListHeadingsPurge()
    /** The document without the deleted id. */
    class Rewrite(val value: String) : ListHeadingsPurge()
}

/**
 * The vault side of the headings: the codec, the one process-wide lock, and one
 * read-modify-write entry per operation. Nothing here throws. A write that does not land
 * answers null and the caller keeps showing what it showed before (re-read with [read]).
 * Called from Kotlin (Android) and Swift (`ListHeadings.shared`).
 */
object ListHeadings {
    /** The vault `_meta` singleton. Travels with a device move; erased by a wipe. */
    const val META_KEY = "list_headings_v1"
    const val FORMAT_VERSION = 1

    /** At most one heading per place name. */
    val MAX_HEADINGS: Int get() = ContactAliasGenerator.PLACES.size
    const val MAX_MEMBERS_PER_HEADING = 1024
    const val MAX_MEMBERS_TOTAL = 2048
    /** Contact ids (UUID 36, referral 24) and group ids (Base64Url) are well under it. */
    const val MAX_ID_LENGTH = 64
    /** Far above the largest document the bounds allow; a longer value is damaged. */
    const val MAX_DOCUMENT_CHARS = 160_000
    internal const val HEADING_ID_BYTES = 12
    private const val MIN_NAME_LENGTH = 2
    private const val MAX_NAME_LENGTH = 14
    private const val LOG_TAG = "ListHeadings"

    private val lock = SyncLock()

    /** No headings. */
    fun empty(): ListHeadingsState = ListHeadingsState.EMPTY

    /**
     * The headings in [vault]. Anything that cannot be read — a read error, an unknown
     * version, a value over a bound or of the wrong shape — is "no headings" (every contact
     * loose); a damaged value is left alone until the next successful write replaces it.
     */
    fun read(vault: VaultDatabase): ListHeadingsState {
        val raw = try {
            vault.getMeta(META_KEY)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "read failed — shown without headings: ${e::class.simpleName}")
            return ListHeadingsState.EMPTY
        } ?: return ListHeadingsState.EMPTY
        return decode(raw) ?: run {
            platformLogWarn(LOG_TAG, "document unreadable — shown without headings")
            ListHeadingsState.EMPTY
        }
    }

    /** [read] then [ListHeadingsState.layout]. */
    fun layout(vault: VaultDatabase, idsInListOrder: List<String>): ListLayout = read(vault).layout(idsInListOrder)

    /**
     * Makes a heading (a drawn free place name) with [memberId] under it. [memberId] must be a
     * contact or chat group in [vault]; null answers null (a heading is never made empty).
     */
    fun newHeading(vault: VaultDatabase, memberId: String?): ListHeadingsState? =
        mutate(vault, addedId = memberId) { it.withNewHeading(memberId) }

    /** Draws another free place name for [headingId]. */
    fun newName(vault: VaultDatabase, headingId: String): ListHeadingsState? =
        mutate(vault) { it.withNewName(headingId) }

    /** Moves [memberId] under [headingId], or under no heading when [headingId] is null. */
    fun moveMember(vault: VaultDatabase, memberId: String, headingId: String?): ListHeadingsState? =
        mutate(vault, addedId = memberId) { it.withMemberMoved(memberId, headingId) }

    fun moveHeadingUp(vault: VaultDatabase, headingId: String): ListHeadingsState? =
        mutate(vault) { it.withHeadingMovedUp(headingId) }

    fun moveHeadingDown(vault: VaultDatabase, headingId: String): ListHeadingsState? =
        mutate(vault) { it.withHeadingMovedDown(headingId) }

    /** Removes [headingId]; its members become loose, nothing else is deleted. */
    fun removeHeading(vault: VaultDatabase, headingId: String): ListHeadingsState? =
        mutate(vault) { it.withoutHeading(headingId) }

    fun setFolded(vault: VaultDatabase, headingId: String, folded: Boolean): ListHeadingsState? =
        mutate(vault) { it.withFolded(headingId, folded) }

    /** Takes [memberId] out of its heading. */
    fun dropMember(vault: VaultDatabase, memberId: String): ListHeadingsState? =
        mutate(vault) { it.withoutMember(memberId) }

    /** [newId] takes [oldId]'s place ("Pair again"); refused unless [newId] is a contact in [vault]. */
    fun replaceMember(vault: VaultDatabase, oldId: String, newId: String): ListHeadingsState? =
        mutate(vault, addedId = newId) { it.withMemberReplaced(oldId, newId) }

    /**
     * One read-modify-write under the process-wide lock, so two edits cannot lose each other.
     * A read that failed is never taken for "no document" (that write would replace the
     * user's headings): on iOS a failed read answers null, so an absent value is confirmed
     * by the key scan first. A damaged v1 value is replaced by the write; a document of
     * ANOTHER version ([isOtherVersion]: a move from a newer app, a downgrade) is never
     * written over — every edit answers null until a build that reads it runs.
     *
     * [addedId]: the contact / group id the operation may put UNDER a heading. When the
     * result has it under one, it must be a contact or a chat group in [vault] RIGHT NOW,
     * checked here under the lock ([isInVaultNow]); otherwise nothing is written (null). A
     * delete takes the id out under the same lock, so an edit that started before the
     * delete (a "Move to…" card left open) cannot write a deleted id back.
     */
    private fun mutate(
        vault: VaultDatabase,
        addedId: String? = null,
        op: (ListHeadingsState) -> ListHeadingsState?,
    ): ListHeadingsState? =
        try {
            lock.withLock {
                val raw = vault.getMeta(META_KEY)
                val current = when {
                    raw != null && isOtherVersion(raw) -> {
                        platformLogWarn(LOG_TAG, "document of another version — nothing written")
                        null
                    }
                    raw != null -> decode(raw) ?: ListHeadingsState.EMPTY
                    else -> {
                        val keys = vault.metaKeysOrNull()
                        if (keys == null || META_KEY in keys) {
                            platformLogWarn(LOG_TAG, "read before write failed — nothing written")
                            null
                        } else ListHeadingsState.EMPTY
                    }
                }
                val next = current?.let(op)
                when {
                    current == null || next == null -> null
                    next === current -> current
                    addedId != null && next.headingOf(addedId) != null && !isInVaultNow(vault, addedId) -> {
                        platformLogWarn(LOG_TAG, "not a contact or group in the vault — nothing written")
                        null
                    }
                    else -> {
                        vault.putMeta(META_KEY, encode(next))
                        next
                    }
                }
            }
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "write failed — nothing changed: ${e::class.simpleName}")
            null
        }

    /**
     * True when [id] is a contact or a chat group (old-style or relay group: both lists build
     * their rows from these two tables) in [vault] now. A contact record's secret is wiped at
     * once. A failed or null lookup is false: the edit is refused, never guessed.
     */
    private fun isInVaultNow(vault: VaultDatabase, id: String): Boolean = try {
        val contact = vault.getContact(id)
        if (contact != null) {
            contact.sharedSecret.secureWipe()
            true
        } else {
            vault.getGroup(id) != null
        }
    } catch (_: Exception) {
        false
    }

    /**
     * True when [raw] clearly is a document of another format version: it opens with
     * `{"v":<digits>` (whitespace allowed) and the number is not [FORMAT_VERSION]. A cheap
     * prefix test that does not depend on the rest of the shape or on the parser.
     */
    internal fun isOtherVersion(raw: String): Boolean {
        var i = 0
        fun skipWs() { while (i < raw.length && raw[i].isWhitespace()) i++ }
        fun expect(c: Char): Boolean { skipWs(); return if (i < raw.length && raw[i] == c) { i++; true } else false }
        if (!expect('{') || !expect('"') || !raw.startsWith("v\"", i)) return false
        i += 2
        if (!expect(':')) return false
        skipWs()
        val start = i
        while (i < raw.length && raw[i] in '0'..'9' && i - start < 19) i++
        if (i == start) return false
        val digits = raw.substring(start, i).trimStart('0')
        return digits != FORMAT_VERSION.toString()
    }

    /**
     * The lock every writer of [META_KEY] holds. Both actuals' `deleteContact` /
     * `deleteGroup` take it BEFORE their transaction (order: this lock → the vault's
     * transaction, never the other way round), so an edit cannot write back an id the
     * delete just took out.
     */
    internal fun <T> withDocumentLock(block: () -> T): T = lock.withLock(block)

    /**
     * For `deleteContact` / `deleteGroup` of both actuals, INSIDE their transaction:
     * what to do with the document [raw] when [memberId] is deleted. A document this build
     * cannot read — damaged, or of another version — that names the id goes WHOLE (privacy
     * first: it showed nothing here, and a deleted id must not survive in it). Never throws.
     */
    internal fun purgeActionIn(vault: VaultDatabase, memberId: String): ListHeadingsPurge {
        // A read error never blocks the delete: the id then stays in a document that no list
        // shows it from (the list only ever shows ids it has).
        val raw = try {
            vault.getMeta(META_KEY)
        } catch (e: Exception) {
            platformLogWarn(LOG_TAG, "read during delete failed — left as is: ${e::class.simpleName}")
            return ListHeadingsPurge.Keep
        }
        return purgeActionFor(raw, memberId)
    }

    /**
     * [purgeActionIn] over an already-read value. Taking out a heading's last member removes the
     * heading in the same rewrite; when no heading is left the rewrite is the empty document
     * `{"v":1,"h":[]}` (how "no headings" is stored after any write, e.g. removing the last one).
     */
    internal fun purgeActionFor(raw: String?, memberId: String): ListHeadingsPurge {
        if (raw == null || memberId.isEmpty()) return ListHeadingsPurge.Keep
        val state = decode(raw)
            ?: return if (raw.contains("\"" + memberId + "\"")) ListHeadingsPurge.DeleteDocument else ListHeadingsPurge.Keep
        val next = state.withoutMember(memberId)
        if (next == null || next === state) return ListHeadingsPurge.Keep
        return ListHeadingsPurge.Rewrite(encode(next))
    }

    /** A contact or group id the document may hold: 1–64 of `A-Z a-z 0-9 - _`. */
    internal fun isValidId(id: String): Boolean =
        id.length in 1..MAX_ID_LENGTH && id.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }

    private fun isValidName(name: String): Boolean =
        name.length in MIN_NAME_LENGTH..MAX_NAME_LENGTH && name.all { it in 'A'..'Z' || it in 'a'..'z' }

    // --- codec -------------------------------------------------------------------------

    /** The document for [state]. Every string in it passed [isValidId] / [isValidName], so nothing needs escaping. */
    internal fun encode(state: ListHeadingsState): String {
        val sb = StringBuilder()
        sb.append("{\"v\":").append(FORMAT_VERSION).append(",\"h\":[")
        state.headings.forEachIndexed { i, h ->
            if (i > 0) sb.append(',')
            sb.append("{\"id\":\"").append(h.headingId).append("\",\"n\":\"").append(h.name)
                .append("\",\"f\":").append(if (h.folded) 1 else 0).append(",\"m\":[")
            h.memberIds.forEachIndexed { j, m ->
                if (j > 0) sb.append(',')
                sb.append('"').append(m).append('"')
            }
            sb.append("]}")
        }
        sb.append("]}")
        return sb.toString()
    }

    /**
     * The state in [raw], or null when it is damaged: not this exact shape, an unknown
     * version, over a bound. Lenient only where it is safe: a malformed heading id/name
     * or a repeated heading id drops THAT heading (its members become loose), a malformed
     * member id is skipped, and an id under two headings stays under the first.
     */
    internal fun decode(raw: String): ListHeadingsState? {
        if (raw.length > MAX_DOCUMENT_CHARS) return null
        val parsed: Any = try {
            StrictJson(raw).parseDocument()
        } catch (_: Exception) {
            return null
        }
        val root = parsed as? Map<*, *> ?: return null
        if (root.keys != setOf("v", "h")) return null
        if (root["v"] != FORMAT_VERSION.toLong()) return null
        val list = root["h"] as? List<*> ?: return null
        if (list.size > MAX_HEADINGS) return null
        val headings = mutableListOf<ListHeading>()
        val headingIds = HashSet<String>()
        val placed = HashSet<String>()
        var total = 0
        for (item in list) {
            val obj = item as? Map<*, *> ?: return null
            if (obj.keys != setOf("id", "n", "f", "m")) return null
            val id = obj["id"] as? String ?: return null
            val name = obj["n"] as? String ?: return null
            val folded = when (obj["f"]) { 0L -> false; 1L -> true; else -> return null }
            val members = obj["m"] as? List<*> ?: return null
            if (members.size > MAX_MEMBERS_PER_HEADING) return null
            total += members.size
            if (total > MAX_MEMBERS_TOTAL) return null
            val ids = ArrayList<String>(members.size)
            for (m in members) {
                val mid = m as? String ?: return null
                if (isValidId(mid) && placed.add(mid)) ids.add(mid)
            }
            if (!isValidId(id) || !isValidName(name) || !headingIds.add(id)) {
                // This heading is dropped; its members become loose (nobody is hidden).
                placed.removeAll(ids.toSet())
                continue
            }
            headings.add(ListHeading(id, name, folded, ids))
        }
        return ListHeadingsState(headings)
    }
}

/**
 * A strict parser for the headings document only: objects, arrays, strings WITHOUT
 * escapes or control characters, and non-negative integers of at most 9 digits;
 * nesting at most 4 deep (the document needs 3), no duplicate keys, nothing after the
 * value. Anything else throws (the caller answers "damaged"). The input length is
 * bounded by the caller, so every allocation is too.
 */
private class StrictJson(private val s: String) {
    private var i = 0

    fun parseDocument(): Any {
        val v = value(0)
        ws()
        if (i != s.length) fail()
        return v
    }

    private fun fail(): Nothing = throw IllegalArgumentException("headings document malformed")

    private fun ws() {
        while (i < s.length && (s[i] == ' ' || s[i] == '\n' || s[i] == '\r' || s[i] == '\t')) i++
    }

    private fun value(depth: Int): Any {
        if (depth > 4) fail()
        ws()
        if (i >= s.length) fail()
        return when (s[i]) {
            '{' -> obj(depth)
            '[' -> arr(depth)
            '"' -> str()
            in '0'..'9' -> num()
            else -> fail()
        }
    }

    private fun obj(depth: Int): Map<String, Any> {
        i++ // {
        val out = LinkedHashMap<String, Any>()
        ws()
        if (i < s.length && s[i] == '}') { i++; return out }
        while (true) {
            ws()
            if (i >= s.length || s[i] != '"') fail()
            val k = str()
            ws()
            if (i >= s.length || s[i] != ':') fail()
            i++
            if (k in out) fail()
            out[k] = value(depth + 1)
            ws()
            if (i >= s.length) fail()
            when (s[i]) {
                ',' -> i++
                '}' -> { i++; return out }
                else -> fail()
            }
        }
    }

    private fun arr(depth: Int): List<Any> {
        i++ // [
        val out = ArrayList<Any>()
        ws()
        if (i < s.length && s[i] == ']') { i++; return out }
        while (true) {
            out.add(value(depth + 1))
            ws()
            if (i >= s.length) fail()
            when (s[i]) {
                ',' -> i++
                ']' -> { i++; return out }
                else -> fail()
            }
        }
    }

    private fun str(): String {
        i++ // opening quote
        val start = i
        while (i < s.length) {
            val c = s[i]
            if (c == '"') { val v = s.substring(start, i); i++; return v }
            if (c == '\\' || c.code < 0x20) fail()
            i++
        }
        fail()
    }

    private fun num(): Long {
        val start = i
        while (i < s.length && s[i] in '0'..'9') i++
        val len = i - start
        if (len > 9 || (len > 1 && s[start] == '0')) fail()
        if (i < s.length && (s[i] == '.' || s[i] == 'e' || s[i] == 'E')) fail()
        return s.substring(start, i).toLong()
    }
}
