package com.vg.run

/**
 * What 3.0 still has to know about the data of the removed group kinds, and nothing else:
 * the key names of 2.0's fan-out groups (pairwise group code) an upgraded or imported vault
 * may still hold, and the format bytes that tell a relay-group record or invite of an older
 * format (below 8) from a format-8 one, so [V3FirstUnlock], the shared purge lists and the
 * device-move filter can delete them. No code in 3.0 writes any of the fan-out keys, and
 * no code reads an older relay-group record beyond its format byte.
 *
 * Every id in these keys is a groupId (Base64Url) or a contactId (UUID / 24-char
 * referral form); neither contains `:` or `/`, which is what makes the delimiters below
 * unambiguous boundaries.
 */
internal object V3OldData {
    /** `grp_pinv:<groupId>:<inviterContactId>`: a fan-out group invite parked for consent. */
    const val PARKED_INVITE_PREFIX = "grp_pinv:"

    /** `grp-unread/<contactId>`: the persisted unread attribution of the per-contact group inbox. */
    const val UNREAD_MARKER_PREFIX = "grp-unread/"
    fun unreadMarkerKey(contactId: String) = UNREAD_MARKER_PREFIX + contactId

    /** `grp-ann/<contactId>`: the throttle of the per-contact group-inbox backfill. */
    const val GROUP_INBOX_BACKFILL_PREFIX = "grp-ann/"
    fun groupInboxBackfillKey(contactId: String) = GROUP_INBOX_BACKFILL_PREFIX + contactId

    /** The per-offer decline list of fan-out group invites (hashed tokens, one singleton). */
    const val DECLINED_INVITES_KEY = "grp_declined"

    /**
     * The format byte of a stored relay-group record (`grp_v2s:`), read without decoding anything
     * after it: [GroupV2Store.STATE_FMT_V8] for a format-8 group whether or not the rest decodes;
     * 4 to 7 for 2.0's formats. Null when the value is not base64 or does not start with the record
     * magic (nothing tells its format).
     */
    fun stateFormatOf(value: String): Int? = formatAfterMagic(value, GroupV2Store.MAGIC_STATE)

    /** True when [format] (of [stateFormatOf]) is an older relay-group record format. */
    fun isOldStateFormat(format: Int): Boolean = format < GroupV2Store.STATE_FMT_V8

    /**
     * True when [value] under a `grp_v2i:` key is a parked invite of an older format (2.0's
     * format 1). A format-8 invite, a decline tombstone or a value whose format cannot be told is not.
     */
    fun isOldInviteValue(value: String): Boolean {
        if (formatAfterMagic(value, GroupV2Store.MAGIC_DECLINED) != null) return false
        val format = formatAfterMagic(value, GroupV2Store.MAGIC_INVITE) ?: return false
        return format != GroupV2Store.INVITE_FMT
    }

    /** The first and last record formats 2.0 wrote and read (formats below 4 were never read by 2.0). */
    private const val OLD_FMT_MIN = 4
    private const val OLD_FMT_MAX = 7

    /**
     * The delivery inboxes THIS phone owns in a relay-group record of 2.0 (formats 4 to 7):
     * the member inbox and the heal inbox ([OldOwnInboxes]), each as (inbox id, read
     * capability) when the record holds both halves. The admin capability, the member key and everything else is
     * skipped, never returned.
     *
     * Null when the value does not decode with 2.0's layout (the layout of 2.0.17's
     * `GroupV2Store.encodeState`, every count and length bounded as 2.0's decoder bounded
     * it, no trailing byte): a format byte outside 4 to 7, another group id, a truncated or
     * overlong field. The shape of the id and the capability is NOT checked here: the caller
     * decides with [isValidInboxId] / [isValidCapability]. Never throws.
     */
    fun oldStateOwnInboxes(expectedGroupId: String, value: String): OldOwnInboxes? {
        val bytes = try { decodeBase64(value) } catch (_: Throwable) { return null }
        return try { oldStateOwnInboxesInner(expectedGroupId, bytes) } catch (_: Throwable) { null } finally { bytes.secureWipe() }
    }

    private fun oldStateOwnInboxesInner(expectedGroupId: String, bytes: ByteArray): OldOwnInboxes? {
        val r = GroupV2Wire.Reader(bytes)
        val magic = r.bytes(4) ?: return null
        if (!magic.contentEquals(O_MAGIC)) return null
        val fmt = r.u8()
        if (fmt !in OLD_FMT_MIN..OLD_FMT_MAX) return null
        if (r.str() != expectedGroupId) return null
        if (r.u8() !in 0..5) return null                      // status
        if (!r.slot()) return null                             // own slot
        if (!r.skip(2 * O_KEY)) return null                    // member key pair
        if (!r.skipStr()) return null                          // member capability
        val (ok1, inbox) = r.optStr(); if (!ok1) return null
        val (ok2, readCap) = r.optStr(); if (!ok2) return null
        if (!r.slot()) return null                             // admin slot
        if (!r.skip(O_KEY)) return null                        // pinned admin key
        repeat(3) { if (!r.skipOptStr()) return null }         // admin capability, its replacement, the kept one
        if (!r.skipStr()) return null                          // name
        r.u32() ?: return null                                 // roster version
        val members = r.u8(); if (members !in 0..O_MAX_MEMBERS) return null
        if (!r.skip(members * (1 + O_KEY))) return null
        val handoffs = r.u8(); if (handoffs !in 0..O_MAX_HANDOFFS) return null
        repeat(handoffs) {
            if (!r.skip(4 + (1 + O_KEY) + (1 + O_KEY))) return null
            val tags = r.u8(); if (tags !in 0 until O_MAX_MEMBERS) return null
            if (!r.skip(tags * (1 + O_TAG_BYTES))) return null
        }
        if (!r.skipOptStr()) return null                       // inviter
        if (!r.skip(16)) return null                           // created, last roster
        if (!r.skipOptStr()) return null                       // join token
        if (r.u8() !in 0..2) return null                       // join stage
        val invites = r.u8(); if (invites !in 0..O_MAX_INVITES) return null
        repeat(invites) {
            if (!r.skipStr() || !r.skipStr()) return null      // contact, join token
            if (!r.skip(2) || !r.optBytes(O_KEY) || !r.skip(16)) return null
        }
        when (r.u8()) {                                        // pending roster
            0 -> Unit
            1 -> {
                r.u32() ?: return null
                val slots = r.u8(); if (slots !in 1..O_MAX_MEMBERS) return null
                if (!r.skip(slots) || !r.skipBlob(O_MAX_ROSTER_BYTES) || !r.skip(1)) return null
            }
            else -> return null
        }
        val posts = r.u8(); if (posts !in 0..O_MAX_PENDING_POSTS) return null
        repeat(posts) { if (!r.skip(12) || !r.skipBlob(O_MAX_MESSAGE_BYTES)) return null }
        if (!r.skipList(O_MAX_LOST, O_KEY + 1)) return null    // lost
        val links = r.u8(); if (links !in 0..O_MAX_CONTACT_LINKS) return null
        repeat(links) { if (!r.skip(O_KEY) || !r.skipStr()) return null }
        var heal: Pair<String?, String?> = null to null
        when (r.u8()) {
            0 -> Unit
            1 -> {
                if (r.u8() !in 0..2) return null               // heal stage
                if (!r.skipStr() || !r.skipStr()) return null  // join token, member capability
                val (o1, hi) = r.optStr(); if (!o1) return null
                val (o2, hr) = r.optStr(); if (!o2) return null
                if (!r.skip(1)) return null                    // heal slot
                heal = hi to hr
            }
            else -> return null
        }
        if (!r.skip(1 + 1 + 8)) return null                    // not receiving, relay behind, last announce
        if (!r.skipList(O_MAX_REMOVALS, O_KEY)) return null
        if (!r.skip(1)) return null                            // undelivered
        if (!r.skipList(O_MAX_DEPARTED, O_KEY + 1)) return null
        if (!r.skipList(O_MAX_HEARD, O_KEY)) return null
        if (!r.skipList(O_MAX_FIRST_MEMBERS, O_KEY)) return null
        if (!r.skip(8 + 1 + 8 + 8)) return null                // tags due, ask due, last tags, last ask
        if (!r.skipList(O_MAX_INTROS_DUE, O_KEY)) return null
        if (!r.skip(1)) return null                            // ever joined
        if (fmt >= 5 && !r.skip(1)) return null                // tags owed
        if (fmt >= 6) {
            when (r.u8()) { 0 -> Unit; 1 -> if (!r.skip(2 * O_KEY + 8)) return null; else -> return null }  // pending key
            if (!r.skip(8)) return null                        // promoted at
            if (!r.skipList(O_MAX_RETIRED, 2 * O_KEY)) return null
            if (!r.skipList(O_MAX_KEY_LINKS, 2 * O_KEY + 1)) return null
            val reqs = r.u8(); if (reqs !in 0..O_MAX_KEY_REQS) return null
            repeat(reqs) {
                if (!r.skip(O_KEY) || !r.skipStr()) return null
                if (!r.skip(16) || !r.optBytes(O_KEY) || !r.skip(9)) return null
            }
            if (!r.skipList(O_MAX_KEY_ROSTER_AT, 8)) return null
        }
        if (fmt == 7) {
            if (!r.optBytes(O_WRAP_SECRET_BYTES) || !r.optBytes(O_WRAP_SECRET_BYTES)) return null
            if (!r.skipList(O_MAX_WRAP_SECRETS, O_KEY + O_WRAP_SECRET_BYTES)) return null
        }
        if (!r.skipBlob(O_MAX_CHAINS_BYTES)) return null
        if (r.remaining() != 0) return null
        val (hi, hr) = heal
        return OldOwnInboxes(
            member = if (inbox != null && readCap != null) inbox to readCap else null,
            heal = if (hi != null && hr != null) hi to hr else null,
        )
    }

    /** (inbox id, read capability) of the member inbox and of the heal inbox, each null when the record holds none. */
    class OldOwnInboxes(val member: Pair<String, String>?, val heal: Pair<String, String>?)

    // 2.0.17's bounds and sizes (GroupV2Store / GroupV2Wire at d9bb8978), FROZEN here on purpose:
    // 3.0's constants may change, 2.0's records never will, so this reader never follows them.
    private val O_MAGIC = "RG2G".encodeToByteArray()
    private const val O_KEY = 32
    private const val O_TAG_BYTES = 16
    private const val O_WRAP_SECRET_BYTES = 32
    private const val O_MAX_SLOT = 63
    private const val O_MAX_MEMBERS = 64
    private const val O_MAX_HANDOFFS = 8
    private const val O_MAX_ROSTER_BYTES = 49_152
    private const val O_MAX_MESSAGE_BYTES = 16_384
    private const val O_MAX_INVITES = 63
    private const val O_MAX_PENDING_POSTS = 8
    private const val O_MAX_LOST = 64
    private const val O_MAX_CONTACT_LINKS = 192
    private const val O_MAX_REMOVALS = 63
    private const val O_MAX_DEPARTED = 64
    private const val O_MAX_HEARD = 128
    private const val O_MAX_FIRST_MEMBERS = 64
    private const val O_MAX_INTROS_DUE = 63
    private const val O_MAX_RETIRED = 4
    private const val O_MAX_KEY_LINKS = 64
    private const val O_MAX_KEY_REQS = 64
    private const val O_MAX_KEY_ROSTER_AT = 8
    private const val O_MAX_WRAP_SECRETS = 192
    private const val O_MAX_STR = 1024
    private const val O_MAX_CHAINS_BYTES = 24 * 1024 * 1024

    private fun GroupV2Wire.Reader.slot(): Boolean = u8() in 0..O_MAX_SLOT
    private fun GroupV2Wire.Reader.skip(n: Int): Boolean {
        val b = bytes(n) ?: return false
        b.secureWipe()
        return true
    }
    /** A string field that is returned: length-bounded and valid UTF-8, as 2.0 read it. */
    private fun GroupV2Wire.Reader.str(): String? {
        val n = u16(); if (n < 0 || n > O_MAX_STR) return null
        val b = bytes(n) ?: return null
        return try { if (GroupV2Wire.isValidUtf8(b)) b.decodeToString() else null } finally { b.secureWipe() }
    }
    /**
     * A string field that is NOT returned (capabilities, join tokens, names, contact ids):
     * length-bounded and valid UTF-8, its bytes wiped, never turned into a String.
     */
    private fun GroupV2Wire.Reader.skipStr(): Boolean {
        val n = u16(); if (n < 0 || n > O_MAX_STR) return false
        val b = bytes(n) ?: return false
        return try { GroupV2Wire.isValidUtf8(b) } finally { b.secureWipe() }
    }
    private fun GroupV2Wire.Reader.optStr(): Pair<Boolean, String?> = when (u8()) {
        0 -> true to null
        1 -> str()?.let { true to it } ?: (false to null)
        else -> false to null
    }
    private fun GroupV2Wire.Reader.skipOptStr(): Boolean = when (u8()) { 0 -> true; 1 -> skipStr(); else -> false }
    /** A presence byte and, when 1, [n] bytes (skipped). */
    private fun GroupV2Wire.Reader.optBytes(n: Int): Boolean = when (u8()) { 0 -> true; 1 -> skip(n); else -> false }
    /** A u8 count (at most [max]) of fixed-size items of [itemBytes] each (skipped). */
    private fun GroupV2Wire.Reader.skipList(max: Int, itemBytes: Int): Boolean {
        val n = u8(); if (n < 0 || n > max) return false
        return skip(n * itemBytes)
    }
    /** A u32 length (at most [max]) and that many bytes (skipped). */
    private fun GroupV2Wire.Reader.skipBlob(max: Int): Boolean {
        val n = u32() ?: return false
        if (n < 0 || n > max) return false
        return skip(n.toInt())
    }

    private fun formatAfterMagic(value: String, magic: ByteArray): Int? {
        val bytes = try { decodeBase64(value) } catch (_: Throwable) { return null }
        return try {
            if (bytes.size <= magic.size) null
            else if (!magic.indices.all { bytes[it] == magic[it] }) null
            else bytes[magic.size].toInt() and 0xff
        } finally {
            bytes.secureWipe()
        }
    }
}

/**
 * True when [key] is a parked fan-out invite [VaultDatabase.deleteGroup] must purge for
 * [groupId]. The trailing `:` is load-bearing: a prefix-sharing sibling groupId ("AB"
 * vs "ABC") cannot straddle it.
 */
internal fun isGroupInviteResidueForGroup(key: String, groupId: String): Boolean =
    groupId.isNotEmpty() && key.startsWith(V3OldData.PARKED_INVITE_PREFIX + groupId + ":")

/**
 * True when [key] is a parked fan-out invite [VaultDatabase.deleteContact] must purge
 * for [contactId]: the final `:`-delimited segment of the key is the inviter's contactId.
 */
internal fun isGroupInviteResidueForContact(key: String, contactId: String): Boolean =
    contactId.isNotEmpty() && key.startsWith(V3OldData.PARKED_INVITE_PREFIX) &&
        key.endsWith(":" + contactId)
