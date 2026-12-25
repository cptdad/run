package com.vg.run

// ---------------------------------------------------------------------------
// GroupV2Wire — strict binary codecs for relay groups ("groups v2").
//
// Byte layouts are those of docs/relay-groups-wire.md section 3.1 (roster blob,
// roster body; the body is format 2 since contract revision 5, section 6.1: no
// nickname) and 3.2 (message blob; kinds 4 and 5 of section 6.3). Every decoder here:
//   * checks every length and range the contract states (plus the ascending /
//     no-duplicate slot rules), and rejects trailing bytes;
//   * never throws on hostile input: it returns null. A belt-and-braces
//     catch-all wraps each decoder so a bug in a bounds check still cannot turn
//     a relay-supplied blob into a crash;
//   * performs NO cryptography. Authentication lives in GroupV2Crypto.
//
// Pure commonMain, no platform surface; compiles into both the APK and the iOS
// framework.
// ---------------------------------------------------------------------------

internal object GroupV2Wire {
    /** Format byte of the message blob and its associated data (3.2). */
    const val FMT: Int = 1
    /**
     * Format byte of the roster HEADER of a "format 8" group (Rún 3.0, docs/build-spec-3.0.md
     * section 4 / 13.6 / 14.3), the only roster format written or read: every wrap is sealed under
     * the member's one-way chain ([GroupV3Chain]), label "RG3W". The header is in the body's and
     * every wrap's associated data; a roster with another header byte (2.0's format 1) is refused.
     */
    const val ROSTER_FMT_V3: Int = 8
    /**
     * Format byte of the roster BODY. 2 since contract revision 5 (6.1): a member entry is
     * `slot | pub`, no nickname. A body with format 1 (the nickname layout) is rejected.
     */
    const val BODY_FMT: Int = 2
    const val GROUP_ID_BYTES: Int = 24
    const val GROUP_ID_CHARS: Int = 32
    const val CAPABILITY_BYTES: Int = 32
    const val CAPABILITY_CHARS: Int = 43
    const val PUB_BYTES: Int = 32
    const val KEY_BYTES: Int = 32
    const val MAX_SLOT: Int = 63
    const val MAX_MEMBERS: Int = 64
    const val MAX_VERSION: Int = Int.MAX_VALUE
    const val MAX_COUNTER: Long = 0xFFFF_FFFFL
    const val GCM_OVERHEAD: Int = 28
    const val WRAP_BYTES: Int = GCM_OVERHEAD + KEY_BYTES                 // 60
    const val ADMIN_CAP_WRAP_BYTES: Int = GCM_OVERHEAD + CAPABILITY_CHARS // 71
    const val TAG_BYTES: Int = 16
    /** Contract revision 8: the wrap secret of a member key (random; pairwise channel only). */
    const val WRAP_SECRET_BYTES: Int = 32
    const val MAX_HANDOFFS: Int = 8
    const val NAME_MIN_BYTES: Int = 1
    const val NAME_MAX_BYTES: Int = 256
    const val ROSTER_HEADER_BYTES: Int = 4 + 1 + 4 + 1 + PUB_BYTES       // 42
    const val MESSAGE_HEADER_BYTES: Int = 4 + 1 + 4 + 1 + 4              // 14
    const val MAX_ROSTER_BYTES: Int = 49_152
    const val MAX_MESSAGE_BYTES: Int = 16_384
    const val PAD_MIN_BYTES: Int = 256
    const val PAD_MAX_BYTES: Int = 131_072

    const val KIND_TEXT: Int = 1
    const val KIND_SCREENSHOT: Int = 2
    const val KIND_LEAVING: Int = 3
    /** Contract 6.3: contact tags, `nonce (8) | count u16 | count × tag (8)`. Never shown, never unread. */
    const val KIND_CONTACT_TAGS: Int = 4
    /** Contract 6.3: "send your contact tags", empty payload. Never shown, never unread. */
    const val KIND_ASK_TAGS: Int = 5
    /**
     * Contract revision 7 (section 8): "my next member key", payload = that key (32 bytes). Sent by
     * a member under its CURRENT key before it answers the admin's `g2rk`. Never shown, never unread.
     */
    const val KIND_NEXT_KEY: Int = 6

    /** One contact tag (6.3): the first 8 bytes of the HMAC. */
    const val CONTACT_TAG_BYTES: Int = 8
    /**
     * Contract 6.3 (review 2026-11-30, finding 7): a fresh random value per kind-4 post, part of
     * every tag's input, so the real tags of two posts by one member cannot be matched.
     */
    const val CONTACT_TAG_NONCE_BYTES: Int = 8
    /** Tag lists are padded with random tags to a multiple of this (at least one step). */
    const val CONTACT_TAG_STEP: Int = 16
    /**
     * The most tags one kind-4 message carries. Contract 6.3 said 2 000; that does not fit a
     * message (3.2: 16 384 bytes with up to 63 recipient tags leaves a padded plaintext of at
     * most 8 192 bytes, minus the 4-byte pad length, 9 bytes of kind + time, 8 of nonce and 2 of
     * count), so the largest multiple of 16 that fits is 1 008.
     */
    const val MAX_CONTACT_TAGS: Int = 1008

    /** Smallest well-formed roster body plaintext (one member, no cap, no hand-offs). */
    const val MIN_BODY_PLAIN_BYTES: Int =
        1 + 1 + 2 + NAME_MIN_BYTES + KEY_BYTES + 1 + (1 + PUB_BYTES) + 1 + 1 + 8

    val MAGIC_ROSTER: ByteArray = "RG2R".encodeToByteArray()
    val MAGIC_MESSAGE: ByteArray = "RG2M".encodeToByteArray()
    val LABEL_BODY: ByteArray = "RG2B".encodeToByteArray()
    val LABEL_ADMIN_CAP: ByteArray = "RG2A".encodeToByteArray()
    val LABEL_HANDOFF: ByteArray = "RG2H".encodeToByteArray()
    val LABEL_TAG: ByteArray = "RG2T".encodeToByteArray()
    val LABEL_CHAIN: ByteArray = "RG2C".encodeToByteArray()
    /** Contract 6.3 spells the contact-tag label "RG2C" too; the key (a pairing secret, not a group secret) and the input shape differ. */
    val LABEL_CONTACT_TAG: ByteArray = "RG2C".encodeToByteArray()
    val LABEL_PAIR: ByteArray = "run-grp2-pair".encodeToByteArray()

    // ---------------------------------------------------------------- helpers

    fun u32(v: Int): ByteArray = byteArrayOf((v ushr 24).toByte(), (v ushr 16).toByte(), (v ushr 8).toByte(), v.toByte())

    fun u32(v: Long): ByteArray = u32(v.toInt())

    fun u8(v: Int): ByteArray = byteArrayOf(v.toByte())

    fun concat(vararg parts: ByteArray): ByteArray {
        var n = 0
        for (p in parts) n += p.size
        val out = ByteArray(n)
        var off = 0
        for (p in parts) { p.copyInto(out, off); off += p.size }
        return out
    }

    fun isSlot(v: Int): Boolean = v in 0..MAX_SLOT

    fun isVersion(v: Int): Boolean = v in 1..MAX_VERSION

    /** True for a power-of-two padded length the existing [padMessage] can produce. */
    fun isPaddedLength(n: Int): Boolean = n in PAD_MIN_BYTES..PAD_MAX_BYTES && (n and (n - 1)) == 0

    /**
     * Strict RFC 3629 UTF-8 validation: rejects overlong forms, surrogate code points
     * (U+D800..U+DFFF), code points above U+10FFFF and truncated sequences. Done by hand
     * so the result does not depend on the platform decoder's leniency.
     */
    fun isValidUtf8(b: ByteArray): Boolean {
        var i = 0
        val n = b.size
        while (i < n) {
            val c = b[i].toInt() and 0xFF
            when {
                c < 0x80 -> i += 1
                c in 0xC2..0xDF -> {
                    if (i + 1 >= n || !cont(b[i + 1])) return false
                    i += 2
                }
                c in 0xE0..0xEF -> {
                    if (i + 2 >= n || !cont(b[i + 1]) || !cont(b[i + 2])) return false
                    val c1 = b[i + 1].toInt() and 0xFF
                    if (c == 0xE0 && c1 < 0xA0) return false          // overlong
                    if (c == 0xED && c1 > 0x9F) return false          // surrogate
                    i += 3
                }
                c in 0xF0..0xF4 -> {
                    if (i + 3 >= n || !cont(b[i + 1]) || !cont(b[i + 2]) || !cont(b[i + 3])) return false
                    val c1 = b[i + 1].toInt() and 0xFF
                    if (c == 0xF0 && c1 < 0x90) return false          // overlong
                    if (c == 0xF4 && c1 > 0x8F) return false          // > U+10FFFF
                    i += 4
                }
                else -> return false
            }
        }
        return true
    }

    private fun cont(x: Byte): Boolean = (x.toInt() and 0xC0) == 0x80

    /** UTF-8 bytes of [s] if they round-trip exactly (no lone surrogates) and validate. */
    fun utf8Exact(s: String): ByteArray? {
        val b = s.encodeToByteArray()
        if (isValidUtf8(b) && b.decodeToString() == s) return b
        b.secureWipe()   // K-06: it may be message text
        return null
    }

    private const val B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

    private fun b64Value(ch: Char): Int = B64URL.indexOf(ch)

    /**
     * Strict, canonical base64url-without-padding decode of exactly [expectedBytes] bytes.
     * Rejects padding, any character outside the url alphabet, a wrong length, and
     * non-zero unused trailing bits (so each value has exactly one accepted spelling).
     */
    fun decodeBase64UrlStrict(s: String, expectedBytes: Int): ByteArray? {
        val expectedChars = (expectedBytes * 4 + 2) / 3
        if (s.length != expectedChars) return null
        val out = ByteArray(expectedBytes)
        var acc = 0
        var bits = 0
        var o = 0
        for (ch in s) {
            val v = b64Value(ch)
            if (v < 0) return null
            acc = (acc shl 6) or v
            bits += 6
            if (bits >= 8) {
                bits -= 8
                if (o >= expectedBytes) return null
                out[o++] = (acc ushr bits).toByte()
                acc = acc and ((1 shl bits) - 1)
            }
        }
        if (o != expectedBytes) return null
        if (acc != 0) return null // non-canonical trailing bits
        return out
    }

    /** The 24 raw bytes of a `groupId` (section 1), or null if it is not a canonical 32-char b64url id. */
    fun groupIdBytes(groupId: String): ByteArray? = decodeBase64UrlStrict(groupId, GROUP_ID_BYTES)

    /** True when [cap] is a canonical 43-character b64url encoding of 32 bytes. */
    fun isCapability(cap: String): Boolean = decodeBase64UrlStrict(cap, CAPABILITY_BYTES) != null

    /** Ascending, duplicate-free, every element a valid slot. */
    fun slotsStrictlyAscending(slots: List<Int>): Boolean {
        var prev = -1
        for (s in slots) {
            if (!isSlot(s) || s <= prev) return false
            prev = s
        }
        return true
    }

    // ------------------------------------------------------------ roster blob

    /** A format-8 roster header ([ROSTER_FMT_V3]). */
    fun encodeRosterHeader(version: Int, authorSlot: Int, authorPub: ByteArray): ByteArray? {
        if (!isVersion(version) || !isSlot(authorSlot) || authorPub.size != PUB_BYTES) return null
        return concat(MAGIC_ROSTER, u8(ROSTER_FMT_V3), u32(version), u8(authorSlot), authorPub)
    }

    fun encodeRosterBlob(blob: GroupV2RosterBlob): ByteArray? {
        val h = encodeRosterHeader(blob.version, blob.authorSlot, blob.authorPub) ?: return null
        if (blob.wraps.isEmpty() || blob.wraps.size > MAX_MEMBERS) return null
        if (!slotsStrictlyAscending(blob.wraps.map { it.slot })) return null
        if (blob.wraps.any { it.wrap.size != WRAP_BYTES }) return null
        if (blob.bodyCiphertext.size < GCM_OVERHEAD + MIN_BODY_PLAIN_BYTES) return null
        val w = Writer()
        w.bytes(h)
        w.u8(blob.wraps.size)
        for (x in blob.wraps) { w.u8(x.slot); w.bytes(x.wrap) }
        w.u32(blob.bodyCiphertext.size)
        w.bytes(blob.bodyCiphertext)
        val out = w.toByteArray()
        return if (out.size > MAX_ROSTER_BYTES) null else out
    }

    /** Strict parse of a roster blob whose header format byte is exactly [ROSTER_FMT_V3] (null, never a guess). */
    fun decodeRosterBlob(bytes: ByteArray): GroupV2RosterBlob? = try {
        decodeRosterBlobInner(bytes)
    } catch (_: Exception) {
        null
    }

    private fun decodeRosterBlobInner(bytes: ByteArray): GroupV2RosterBlob? {
        if (bytes.size > MAX_ROSTER_BYTES) return null
        val r = Reader(bytes)
        val magic = r.bytes(4) ?: return null
        if (!magic.contentEquals(MAGIC_ROSTER)) return null
        if (r.u8() != ROSTER_FMT_V3) return null
        val version = r.u32() ?: return null
        if (version < 1L || version > MAX_VERSION.toLong()) return null
        val authorSlot = r.u8()
        if (!isSlot(authorSlot)) return null
        val authorPub = r.bytes(PUB_BYTES) ?: return null
        val headerBytes = bytes.copyOfRange(0, ROSTER_HEADER_BYTES)
        val count = r.u8()
        if (count < 1 || count > MAX_MEMBERS) return null
        val wraps = ArrayList<GroupV2Wrap>(count)
        var prev = -1
        repeat(count) {
            val slot = r.u8()
            if (!isSlot(slot) || slot <= prev) return null
            prev = slot
            val wrap = r.bytes(WRAP_BYTES) ?: return null
            wraps.add(GroupV2Wrap(slot, wrap))
        }
        val len = r.u32() ?: return null
        if (len < (GCM_OVERHEAD + MIN_BODY_PLAIN_BYTES).toLong()) return null
        if (len != r.remaining().toLong()) return null // truncated or trailing bytes
        val body = r.bytes(len.toInt()) ?: return null
        if (r.remaining() != 0) return null
        return GroupV2RosterBlob(version.toInt(), authorSlot, authorPub, headerBytes, wraps, body)
    }

    // ------------------------------------------------------------ roster body

    /** Encodes [body]; null if any field violates the contract (lengths, ranges, ordering, UTF-8). */
    fun encodeRosterBody(body: GroupV2RosterBody): ByteArray? {
        if (!isSlot(body.adminSlot)) return null
        val name = utf8Exact(body.name) ?: return null
        if (name.size !in NAME_MIN_BYTES..NAME_MAX_BYTES) return null
        if (body.groupSecret.size != KEY_BYTES) return null
        if (body.members.isEmpty() || body.members.size > MAX_MEMBERS) return null
        if (!slotsStrictlyAscending(body.members.map { it.slot })) return null
        if (hasDuplicatePub(body.members)) return null
        if (body.members.any { it.pub.size != PUB_BYTES }) return null
        val cap = body.adminCapWrap
        if (cap != null && cap.size != ADMIN_CAP_WRAP_BYTES) return null
        if (!handoffsValid(body.handoffs)) return null
        if (body.timestampMs < 0) return null
        val w = Writer()
        w.u8(BODY_FMT)
        w.u8(body.adminSlot)
        w.u16(name.size); w.bytes(name)
        w.bytes(body.groupSecret)
        w.u8(body.members.size)
        for (m in body.members) { w.u8(m.slot); w.bytes(m.pub) }
        if (cap == null) w.u8(0) else { w.u8(1); w.u8(cap.size); w.bytes(cap) }
        w.u8(body.handoffs.size)
        for (h in body.handoffs) {
            w.u32(h.version); w.u8(h.fromSlot); w.bytes(h.fromPub); w.u8(h.toSlot); w.bytes(h.toPub)
            w.u8(h.tags.size)
            for (t in h.tags) { w.u8(t.slot); w.bytes(t.tag) }
        }
        w.u64(body.timestampMs)
        return w.toByteArray()
    }

    /** Hand-off list rules: at most 8, versions strictly ascending (oldest first), each record well formed. */
    fun handoffsValid(list: List<GroupV2HandoffRecord>): Boolean {
        if (list.size > MAX_HANDOFFS) return false
        var prevVersion = 0
        for (h in list) {
            if (!isVersion(h.version) || h.version <= prevVersion) return false
            prevVersion = h.version
            if (!isSlot(h.fromSlot) || !isSlot(h.toSlot)) return false
            if (h.fromPub.size != PUB_BYTES || h.toPub.size != PUB_BYTES) return false
            if (h.tags.size > MAX_MEMBERS - 1) return false
            if (!slotsStrictlyAscending(h.tags.map { it.slot })) return false
            if (h.tags.any { it.slot == h.fromSlot || it.tag.size != TAG_BYTES }) return false
        }
        return true
    }

    private fun hasDuplicatePub(members: List<GroupV2Member>): Boolean {
        for (i in members.indices) for (j in i + 1 until members.size) {
            if (members[i].pub.contentEquals(members[j].pub)) return true
        }
        return false
    }

    fun decodeRosterBody(bytes: ByteArray): GroupV2RosterBody? = try {
        decodeRosterBodyInner(bytes)
    } catch (_: Exception) {
        null
    }

    private fun decodeRosterBodyInner(bytes: ByteArray): GroupV2RosterBody? {
        val r = Reader(bytes)
        if (r.u8() != BODY_FMT) return null
        val adminSlot = r.u8()
        if (!isSlot(adminSlot)) return null
        val nameLen = r.u16()
        if (nameLen !in NAME_MIN_BYTES..NAME_MAX_BYTES) return null
        val nameBytes = r.bytes(nameLen) ?: return null
        if (!isValidUtf8(nameBytes)) return null
        val secret = r.bytes(KEY_BYTES) ?: return null
        var ok = false
        try {
            val memberCount = r.u8()
            if (memberCount < 1 || memberCount > MAX_MEMBERS) return null
            val members = ArrayList<GroupV2Member>(memberCount)
            var prev = -1
            repeat(memberCount) {
                val slot = r.u8()
                if (!isSlot(slot) || slot <= prev) return null
                prev = slot
                val pub = r.bytes(PUB_BYTES) ?: return null
                members.add(GroupV2Member(slot, pub))
            }
            if (hasDuplicatePub(members)) return null
            val hasCap = r.u8()
            val capWrap: ByteArray? = when (hasCap) {
                0 -> null
                1 -> {
                    val l = r.u8()
                    if (l != ADMIN_CAP_WRAP_BYTES) return null
                    r.bytes(l) ?: return null
                }
                else -> return null
            }
            val hoCount = r.u8()
            if (hoCount < 0 || hoCount > MAX_HANDOFFS) return null
            val handoffs = ArrayList<GroupV2HandoffRecord>(hoCount)
            repeat(hoCount) {
                val v = r.u32() ?: return null
                if (v < 1L || v > MAX_VERSION.toLong()) return null
                val fromSlot = r.u8()
                if (!isSlot(fromSlot)) return null
                val fromPub = r.bytes(PUB_BYTES) ?: return null
                val toSlot = r.u8()
                if (!isSlot(toSlot)) return null
                val toPub = r.bytes(PUB_BYTES) ?: return null
                val tagCount = r.u8()
                if (tagCount < 0 || tagCount > MAX_MEMBERS - 1) return null
                val tags = ArrayList<GroupV2SlotTag>(tagCount)
                var p = -1
                repeat(tagCount) {
                    val s = r.u8()
                    if (!isSlot(s) || s <= p || s == fromSlot) return null
                    p = s
                    val t = r.bytes(TAG_BYTES) ?: return null
                    tags.add(GroupV2SlotTag(s, t))
                }
                handoffs.add(GroupV2HandoffRecord(v.toInt(), fromSlot, fromPub, toSlot, toPub, tags))
            }
            if (!handoffsValid(handoffs)) return null
            val ts = r.u64() ?: return null
            if (ts < 0) return null
            if (r.remaining() != 0) return null
            ok = true
            return GroupV2RosterBody(adminSlot, nameBytes.decodeToString(), secret, members, capWrap, handoffs, ts)
        } finally {
            if (!ok) secret.secureWipe()
        }
    }

    // ----------------------------------------------------------- message blob

    /** `"RG2M" | fmt | version | senderSlot | counter` — also the clear header. */
    fun encodeMessageHeader(version: Int, senderSlot: Int, counter: Long): ByteArray? {
        if (!isVersion(version) || !isSlot(senderSlot) || counter < 0 || counter > MAX_COUNTER) return null
        return concat(MAGIC_MESSAGE, u8(FMT), u32(version), u8(senderSlot), u32(counter))
    }

    fun encodeMessageBlob(blob: GroupV2MessageBlob): ByteArray? {
        val h = encodeMessageHeader(blob.version, blob.senderSlot, blob.counter) ?: return null
        if (blob.tags.size > MAX_MEMBERS - 1) return null
        if (!slotsStrictlyAscending(blob.tags.map { it.slot })) return null
        if (blob.tags.any { it.slot == blob.senderSlot || it.tag.size != TAG_BYTES }) return null
        if (!isPaddedLength(blob.ciphertext.size - GCM_OVERHEAD)) return null
        val w = Writer()
        w.bytes(h)
        w.u8(blob.tags.size)
        for (t in blob.tags) { w.u8(t.slot); w.bytes(t.tag) }
        w.bytes(blob.ciphertext)
        val out = w.toByteArray()
        return if (out.size > MAX_MESSAGE_BYTES) null else out
    }

    fun decodeMessageBlob(bytes: ByteArray): GroupV2MessageBlob? = try {
        decodeMessageBlobInner(bytes)
    } catch (_: Exception) {
        null
    }

    private fun decodeMessageBlobInner(bytes: ByteArray): GroupV2MessageBlob? {
        if (bytes.size > MAX_MESSAGE_BYTES) return null
        val r = Reader(bytes)
        val magic = r.bytes(4) ?: return null
        if (!magic.contentEquals(MAGIC_MESSAGE)) return null
        if (r.u8() != FMT) return null
        val version = r.u32() ?: return null
        if (version < 1L || version > MAX_VERSION.toLong()) return null
        val sender = r.u8()
        if (!isSlot(sender)) return null
        val counter = r.u32() ?: return null
        val tagCount = r.u8()
        if (tagCount < 0 || tagCount > MAX_MEMBERS - 1) return null
        val tags = ArrayList<GroupV2SlotTag>(tagCount)
        var prev = -1
        repeat(tagCount) {
            val s = r.u8()
            if (!isSlot(s) || s <= prev || s == sender) return null
            prev = s
            val t = r.bytes(TAG_BYTES) ?: return null
            tags.add(GroupV2SlotTag(s, t))
        }
        val ctLen = r.remaining()
        if (!isPaddedLength(ctLen - GCM_OVERHEAD)) return null
        val ct = r.bytes(ctLen) ?: return null
        if (r.remaining() != 0) return null
        return GroupV2MessageBlob(version.toInt(), sender, counter, tags, ct)
    }

    // ---------------------------------------------------- message plaintext

    /** `kind u8 | timestampMs u64 | payload` (before padding). */
    fun encodeMessagePlain(kind: Int, timestampMs: Long, payload: ByteArray): ByteArray? {
        if (kind !in 0..255 || timestampMs < 0) return null
        val w = Writer()
        w.u8(kind); w.u64(timestampMs); w.bytes(payload)
        return w.toByteArray()
    }

    /** Parses the unpadded plaintext; null if shorter than 9 bytes or the timestamp is out of range. */
    fun decodeMessagePlain(plain: ByteArray): GroupV2Plain? {
        if (plain.size < 9) return null
        val r = Reader(plain)
        val kind = r.u8()
        val ts = r.u64() ?: return null
        if (ts < 0) return null
        return GroupV2Plain(kind, ts, plain.copyOfRange(9, plain.size))
    }

    // ------------------------------------------------- contact tags (6.3)

    /**
     * `nonce (8) | count u16 | count × tag (8)`; null when the nonce is not 8 bytes or the list is not
     * 16..[MAX_CONTACT_TAGS] long, a multiple of 16, of 8-byte tags.
     */
    fun encodeContactTags(nonce: ByteArray, tags: List<ByteArray>): ByteArray? {
        if (nonce.size != CONTACT_TAG_NONCE_BYTES) return null
        val n = tags.size
        if (n < CONTACT_TAG_STEP || n > MAX_CONTACT_TAGS || n % CONTACT_TAG_STEP != 0) return null
        if (tags.any { it.size != CONTACT_TAG_BYTES }) return null
        val w = Writer()
        w.bytes(nonce)
        w.u16(n)
        for (t in tags) w.bytes(t)
        return w.toByteArray()
    }

    /** Strict inverse of [encodeContactTags]: the same count rules, no trailing bytes. Never throws. */
    fun decodeContactTags(payload: ByteArray): GroupV2ContactTags? = try {
        val r = Reader(payload)
        val nonce = r.bytes(CONTACT_TAG_NONCE_BYTES)
        val n = r.u16()
        if (nonce == null || n < CONTACT_TAG_STEP || n > MAX_CONTACT_TAGS || n % CONTACT_TAG_STEP != 0) null
        else if (r.remaining() != n * CONTACT_TAG_BYTES) null
        else GroupV2ContactTags(nonce, List(n) { r.bytes(CONTACT_TAG_BYTES)!! })
    } catch (_: Exception) {
        null
    }

    // ------------------------------------------------------ reader / writer

    internal class Reader(private val b: ByteArray) {
        private var pos = 0
        fun remaining(): Int = b.size - pos
        /** -1 at end of input. */
        fun u8(): Int = if (pos < b.size) (b[pos++].toInt() and 0xFF) else -1
        fun u16(): Int {
            if (remaining() < 2) return -1
            val v = ((b[pos].toInt() and 0xFF) shl 8) or (b[pos + 1].toInt() and 0xFF)
            pos += 2
            return v
        }
        fun u32(): Long? {
            if (remaining() < 4) return null
            var v = 0L
            for (i in 0 until 4) v = (v shl 8) or (b[pos + i].toLong() and 0xFF)
            pos += 4
            return v
        }
        /** The raw 64-bit value; a value with the top bit set comes back negative. */
        fun u64(): Long? {
            if (remaining() < 8) return null
            var v = 0L
            for (i in 0 until 8) v = (v shl 8) or (b[pos + i].toLong() and 0xFF)
            pos += 8
            return v
        }
        fun bytes(n: Int): ByteArray? {
            if (n < 0 || remaining() < n) return null
            val out = b.copyOfRange(pos, pos + n)
            pos += n
            return out
        }
    }

    internal class Writer {
        private var buf = ByteArray(256)
        private var n = 0
        private fun ensure(extra: Int) {
            if (n + extra <= buf.size) return
            var cap = buf.size
            while (cap < n + extra) cap *= 2
            val nb = buf.copyOf(cap)
            buf.secureWipe()
            buf = nb
        }
        fun u8(v: Int) { ensure(1); buf[n++] = v.toByte() }
        fun u16(v: Int) { ensure(2); buf[n++] = (v ushr 8).toByte(); buf[n++] = v.toByte() }
        fun u32(v: Int) { ensure(4); for (i in 3 downTo 0) buf[n++] = (v ushr (8 * i)).toByte() }
        fun u32(v: Long) = u32(v.toInt())
        fun u64(v: Long) { ensure(8); for (i in 7 downTo 0) buf[n++] = (v ushr (8 * i)).toByte() }
        fun bytes(b: ByteArray) { ensure(b.size); b.copyInto(buf, n); n += b.size }
        /** The written bytes; the internal buffer (which may hold secrets) is wiped. */
        fun toByteArray(): ByteArray {
            val out = buf.copyOf(n)
            buf.secureWipe()
            return out
        }
    }
}

// ----------------------------------------------------------------- types
// Plain classes (not data classes): ByteArray fields make data-class equality
// and toString() misleading, and toString() must never print key material.

/** One `slot | wrap(60)` entry of a roster blob. */
internal class GroupV2Wrap(val slot: Int, val wrap: ByteArray)

/** A parsed (NOT authenticated) roster blob. [headerBytes] is `H` exactly as on the wire. */
internal class GroupV2RosterBlob(
    val version: Int,
    val authorSlot: Int,
    val authorPub: ByteArray,
    val headerBytes: ByteArray,
    val wraps: List<GroupV2Wrap>,
    val bodyCiphertext: ByteArray,
)

/** A roster member: slot and member public key (contract 6.1: no nickname). */
internal class GroupV2Member(val slot: Int, val pub: ByteArray)

/** A `slot | tag(16)` pair (hand-off tag or message tag). */
internal class GroupV2SlotTag(val slot: Int, val tag: ByteArray)

/** A hand-off record, copied unchanged by later admins (3.1). */
internal class GroupV2HandoffRecord(
    val version: Int,
    val fromSlot: Int,
    val fromPub: ByteArray,
    val toSlot: Int,
    val toPub: ByteArray,
    val tags: List<GroupV2SlotTag>,
)

/** The decrypted roster body (3.1 `bodyPlain`). Holds the group secret: call [wipe] when done. */
internal class GroupV2RosterBody(
    val adminSlot: Int,
    val name: String,
    val groupSecret: ByteArray,
    val members: List<GroupV2Member>,
    val adminCapWrap: ByteArray?,
    val handoffs: List<GroupV2HandoffRecord>,
    val timestampMs: Long,
) {
    fun wipe() = groupSecret.secureWipe()
}

/** A parsed (NOT authenticated) message blob (3.2). */
internal class GroupV2MessageBlob(
    val version: Int,
    val senderSlot: Int,
    val counter: Long,
    val tags: List<GroupV2SlotTag>,
    val ciphertext: ByteArray,
)

/** A decrypted, unpadded message plaintext (3.2 `plain`). */
internal class GroupV2Plain(val kind: Int, val timestampMs: Long, val payload: ByteArray)

/** A decoded kind-4 payload (contract 6.3): the post's nonce and its tags. */
internal class GroupV2ContactTags(val nonce: ByteArray, val tags: List<ByteArray>)
