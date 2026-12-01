package com.vg.run

// ---------------------------------------------------------------------------
// RelayGroupApi — every relay call of relay groups ("groups v2"), contract
// docs/relay-groups-wire.md section 2 (section 4 overrides it where they
// differ), plus the leased retrieve / ack / peek / delete of a raw delivery
// inbox (inboxId + read capability) the v2 manager needs.
//
// Rules this file keeps:
//   * EVERY relay answer is untrusted. Bodies are parsed by a strict, bounded,
//     non-recursive JSON reader ([GroupV2Json]); a 2xx whose body does not have
//     exactly the expected shape is reported as [RelayGroupResult.Transport]
//     (retriable, changes nothing), never half-read.
//   * Every value that goes into a URL or a header (group id, inbox id,
//     capabilities, join token) is shape-checked first, so a corrupt vault row
//     can never inject a header or a path segment. A refused input is
//     [RelayGroupResult.BadRequest] with code 0 (a bug on our side).
//   * Results keep apart: success, the generic rejection (404), 409 with its
//     `version` / `slot`, 429, 507, our own bugs (400/411/413), transport.
//   * Nothing is logged here except fixed phrases with an HTTP code: no id,
//     capability, token or body ever reaches a log line.
//
// Blocking: RelayHttp is synchronous; call from a background context.
// ---------------------------------------------------------------------------

/** Typed outcome of one relay call. */
internal sealed class RelayGroupResult<out T> {
    class Ok<T>(val value: T) : RelayGroupResult<T>()
    /** The generic `404 {"error":"request rejected"}`: unknown group, wrong capability, slot in the wrong state. */
    object Rejected : RelayGroupResult<Nothing>()
    /** A 409. [error] is the relay's phrase (bounded, never logged); [version] / [slot] when the relay sent them. */
    class Conflict(val error: String, val version: Int?, val slot: Int?) : RelayGroupResult<Nothing>()
    /** 429: over a budget. Retriable; never changes group state. */
    object RateLimited : RelayGroupResult<Nothing>()
    /** 507: a relay-wide limit. Retriable; never changes group state. */
    object Full : RelayGroupResult<Nothing>()
    /** 400 / 411 / 413, or an input refused before any I/O (code 0): a bug on our side. Do not retry. */
    class BadRequest(val code: Int) : RelayGroupResult<Nothing>()
    /** No answer, a 5xx, an unexpected status, or a 2xx whose body failed strict parsing. Retriable. */
    object Transport : RelayGroupResult<Nothing>()
}

/** Who authenticates a read (2.7). */
internal sealed class GroupAuth {
    class Admin(val capability: String) : GroupAuth()
    class Member(val slot: Int, val capability: String) : GroupAuth()
}

internal class GroupCreated(val groupId: String, val slot: Int, val expiresAt: Long)
internal class SlotReserved(val slot: Int, val expiresAt: Long)
/**
 * Contract 5.1: [version] is the version answered (the requested one, or [current] without a
 * parameter); [roster] null = that version is not served (empty string on the wire). [current] is
 * the newest stored version, [oldest] the lowest one the relay can still serve.
 */
internal class RosterRead(val version: Int, val roster: ByteArray?, val current: Int, val oldest: Int)
internal class GroupStateRead(
    val version: Int,
    val active: List<Int>,
    val joined: List<Int>,
    val reserved: List<Int>,
    val stale: Boolean,
    val expiresAt: Long,
)
internal class PostAccepted(val delivered: Int, val skipped: Int, val version: Int)

/** A leased retrieve. [token] null = nothing leased (empty inbox, or a relay that deleted at fetch). [ids] parallels [blobs] or is null when unusable. */
internal class LeasedBlobs(val blobs: List<ByteArray>, val ids: List<String>?, val token: String?)

/** One inbox's settle request for `POST /ack`. */
internal class GroupAckItem(val inboxId: String, val readCap: String, val token: String, val deleteIds: List<String>)

internal class RelayGroupApi(
    private val http: RelayHttp,
    private val baseUrl: () -> String,
) {
    companion object {
        private const val TAG = "RelayGroupApi"
        const val H_ADMIN = "X-Group-Capability"
        const val H_MEMBER = "X-Member-Capability"
        const val H_SLOT = "X-Group-Slot"
        const val H_NEW_ADMIN = "X-New-Group-Capability"
        const val H_NEW_MEMBER = "X-New-Member-Capability"
        const val H_NEW_JOIN = "X-New-Join-Token"
        const val H_VERSION = "X-Roster-Version"
        const val H_INBOX = "X-Inbox-Id"
        const val H_READ = "X-Read-Capability"
        const val H_NO_PUSH = "X-No-Push"
        const val JSON = "application/json"
        const val OCTETS = "application/octet-stream"
        /** Longest body any group answer legitimately has (a 49 152-byte roster in base64 plus framing). */
        const val MAX_GROUP_BODY_CHARS = 70_000
        /** A leased retrieve: 200 blobs of ≤ 16 KiB, base64, plus ids. */
        const val MAX_LEASE_BODY_CHARS = 8 * 1024 * 1024
        const val MAX_LEASE_BLOBS = 2048
        const val MAX_ERROR_CHARS = 64
    }

    private fun base(): String = baseUrl().trimEnd('/')

    private fun gidOk(gid: String) = GroupV2Wire.groupIdBytes(gid) != null
    private fun capOk(cap: String) = GroupV2Wire.isCapability(cap)

    // ------------------------------------------------------------ transport

    private inline fun call(block: () -> HttpResult): HttpResult? = try {
        block()
    } catch (e: Exception) {
        platformLogWarn(TAG, "group call failed: ${e::class.simpleName}")
        null
    }

    /** Maps a non-success status; null when [r] is a status the caller handles itself. */
    private fun <T> common(r: HttpResult?, handled: Set<Int>): RelayGroupResult<T>? {
        if (r == null || r.code <= 0) return RelayGroupResult.Transport
        if (r.code in handled) return null
        return when (r.code) {
            404 -> RelayGroupResult.Rejected
            409 -> conflict(r.body)
            429 -> RelayGroupResult.RateLimited
            507 -> RelayGroupResult.Full
            400, 411, 413 -> RelayGroupResult.BadRequest(r.code)
            else -> RelayGroupResult.Transport
        }
    }

    private fun conflict(body: String?): RelayGroupResult<Nothing> {
        val m = body?.let { GroupV2Json.parseObject(it, MAX_GROUP_BODY_CHARS) } ?: return RelayGroupResult.Conflict("", null, null)
        val err = (m["error"] as? String)?.take(MAX_ERROR_CHARS) ?: ""
        val version = (m["version"] as? Long)?.takeIf { it in 0..GroupV2Wire.MAX_VERSION.toLong() }?.toInt()
        val slot = (m["slot"] as? Long)?.takeIf { it in 0..GroupV2Wire.MAX_SLOT.toLong() }?.toInt()
        return RelayGroupResult.Conflict(err, version, slot)
    }

    private fun obj(r: HttpResult): Map<String, Any?>? = r.body?.let { GroupV2Json.parseObject(it, MAX_GROUP_BODY_CHARS) }

    private fun authHeaders(auth: GroupAuth): Map<String, String>? = when (auth) {
        is GroupAuth.Admin -> if (capOk(auth.capability)) mapOf(H_ADMIN to auth.capability) else null
        is GroupAuth.Member -> if (capOk(auth.capability) && GroupV2Wire.isSlot(auth.slot))
            mapOf(H_MEMBER to auth.capability, H_SLOT to auth.slot.toString()) else null
    }

    private fun refused(): RelayGroupResult.BadRequest {
        platformLogWarn(TAG, "group call refused before I/O: malformed input")
        return RelayGroupResult.BadRequest(0)
    }

    // ------------------------------------------------------------ 2.2 create

    fun createGroup(inboxId: String, readCap: String, adminCap: String, memberCap: String): RelayGroupResult<GroupCreated> {
        if (!isValidInboxId(inboxId) || !capOk(readCap) || !capOk(adminCap) || !capOk(memberCap)) return refused()
        val r = call {
            http.post("${base()}/group", ByteArray(0), JSON, mapOf(
                H_INBOX to inboxId, H_READ to readCap, H_NEW_ADMIN to adminCap, H_NEW_MEMBER to memberCap,
            ))
        }
        common<GroupCreated>(r, setOf(201))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        val gid = m["groupId"] as? String ?: return RelayGroupResult.Transport
        val slot = m["slot"] as? Long ?: return RelayGroupResult.Transport
        val exp = m["expiresAt"] as? Long ?: return RelayGroupResult.Transport
        if (!gidOk(gid) || slot != 0L || exp < 0) return RelayGroupResult.Transport
        return RelayGroupResult.Ok(GroupCreated(gid, 0, exp))
    }

    // ------------------------------------------------------ 2.3 / 2.4 slots

    fun reserveSlot(groupId: String, adminCap: String, joinToken: String): RelayGroupResult<SlotReserved> {
        if (!gidOk(groupId) || !capOk(adminCap) || !capOk(joinToken)) return refused()
        val r = call { http.post("${base()}/group/$groupId/slot", ByteArray(0), JSON, mapOf(H_ADMIN to adminCap, H_NEW_JOIN to joinToken)) }
        common<SlotReserved>(r, setOf(201))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        val slot = (m["slot"] as? Long)?.takeIf { it in 0..GroupV2Wire.MAX_SLOT.toLong() } ?: return RelayGroupResult.Transport
        val exp = (m["expiresAt"] as? Long)?.takeIf { it >= 0 } ?: return RelayGroupResult.Transport
        return RelayGroupResult.Ok(SlotReserved(slot.toInt(), exp))
    }

    fun withdrawSlot(groupId: String, adminCap: String, slot: Int): RelayGroupResult<Unit> {
        if (!gidOk(groupId) || !capOk(adminCap) || !GroupV2Wire.isSlot(slot)) return refused()
        val r = call { http.delete("${base()}/group/$groupId/slot/$slot", mapOf(H_ADMIN to adminCap)) }
        common<Unit>(r, setOf(204))?.let { return it }
        return RelayGroupResult.Ok(Unit)
    }

    // ------------------------------------------------------------- 2.5 join

    fun join(groupId: String, slot: Int, joinToken: String, inboxId: String, readCap: String, memberCap: String): RelayGroupResult<Unit> {
        if (!gidOk(groupId) || !GroupV2Wire.isSlot(slot) || !capOk(joinToken) || !isValidInboxId(inboxId) || !capOk(readCap) || !capOk(memberCap)) {
            return refused()
        }
        val body = "{\"v\":1,\"slot\":$slot,\"jt\":\"$joinToken\",\"inboxId\":\"$inboxId\",\"rc\":\"$readCap\",\"mc\":\"$memberCap\"}"
        val r = call { http.post("${base()}/group/$groupId/join", body.encodeToByteArray(), JSON, emptyMap()) }
        common<Unit>(r, setOf(200))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        if (m["joined"] != true) return RelayGroupResult.Transport
        return RelayGroupResult.Ok(Unit)
    }

    // ------------------------------------------------------ 2.6 / 2.7 roster

    fun putRoster(groupId: String, adminCap: String, version: Int, slots: List<Int>, roster: ByteArray): RelayGroupResult<Int> {
        if (!gidOk(groupId) || !capOk(adminCap) || !GroupV2Wire.isVersion(version)) return refused()
        if (slots.isEmpty() || slots.size > GroupV2Wire.MAX_MEMBERS || slots.any { !GroupV2Wire.isSlot(it) } || slots.toSet().size != slots.size) return refused()
        if (roster.isEmpty() || roster.size > GroupV2Wire.MAX_ROSTER_BYTES) return refused()
        val body = "{\"v\":1,\"version\":$version,\"slots\":[${slots.joinToString(",")}],\"roster\":\"${encodeBase64(roster)}\"}"
        val r = call { http.put("${base()}/group/$groupId/roster", body.encodeToByteArray(), JSON, mapOf(H_ADMIN to adminCap)) }
        common<Int>(r, setOf(200))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        val v = m["version"] as? Long ?: return RelayGroupResult.Transport
        if (v != version.toLong()) return RelayGroupResult.Transport
        return RelayGroupResult.Ok(version)
    }

    /**
     * `GET /group/{gid}/roster[?version=n]` (5.1 as amended). [version] null = the newest. With a
     * version: the LOWEST version the relay holds that is >= n (superseded or current); `roster` is
     * empty only when n is above `current` (then `version` echoes n).
     */
    fun getRoster(groupId: String, auth: GroupAuth, version: Int? = null): RelayGroupResult<RosterRead> {
        if (!gidOk(groupId)) return refused()
        if (version != null && !GroupV2Wire.isVersion(version)) return refused()
        val h = authHeaders(auth) ?: return refused()
        val q = if (version == null) "" else "?version=$version"
        val r = call { http.get("${base()}/group/$groupId/roster$q", h) }
        common<RosterRead>(r, setOf(200))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        fun ver(k: String): Int? = (m[k] as? Long)?.takeIf { it in 0..GroupV2Wire.MAX_VERSION.toLong() }?.toInt()
        val v = ver("version") ?: return RelayGroupResult.Transport
        val current = ver("current") ?: return RelayGroupResult.Transport
        val oldest = ver("oldest") ?: return RelayGroupResult.Transport
        val s = m["roster"] as? String ?: return RelayGroupResult.Transport
        if (oldest > current || (current == 0) != (oldest == 0)) return RelayGroupResult.Transport
        if (s.isEmpty()) {
            // Empty: no roster at all (no parameter, version 0), or n above current (version echoes n).
            if (version == null && (current != 0 || v != 0)) return RelayGroupResult.Transport
            if (version != null && (v != version || version <= current)) return RelayGroupResult.Transport
            return RelayGroupResult.Ok(RosterRead(v, null, current, oldest))
        }
        if (version == null && v != current) return RelayGroupResult.Transport
        if (version != null && v < version) return RelayGroupResult.Transport
        if (v == 0 || v < oldest || v > current) return RelayGroupResult.Transport
        val blob = GroupV2Json.decodeBase64Canonical(s, GroupV2Wire.MAX_ROSTER_BYTES) ?: return RelayGroupResult.Transport
        return RelayGroupResult.Ok(RosterRead(v, blob, current, oldest))
    }

    fun getState(groupId: String, auth: GroupAuth): RelayGroupResult<GroupStateRead> {
        if (!gidOk(groupId)) return refused()
        val h = authHeaders(auth) ?: return refused()
        val r = call { http.get("${base()}/group/$groupId", h) }
        common<GroupStateRead>(r, setOf(200))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        val v = (m["version"] as? Long)?.takeIf { it in 0..GroupV2Wire.MAX_VERSION.toLong() } ?: return RelayGroupResult.Transport
        val active = slotList(m["active"]) ?: return RelayGroupResult.Transport
        val joined = slotList(m["joined"]) ?: return RelayGroupResult.Transport
        val reserved = slotList(m["reserved"]) ?: return RelayGroupResult.Transport
        val stale = m["stale"] as? Boolean ?: return RelayGroupResult.Transport
        val exp = (m["expiresAt"] as? Long)?.takeIf { it >= 0 } ?: return RelayGroupResult.Transport
        // The three lists are disjoint slot sets.
        val all = active + joined + reserved
        if (all.toSet().size != all.size) return RelayGroupResult.Transport
        if (auth is GroupAuth.Member && reserved.isNotEmpty()) return RelayGroupResult.Transport
        return RelayGroupResult.Ok(GroupStateRead(v.toInt(), active, joined, reserved, stale, exp))
    }

    private fun slotList(v: Any?): List<Int>? {
        val l = v as? List<*> ?: return null
        if (l.size > GroupV2Wire.MAX_MEMBERS) return null
        val out = ArrayList<Int>(l.size)
        for (x in l) {
            val n = x as? Long ?: return null
            if (n !in 0..GroupV2Wire.MAX_SLOT.toLong()) return null
            out.add(n.toInt())
        }
        return if (GroupV2Wire.slotsStrictlyAscending(out)) out else null
    }

    // ------------------------------------------------------------- 2.8 post

    /** 2.8. [noPush]: `X-No-Push: 1` (contract 6.3: contact tags and asks wake nobody). */
    fun post(groupId: String, slot: Int, memberCap: String, version: Int, blob: ByteArray, noPush: Boolean = false): RelayGroupResult<PostAccepted> {
        if (!gidOk(groupId) || !GroupV2Wire.isSlot(slot) || !capOk(memberCap) || !GroupV2Wire.isVersion(version)) return refused()
        if (blob.isEmpty() || blob.size > GroupV2Wire.MAX_MESSAGE_BYTES) return refused()
        val headers = mutableMapOf(H_MEMBER to memberCap, H_SLOT to slot.toString(), H_VERSION to version.toString())
        if (noPush) headers["X-No-Push"] = "1"
        val r = call { http.post("${base()}/group/$groupId", blob, OCTETS, headers) }
        common<PostAccepted>(r, setOf(202))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        if (m["stored"] != true) return RelayGroupResult.Transport
        val d = (m["delivered"] as? Long)?.takeIf { it in 0..GroupV2Wire.MAX_MEMBERS.toLong() } ?: return RelayGroupResult.Transport
        val s = (m["skipped"] as? Long)?.takeIf { it in 0..GroupV2Wire.MAX_MEMBERS.toLong() } ?: return RelayGroupResult.Transport
        val v = m["version"] as? Long ?: return RelayGroupResult.Transport
        if (v != version.toLong() || d + s > GroupV2Wire.MAX_MEMBERS - 1) return RelayGroupResult.Transport
        return RelayGroupResult.Ok(PostAccepted(d.toInt(), s.toInt(), version))
    }

    // ------------------------------------------------- 2.9 / 2.10 / 2.11

    fun leave(groupId: String, slot: Int, memberCap: String): RelayGroupResult<Unit> {
        if (!gidOk(groupId) || !GroupV2Wire.isSlot(slot) || !capOk(memberCap)) return refused()
        val r = call { http.delete("${base()}/group/$groupId/member/$slot", mapOf(H_MEMBER to memberCap, H_SLOT to slot.toString())) }
        common<Unit>(r, setOf(204))?.let { return it }
        return RelayGroupResult.Ok(Unit)
    }

    fun rotateAdminCapability(groupId: String, adminCap: String, newAdminCap: String): RelayGroupResult<Unit> {
        if (!gidOk(groupId) || !capOk(adminCap) || !capOk(newAdminCap)) return refused()
        val r = call { http.put("${base()}/group/$groupId/admin-capability", ByteArray(0), JSON, mapOf(H_ADMIN to adminCap, H_NEW_ADMIN to newAdminCap)) }
        common<Unit>(r, setOf(200))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        if (m["rotated"] != true) return RelayGroupResult.Transport
        return RelayGroupResult.Ok(Unit)
    }

    fun dissolve(groupId: String, adminCap: String): RelayGroupResult<Unit> {
        if (!gidOk(groupId) || !capOk(adminCap)) return refused()
        val r = call { http.delete("${base()}/group/$groupId", mapOf(H_ADMIN to adminCap)) }
        common<Unit>(r, setOf(204))?.let { return it }
        return RelayGroupResult.Ok(Unit)
    }

    // ------------------------------------------------- delivery inbox calls

    /** `GET /inbox/{id}?lease=1`. */
    fun lease(inboxId: String, readCap: String): RelayGroupResult<LeasedBlobs> {
        if (!isValidInboxId(inboxId) || !capOk(readCap)) return refused()
        val r = call { http.get("${base()}/inbox/$inboxId?lease=1", mapOf(H_READ to readCap)) }
        common<LeasedBlobs>(r, setOf(200))?.let { return it }
        val body = r!!.body ?: return RelayGroupResult.Transport
        val m = GroupV2Json.parseObject(body, MAX_LEASE_BODY_CHARS, MAX_LEASE_BLOBS) ?: return RelayGroupResult.Transport
        val raw = m["blobs"] as? List<*> ?: return RelayGroupResult.Transport
        val blobs = ArrayList<ByteArray>(raw.size)
        for (x in raw) {
            val s = x as? String ?: return RelayGroupResult.Transport
            // A blob that is not canonical base64 is kept as an empty array: it is
            // then dropped (and acknowledged) by the open step like any malformed blob.
            blobs.add(GroupV2Json.decodeBase64Canonical(s, GroupV2Wire.MAX_MESSAGE_BYTES) ?: ByteArray(0))
        }
        val token = (m["token"] as? String)?.takeIf { it.isNotEmpty() }
        if (token == null) return RelayGroupResult.Ok(LeasedBlobs(blobs, null, null))
        if (!isValidBlobRef(token)) return RelayGroupResult.Ok(LeasedBlobs(blobs, null, null))
        val idsRaw = m["ids"] as? List<*>
        val ids = idsRaw?.map { it as? String }
        val okIds = if (ids != null && ids.size == blobs.size && ids.all { it != null && isValidBlobRef(it) }) ids.map { it!! } else null
        return RelayGroupResult.Ok(LeasedBlobs(blobs, okIds, token))
    }

    /**
     * `POST /ack`. Ok only when the relay answered 200 AND settled every item: RELAY_SPEC 3.4 always
     * answers 200 `{"v":1,"results":[…]}`, one result per item in request order, `{"id","deleted",
     * "released"}` on success or `{"id","status":404|429}` on failure. An item that failed answers
     * [RelayGroupResult.Rejected] (404) or [RelayGroupResult.RateLimited] (429); a results array that
     * does not match the request answers [RelayGroupResult.Transport]: the blobs may still be leased.
     */
    fun ack(items: List<GroupAckItem>): RelayGroupResult<Unit> {
        val valid = items.filter { isValidInboxId(it.inboxId) && capOk(it.readCap) && isValidBlobRef(it.token) }
        if (valid.isEmpty()) return RelayGroupResult.Ok(Unit)
        val sb = StringBuilder("{\"v\":1,\"items\":[")
        valid.forEachIndexed { i, it ->
            if (i > 0) sb.append(',')
            sb.append("{\"id\":\"").append(it.inboxId).append("\",\"rc\":\"").append(it.readCap)
                .append("\",\"token\":\"").append(it.token).append("\",\"delete\":[")
            it.deleteIds.filter { d -> isValidBlobRef(d) }.distinct().take(256).forEachIndexed { j, d ->
                if (j > 0) sb.append(',')
                sb.append('"').append(d).append('"')
            }
            sb.append("]}")
        }
        sb.append("]}")
        val r = call { http.post("${base()}/ack", sb.toString().encodeToByteArray(), JSON, emptyMap()) }
        common<Unit>(r, setOf(200))?.let { return it }
        return ackResults(r?.body, valid)
    }

    /** Review b6d61a4 (P1): the per-item results of a 200 `POST /ack`, strictly. */
    private fun ackResults(body: String?, sent: List<GroupAckItem>): RelayGroupResult<Unit> {
        if (body == null || body.length > MAX_GROUP_BODY_CHARS) return RelayGroupResult.Transport
        val objs = parseObjectArrayField(body, "results", sent.size + 1) ?: return RelayGroupResult.Transport
        if (objs.size != sent.size) return RelayGroupResult.Transport
        var worst: RelayGroupResult<Unit> = RelayGroupResult.Ok(Unit)
        for ((i, raw) in objs.withIndex()) {
            val m = GroupV2Json.parseObject(raw, MAX_GROUP_BODY_CHARS) ?: return RelayGroupResult.Transport
            if (m["id"] != sent[i].inboxId) return RelayGroupResult.Transport
            val status = m["status"]
            when {
                status == null && m["deleted"] is Long && m["released"] is Long -> Unit
                status == 404L -> worst = RelayGroupResult.Rejected
                status == 429L -> if (worst is RelayGroupResult.Ok) worst = RelayGroupResult.RateLimited
                else -> return RelayGroupResult.Transport
            }
        }
        return worst
    }

    /** `GET /inbox/{id}/peek` → pending count. */
    fun peek(inboxId: String, readCap: String): RelayGroupResult<Int> {
        if (!isValidInboxId(inboxId) || !capOk(readCap)) return refused()
        val r = call { http.get("${base()}/inbox/$inboxId/peek", mapOf(H_READ to readCap)) }
        common<Int>(r, setOf(200))?.let { return it }
        val m = obj(r!!) ?: return RelayGroupResult.Transport
        val n = (m["pending"] as? Long)?.takeIf { it in 0..1_000_000L } ?: return RelayGroupResult.Transport
        return RelayGroupResult.Ok(n.toInt())
    }

    /** `DELETE /inbox/{id}` under the read capability (also frees a bound slot, 2.1). */
    fun deleteInbox(inboxId: String, readCap: String): RelayGroupResult<Unit> {
        if (!isValidInboxId(inboxId) || !capOk(readCap)) return refused()
        val r = call { http.delete("${base()}/inbox/$inboxId", mapOf(H_READ to readCap)) }
        if (r != null && r.code in 200..299) return RelayGroupResult.Ok(Unit)
        common<Unit>(r, emptySet())?.let { return it }
        return RelayGroupResult.Transport
    }
}

// ---------------------------------------------------------------------------
// GroupV2Json — a strict, bounded JSON reader for the relay's small group
// answers. One flat object; values are strings, integers (no fraction, no
// exponent, no leading zero), true / false / null, or ONE level of arrays of
// strings / integers. Duplicate keys, trailing bytes, raw control characters in
// strings, nesting deeper than that, or anything over the size / element caps
// reject the WHOLE body (null). Linear and non-recursive (Kotlin/Native safe).
// ---------------------------------------------------------------------------
internal object GroupV2Json {
    const val MAX_KEYS = 32

    fun parseObject(s: String, maxChars: Int, maxArray: Int = 256): Map<String, Any?>? = try {
        if (s.length > maxChars) null else P(s, maxArray).run()
    } catch (_: Exception) {
        null
    }

    /** Canonical, padded standard base64 of at most [maxBytes] bytes; null otherwise. */
    fun decodeBase64Canonical(s: String, maxBytes: Int): ByteArray? {
        if (s.isEmpty() || s.length % 4 != 0 || s.length > ((maxBytes + 2) / 3) * 4) return null
        for (c in s) if (!(c in 'A'..'Z' || c in 'a'..'z' || c in '0'..'9' || c == '+' || c == '/' || c == '=')) return null
        val out = try { decodeBase64(s) } catch (_: Throwable) { return null }
        if (out.isEmpty() || out.size > maxBytes) return null
        return if (encodeBase64(out) == s) out else null
    }

    private class P(val s: String, val maxArray: Int) {
        var i = 0
        fun ws() { while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++ }
        fun expect(c: Char) { if (i >= s.length || s[i] != c) throw IllegalArgumentException(); i++ }

        fun run(): Map<String, Any?>? {
            ws(); expect('{'); ws()
            val out = LinkedHashMap<String, Any?>()
            if (i < s.length && s[i] == '}') { i++; ws(); return if (i == s.length) out else null }
            while (true) {
                ws()
                val k = str()
                if (out.containsKey(k) || out.size >= MAX_KEYS) return null
                ws(); expect(':'); ws()
                out[k] = value(allowArray = true)
                ws()
                if (i >= s.length) return null
                when (s[i]) {
                    ',' -> { i++; continue }
                    '}' -> { i++; break }
                    else -> return null
                }
            }
            ws()
            return if (i == s.length) out else null
        }

        fun value(allowArray: Boolean): Any? {
            if (i >= s.length) throw IllegalArgumentException()
            return when (val c = s[i]) {
                '"' -> str()
                '[' -> if (allowArray) array() else throw IllegalArgumentException()
                't' -> lit("true", true)
                'f' -> lit("false", false)
                'n' -> lit("null", null)
                else -> if (c == '-' || c in '0'..'9') num() else throw IllegalArgumentException()
            }
        }

        fun lit(w: String, v: Any?): Any? {
            if (!s.startsWith(w, i)) throw IllegalArgumentException()
            i += w.length
            return v
        }

        fun num(): Long {
            val start = i
            if (s[i] == '-') i++
            if (i >= s.length) throw IllegalArgumentException()
            if (s[i] == '0') {
                i++
            } else if (s[i] in '1'..'9') {
                while (i < s.length && s[i] in '0'..'9') i++
            } else throw IllegalArgumentException()
            if (i < s.length && (s[i] == '.' || s[i] == 'e' || s[i] == 'E')) throw IllegalArgumentException()
            val t = s.substring(start, i)
            if (t.length > 19) throw IllegalArgumentException()
            return t.toLong()
        }

        fun array(): List<Any?> {
            expect('[')
            ws()
            val out = ArrayList<Any?>()
            if (i < s.length && s[i] == ']') { i++; return out }
            while (true) {
                ws()
                val v = value(allowArray = false)
                if (v != null && v !is String && v !is Long) throw IllegalArgumentException()
                out.add(v)
                if (out.size > maxArray) throw IllegalArgumentException()
                ws()
                if (i >= s.length) throw IllegalArgumentException()
                when (s[i]) {
                    ',' -> { i++; continue }
                    ']' -> { i++; return out }
                    else -> throw IllegalArgumentException()
                }
            }
        }

        fun str(): String {
            expect('"')
            val sb = StringBuilder()
            while (true) {
                if (i >= s.length) throw IllegalArgumentException()
                val c = s[i]
                when {
                    c == '"' -> { i++; return sb.toString() }
                    c == '\\' -> {
                        if (i + 1 >= s.length) throw IllegalArgumentException()
                        when (s[i + 1]) {
                            '"' -> sb.append('"'); '\\' -> sb.append('\\'); '/' -> sb.append('/')
                            'b' -> sb.append('\b'); 'f' -> sb.append('\u000C'); 'n' -> sb.append('\n')
                            'r' -> sb.append('\r'); 't' -> sb.append('\t')
                            'u' -> {
                                if (i + 6 > s.length) throw IllegalArgumentException()
                                val code = s.substring(i + 2, i + 6).toIntOrNull(16) ?: throw IllegalArgumentException()
                                sb.append(code.toChar())
                                i += 4
                            }
                            else -> throw IllegalArgumentException()
                        }
                        i += 2
                    }
                    c.code < 0x20 -> throw IllegalArgumentException()
                    else -> { sb.append(c); i++ }
                }
            }
        }
    }
}
