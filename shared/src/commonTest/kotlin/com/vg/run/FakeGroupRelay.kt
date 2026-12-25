package com.vg.run

import kotlin.random.Random

// ---------------------------------------------------------------------------
// FakeGroupRelay — an in-memory RelayHttp implementing docs/relay-groups-wire.md
// section 2 with the section-4 overrides, in the CHECK ORDER of the aligned
// reference e2e-tests/mock-relay/groups.js (shape checks before the group lookup,
// repeat before version, "greater than stored" versions, settle lost inboxes
// before every group call), plus the inbox calls the v2 manager uses (leased
// retrieve, POST /ack, peek, delete) with lease.js semantics.
//
// Fault injection: drop the response after applying, fail before applying, 429,
// 507, lose an inbox, reorder / duplicate / drop / tamper queued blobs, serve an
// old roster, withhold the roster, tamper with the stored roster, roll the group
// state back by N roster commits (a relay restored from an older snapshot).
//
// Also the test world: phones (each its own InMemoryVault + GroupV2Manager), a
// pairwise control bus, and a shared clock.
// ---------------------------------------------------------------------------

/** RATE_LIMIT_ITEM: a `POST /ack` answered 200 whose every item says 429 (nothing applied), RELAY_SPEC 3.4. */
internal enum class FakeFault { DROP_RESPONSE, FAIL_BEFORE, RATE_LIMIT, STORAGE_FULL, RATE_LIMIT_ITEM }

internal class FakeReq(val method: String, val path: String, val query: String, val headers: Map<String, String>, val body: ByteArray) {
    /** A coarse name for fault targeting: e.g. "POST /group", "PUT roster", "POST post", "GET lease". */
    val op: String = run {
        val p = path.split('/').filter { it.isNotEmpty() }
        when {
            p.isEmpty() -> "$method /"
            p[0] == "ack" -> "POST ack"
            p[0] == "peek" -> "POST batch peek"
            p[0] == "inbox" && p.size == 2 && method == "GET" -> "GET lease"
            p[0] == "inbox" && p.size == 3 && p[2] == "peek" -> "GET peek"
            p[0] == "inbox" && method == "DELETE" -> "DELETE inbox"
            p[0] == "group" && p.size == 1 -> "POST create"
            p[0] == "group" && p.size == 2 && method == "POST" -> "POST post"
            p[0] == "group" && p.size == 2 && method == "GET" -> "GET state"
            p[0] == "group" && p.size == 2 && method == "DELETE" -> "DELETE group"
            p[0] == "group" && p.size >= 3 -> "$method ${p[2]}"
            else -> "$method ?"
        }
    }
}

internal class FakeGroupRelay : RelayHttp {
    companion object {
        const val BASE = "http://relay.test"
        const val MAX_SLOTS = 64
        val GID_RE = Regex("^[A-Za-z0-9_-]{32}$")
        val CAP_RE = Regex("^[A-Za-z0-9_-]{43}$")
    }

    /** [quiet]: posted with `X-No-Push: 1` (RELAY_SPEC 3.2; counted out of a peek's `"loud"`). */
    class Blob(var data: ByteArray, val id: String, var token: String? = null, var leaseUntil: Long = 0, val expiresAt: Long = Long.MAX_VALUE, val quiet: Boolean = false) {
        fun visible(now: Long) = token == null || leaseUntil <= now
    }
    class Inbox(val id: String, var readCap: String) { val blobs = ArrayList<Blob>() }
    class Slot(var state: String = "FREE", var inboxId: String? = null, var memberCap: String? = null, var joinToken: String? = null, var reservedUntil: Long = 0)
    /** A superseded roster (contract 5.1) with the time it was replaced. */
    class Hist(val version: Int, var blob: ByteArray, val replacedAt: Long)
    class Group(var adminCap: String, var version: Int = 0, var roster: ByteArray? = null, var stale: Boolean = false) {
        var slots = Array(MAX_SLOTS) { Slot() }
        /** Oldest first. Part of the group snapshot (so a roll-back rolls it back too). */
        var history = ArrayList<Hist>()
        /** RELAY_SPEC 3.27 charged-byte budgets: window start and bytes, per slot and for the group (RAM, not snapshotted). */
        val slotBytes = HashMap<Int, Pair<Long, Long>>()
        var groupBytes: Pair<Long, Long> = 0L to 0L
        fun copy(): Group = Group(adminCap, version, roster?.copyOf(), stale).also { g ->
            g.slots = Array(MAX_SLOTS) { i -> val s = slots[i]; Slot(s.state, s.inboxId, s.memberCap, s.joinToken, s.reservedUntil) }
            g.history = ArrayList(history.map { Hist(it.version, it.blob.copyOf(), it.replacedAt) })
        }
    }

    val inboxes = HashMap<String, Inbox>()
    val groups = HashMap<String, Group>()
    private val bound = HashMap<String, Pair<String, Int>>()
    /** Per group: a copy after each successful roster commit (and after create), oldest first. */
    private val history = HashMap<String, ArrayList<Group>>()

    var clock: () -> Long = { 0L }
    var rnd = Random(1)
    var inboxMaxBlobs = 200
    var leaseMs = 60_000L
    /** 5.1 drop rules. */
    var maxTtlMs = 7L * 24 * 3600 * 1000
    var maxHistory = 64
    var maxHistoryBytes = 1_048_576
    /** Fault: the relay-wide history pool is full, so replaced rosters of these groups are not kept (the commit still succeeds). */
    val historyNotKept = HashSet<String>()
    var faults: (FakeReq) -> FakeFault? = { null }
    /** Test seam: rewrites the per-item results of a `POST /ack` answer (the HTTP status stays 200). */
    var ackAnswer: (List<String>) -> String = { r -> "{\"v\":1,\"results\":[" + r.joinToString(",") + "]}" }
    /** Test seam: rewrites the lease token in a leased retrieve's answer (the relay keeps the real one, so the blobs stay leased). */
    var leaseAnswerToken: (String) -> String = { it }
    /**
     * RELAY_SPEC 3.5 / 3.6 `"loud"`: null = an older relay (no such field in a peek answer, the
     * default, so every older test pins the behaviour without it). Otherwise it is given
     * (pending, loud) and returns the raw JSON value text written after `"loud":` (a test can
     * answer a malformed value), or null to leave the field out of that answer.
     */
    var peekLoud: ((pending: Int, loud: Int) -> String?)? = null
    /** RELAY_SPEC 3.6: answer `POST /peek` (the batch route; [RouterRelay] forwards it here only when set). */
    var batchPeek = false

    /** The ordinary loud field of a current relay. */
    fun loudOn() { peekLoud = { _, l -> l.toString() } }

    private fun peekItem(box: Inbox): String {
        val vis = box.blobs.filter { it.visible(clock()) }
        val n = vis.size
        val loud = peekLoud?.invoke(n, vis.count { !it.quiet })
        return "\"pending\":$n" + (if (loud != null) ",\"loud\":$loud" else "")
    }
    /** GET roster for these groups answers this (version, blob) instead of the stored one. */
    val serveRoster = HashMap<String, Pair<Int, ByteArray>>()
    /** GET roster for these groups fails at the transport. */
    val withholdRoster = HashSet<String>()
    /**
     * Fault: every group route answers the generic 404 while the inbox routes keep answering
     * (a relay rolled back to a build without group routes, or started without its group store).
     * The group store itself is untouched, so turning this off restores the groups as they were.
     */
    var groupRoutesDown = false
    /**
     * Fault (RELAY_SPEC 3.27, R-M2): the relay started without its group snapshot. Every path that
     * starts with `/group` answers `503 {"error":"groups unavailable"}` before any other check;
     * the inbox routes are unaffected. ([groupRoutesDown] models the state AFTER the operator gave
     * the groups up, or a relay without group routes: the generic 404.)
     */
    var groupsUnavailable = false
    /** RELAY_SPEC 3.27 defaults. */
    var createIntervalMs = 86_400_000L
    var postBytesPerSlot = 2_097_152L
    var postBytesPerGroup = 8_388_608L
    var defaultTtlMs = 86_400_000L
    /** Inbox id → time of its last successful create (RAM only, like the relay). */
    private val lastCreate = HashMap<String, Long>()
    var requests = 0
    val log = ArrayList<String>()
    var postsApplied = 0
    /** Applied posts sent WITHOUT `X-No-Push` (texts, screenshot and leaving notices). */
    var loudPostsApplied = 0

    private fun b64url(n: Int): String = encodeBase64Url(rnd.nextBytes(n))
    private fun isCap(v: String?) = v != null && CAP_RE.matches(v)
    private fun json(code: Int, body: String) = HttpResult(code, body, code in 200..299)
    private fun reject() = json(404, "{\"error\":\"request rejected\"}")

    // ------------------------------------------------------------ test API

    fun mintInbox(): GroupV2MintedInbox {
        val id = b64url(24).take(32)
        val rc = b64url(32)
        inboxes[id] = Inbox(id, rc)
        return GroupV2MintedInbox(id, rc)
    }

    /** The relay loses an inbox (deleted / expired): its slot is freed and `stale` set before the next group call. */
    fun loseInbox(id: String) { inboxes.remove(id) }

    fun expireLeases() { for (b in inboxes.values) for (x in b.blobs) x.token = null }

    fun queued(id: String): Int = inboxes[id]?.blobs?.size ?: -1

    fun shuffleInbox(id: String, r: Random) { inboxes[id]?.blobs?.shuffle(r) }

    fun duplicateInbox(id: String) {
        val b = inboxes[id] ?: return
        val dup = b.blobs.map { Blob(it.data.copyOf(), b64url(16).take(22), quiet = it.quiet) }
        b.blobs.addAll(dup)
    }

    fun dropFromInbox(id: String, index: Int) { inboxes[id]?.blobs?.let { if (index in it.indices) it.removeAt(index) } }

    fun tamperInbox(id: String, which: (Int) -> Boolean = { true }) {
        inboxes[id]?.blobs?.forEachIndexed { i, b -> if (which(i)) { val d = b.data.copyOf(); d[d.size - 1] = (d[d.size - 1].toInt() xor 1).toByte(); b.data = d } }
    }

    fun tamperStoredRoster(gid: String) {
        val g = groups[gid] ?: return
        val r = g.roster?.copyOf() ?: return
        r[r.size / 2] = (r[r.size / 2].toInt() xor 0x40).toByte()
        g.roster = r
    }

    fun rosterHistory(gid: String): List<Pair<Int, ByteArray>> = history[gid].orEmpty().mapNotNull { g -> g.roster?.let { g.version to it } }

    /** Restores the group to its state [commits] roster commits ago (a periodic snapshot reloaded after a crash). */
    fun rollback(gid: String, commits: Int) {
        val h = history[gid] ?: error("no history")
        val idx = h.size - 1 - commits
        require(idx >= 0) { "not that much history" }
        val g = h[idx].copy()
        for (i in h.size - 1 downTo idx + 1) h.removeAt(i)
        // Rebuild the binding (in memory) from the restored file.
        bound.entries.removeAll { it.value.first == gid }
        groups[gid] = g
        g.slots.forEachIndexed { n, s -> if (s.inboxId != null) bound[s.inboxId!!] = gid to n }
    }

    fun state(gid: String): Group? = groups[gid]

    /** Fault: the relay lost its roster history early (every superseded roster below [keepFrom] is gone). */
    fun dropHistory(gid: String, keepFrom: Int = Int.MAX_VALUE) { groups[gid]?.history?.removeAll { it.version < keepFrom } }

    /** Fault: tamper with one superseded roster still served from history. */
    fun tamperHistory(gid: String, version: Int) {
        val h = groups[gid]?.history?.firstOrNull { it.version == version } ?: error("no such history entry")
        val b = h.blob.copyOf(); b[b.size / 2] = (b[b.size / 2].toInt() xor 0x40).toByte(); h.blob = b
    }

    private fun pruneHistory(g: Group) {
        val now = clock()
        g.history.removeAll { now - it.replacedAt >= maxTtlMs }
        while (g.history.size > maxHistory) g.history.removeAt(0)
        while (g.history.sumOf { it.blob.size } > maxHistoryBytes) g.history.removeAt(0)
    }

    // ------------------------------------------------------------ RelayHttp

    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = handle("POST", url, headers, body, contentType)
    override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int) = handle("PUT", url, headers, body, contentType)
    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int) = handle("GET", url, headers, ByteArray(0), null)
    override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int) = handle("DELETE", url, headers, ByteArray(0), null)

    private fun handle(method: String, url: String, rawHeaders: Map<String, String>, body: ByteArray, contentType: String?): HttpResult {
        requests++
        require(url.startsWith(BASE)) { "wrong base" }
        val rest = url.removePrefix(BASE)
        val q = rest.indexOf('?')
        val path = if (q >= 0) rest.substring(0, q) else rest
        val query = if (q >= 0) rest.substring(q + 1) else ""
        val h = rawHeaders.mapKeys { it.key.lowercase() }.toMutableMap()
        if (contentType != null) h["content-type"] = contentType
        val req = FakeReq(method, path, query, h, body)
        log.add(req.op)
        when (faults(req)) {
            FakeFault.FAIL_BEFORE -> return HttpResult(-1, null, false)
            FakeFault.RATE_LIMIT -> return json(429, "{\"error\":\"cap rate limited\"}")
            FakeFault.STORAGE_FULL -> return json(507, "{\"error\":\"server group limit reached\"}")
            FakeFault.DROP_RESPONSE -> { route(req); return HttpResult(-1, null, false) }
            FakeFault.RATE_LIMIT_ITEM -> {
                val ids = Regex("\\{\"id\":\"([^\"]+)\"").findAll(body.decodeToString()).map { it.groupValues[1] }.toList()
                return json(200, "{\"v\":1,\"results\":[" + ids.joinToString(",") { "{\"id\":\"$it\",\"status\":429}" } + "]}")
            }
            null -> Unit
        }
        return route(req)
    }

    private fun route(r: FakeReq): HttpResult {
        val p = r.path.split('/').filter { it.isNotEmpty() }
        if (p.isNotEmpty() && p[0] == "inbox") return inbox(r, p)
        if (p.size == 1 && p[0] == "ack" && r.method == "POST") return ack(r)
        if (p.size == 1 && p[0] == "peek" && r.method == "POST" && batchPeek) return batchPeekAnswer(r)
        if (p.isNotEmpty() && p[0] == "group") {
            if (groupsUnavailable) return json(503, "{\"error\":\"groups unavailable\"}")
            if (groupRoutesDown) return reject()
            return group(r, p).also { dropEmptyGroups() }
        }
        return reject()
    }

    // ------------------------------------------------------------ inboxes

    private fun inbox(r: FakeReq, p: List<String>): HttpResult {
        val box = inboxes[p.getOrNull(1) ?: return reject()]
        if (box == null || r.headers["x-read-capability"] != box.readCap) return reject()
        box.blobs.removeAll { it.expiresAt <= clock() }
        return when {
            p.size == 2 && r.method == "GET" && r.query == "lease=1" -> {
                val vis = box.blobs.filter { it.visible(clock()) }
                if (vis.isEmpty()) json(200, "{\"blobs\":[],\"ids\":[],\"token\":\"\"}") else {
                    val tok = b64url(16).take(22)
                    for (b in vis) { b.token = tok; b.leaseUntil = clock() + leaseMs }
                    json(200, "{\"blobs\":[" + vis.joinToString(",") { "\"" + encodeBase64(it.data) + "\"" } + "],\"ids\":[" +
                        vis.joinToString(",") { "\"" + it.id + "\"" } + "],\"token\":\"" + leaseAnswerToken(tok) + "\"}")
                }
            }
            p.size == 3 && p[2] == "peek" && r.method == "GET" -> json(200, "{${peekItem(box)}}")
            p.size == 2 && r.method == "DELETE" -> { inboxes.remove(box.id); onInboxDeleted(box.id); dropEmptyGroups(); HttpResult(204, "", true) }
            // Ordinary read-capability rotation (RELAY_SPEC): the old capability stops at once.
            p.size == 3 && p[2] == "read-capability" && r.method == "PUT" -> {
                val n = r.headers["x-new-read-capability"]
                if (!isCap(n)) reject() else { box.readCap = n!!; json(200, "{\"rotated\":true}") }
            }
            else -> reject()
        }
    }

    /** RELAY_SPEC 3.6: one result per item in request order; an inbox this fake does not hold (or a wrong cap) is `status: 404`. */
    private fun batchPeekAnswer(r: FakeReq): HttpResult {
        val item = Regex("\\{\"id\":\"([^\"]+)\",\"rc\":\"([^\"]+)\"\\}")
        val results = item.findAll(r.body.decodeToString()).map { m ->
            val (id, rc) = m.destructured
            val box = inboxes[id]
            if (box == null || box.readCap != rc) "{\"id\":\"$id\",\"status\":404}" else {
                box.blobs.removeAll { it.expiresAt <= clock() }
                "{\"id\":\"$id\",${peekItem(box)}}"
            }
        }.toList()
        return json(200, "{\"v\":1,\"results\":[" + results.joinToString(",") + "]}")
    }

    private fun ack(r: FakeReq): HttpResult {
        val s = r.body.decodeToString()
        val item = Regex("\\{\"id\":\"([^\"]+)\",\"rc\":\"([^\"]+)\",\"token\":\"([^\"]+)\",\"delete\":\\[([^\\]]*)\\]\\}")
        // RELAY_SPEC 3.4: always 200, one result per item in request order.
        val results = ArrayList<String>()
        for (m in item.findAll(s)) {
            val (id, rc, tok, del) = m.destructured
            val box = inboxes[id]
            if (box == null || box.readCap != rc) { results.add("{\"id\":\"$id\",\"status\":404}"); continue }
            val ids = Regex("\"([^\"]+)\"").findAll(del).map { it.groupValues[1] }.toSet()
            val before = box.blobs.size
            box.blobs.removeAll { it.id in ids }
            var released = 0
            for (b in box.blobs) if (b.token == tok) { b.token = null; released++ }
            results.add("{\"id\":\"$id\",\"deleted\":${before - box.blobs.size},\"released\":$released}")
        }
        return json(200, ackAnswer(results))
    }

    // ------------------------------------------------------------ groups

    private fun onInboxDeleted(id: String) {
        val b = bound[id] ?: return
        val g = groups[b.first] ?: run { bound.remove(id); return }
        if (g.slots[b.second].state == "ACTIVE") g.stale = true
        freeSlot(g, b.second)
    }

    private fun freeSlot(g: Group, n: Int) {
        g.slots[n].inboxId?.let { bound.remove(it) }
        g.slots[n] = Slot()
    }

    /** RELAY_SPEC 3.27 (R-H2): a group with no RESERVED / JOINED / ACTIVE slot is removed at once, history and all. */
    private fun dropEmptyGroups() {
        val now = clock()
        val gone = groups.filter { (_, g) -> g.slots.all { it.state == "FREE" || (it.state == "RESERVED" && it.reservedUntil <= now) } }.keys
        for (gid in gone) {
            val g = groups.remove(gid) ?: continue
            g.slots.forEach { s -> s.inboxId?.let { bound.remove(it) } }
            groupsRemoved++
        }
    }

    /** Groups removed because they held no slot (RELAY_SPEC 3.27). */
    var groupsRemoved = 0

    private fun settleGoneInboxes() {
        for (g in groups.values) g.slots.forEachIndexed { n, s ->
            val id = s.inboxId ?: return@forEachIndexed
            if (inboxes.containsKey(id)) return@forEachIndexed
            if (s.state == "ACTIVE") g.stale = true
            freeSlot(g, n)
        }
    }

    private fun parseSlot(s: String?): Int =
        if (s != null && Regex("^(0|[1-9][0-9]?)$").matches(s) && s.toInt() < MAX_SLOTS) s.toInt() else -1

    private fun memberSlot(g: Group, h: Map<String, String>, states: List<String>): Int {
        val n = parseSlot(h["x-group-slot"])
        if (n < 0 || !isCap(h["x-member-capability"])) return -1
        val s = g.slots[n]
        return if (s.state in states && h["x-member-capability"] == s.memberCap) n else -1
    }

    private fun adminOk(g: Group, h: Map<String, String>) = isCap(h["x-group-capability"]) && h["x-group-capability"] == g.adminCap

    private fun snap(gid: String) { history.getOrPut(gid) { ArrayList() }.add(groups[gid]!!.copy()) }

    private fun list(g: Group, st: String) = g.slots.indices.filter { g.slots[it].state == st }.joinToString(",")

    private fun group(r: FakeReq, p: List<String>): HttpResult {
        settleGoneInboxes()
        dropEmptyGroups()
        val h = r.headers
        if (p.size == 1 && r.method == "POST") {
            val inboxId = h["x-inbox-id"]
            val box = inboxId?.let { inboxes[it] }
            if (box == null || h["x-read-capability"] != box.readCap) return reject()
            val ac = h["x-new-group-capability"]; val mc = h["x-new-member-capability"]
            if (!isCap(ac) || !isCap(mc)) return reject()
            val prior = bound[inboxId]
            if (prior != null) {
                val pg = groups[prior.first]
                return if (pg != null && prior.second == 0 && ac == pg.adminCap && mc == pg.slots[0].memberCap)
                    json(201, "{\"groupId\":\"${prior.first}\",\"slot\":0,\"expiresAt\":1}") else json(409, "{\"error\":\"inbox already bound\"}")
            }
            // RELAY_SPEC 3.27: one create per inbox per day, told only to the inbox's owner.
            val last = lastCreate[inboxId]
            if (last != null && clock() - last < createIntervalMs) return json(429, "{\"error\":\"cap rate limited\"}")
            lastCreate[inboxId] = clock()
            val gid = b64url(24).take(32)
            val g = Group(ac!!)
            g.slots[0] = Slot("ACTIVE", inboxId, mc)
            groups[gid] = g
            bound[inboxId] = gid to 0
            snap(gid)
            return json(201, "{\"groupId\":\"$gid\",\"slot\":0,\"expiresAt\":1}")
        }
        val gid = p[1]
        if (!GID_RE.matches(gid)) return reject()
        val g = groups[gid]
        g?.slots?.forEachIndexed { n, s -> if (s.state == "RESERVED" && s.reservedUntil <= clock()) freeSlot(g, n) }
        val sub = p.getOrNull(2) ?: ""
        val arg = p.getOrNull(3)
        when {
            sub == "slot" && arg == null && r.method == "POST" -> {
                val jt = h["x-new-join-token"]
                if (g == null || !adminOk(g, h) || !isCap(jt)) return reject()
                val again = g.slots.indexOfFirst { (it.state == "RESERVED" || it.state == "JOINED") && it.joinToken == jt }
                if (again >= 0) return json(201, "{\"slot\":$again,\"expiresAt\":${g.slots[again].reservedUntil}}")
                val n = g.slots.indexOfFirst { it.state == "FREE" }
                if (n < 0) return json(409, "{\"error\":\"group full\"}")
                g.slots[n] = Slot("RESERVED", null, null, jt, clock() + 7L * 24 * 3600 * 1000)
                return json(201, "{\"slot\":$n,\"expiresAt\":${g.slots[n].reservedUntil}}")
            }
            sub == "slot" && arg != null && r.method == "DELETE" -> {
                val n = parseSlot(arg)
                if (g == null || !adminOk(g, h) || n < 0) return reject()
                if (g.slots[n].state == "ACTIVE") return json(409, "{\"error\":\"slot active\"}")
                freeSlot(g, n)
                return HttpResult(204, "", true)
            }
            sub == "join" && arg == null && r.method == "POST" -> {
                if (r.body.size > 1024) return json(413, "{\"error\":\"payload too large\"}")
                val b = GroupV2Json.parseObject(r.body.decodeToString(), 2048) ?: return json(400, "{\"error\":\"request rejected\"}")
                val slot = b["slot"] as? Long
                if (b["v"] != 1L || slot == null || listOf("jt", "inboxId", "rc", "mc").any { b[it] !is String }) return json(400, "{\"error\":\"request rejected\"}")
                val jt = b["jt"] as String; val ib = b["inboxId"] as String; val rc = b["rc"] as String; val mc = b["mc"] as String
                if (g == null || slot !in 0 until MAX_SLOTS || !isCap(jt) || !isCap(mc) || !isCap(rc)) return reject()
                val s = g.slots[slot.toInt()]
                val box = inboxes[ib]
                if (box == null || rc != box.readCap || s.joinToken == null || jt != s.joinToken) return reject()
                if (s.state == "JOINED" || s.state == "ACTIVE") return if (s.inboxId == ib && mc == s.memberCap) json(200, "{\"joined\":true}") else reject()
                if (s.state != "RESERVED") return reject()
                if (bound.containsKey(ib)) return json(409, "{\"error\":\"inbox already bound\"}")
                g.slots[slot.toInt()] = Slot("JOINED", ib, mc, s.joinToken, s.reservedUntil)
                bound[ib] = gid to slot.toInt()
                return json(200, "{\"joined\":true}")
            }
            sub == "roster" && arg == null && r.method == "PUT" -> {
                if (!isCap(h["x-group-capability"])) return reject()
                if (r.body.size > 98_304) return json(413, "{\"error\":\"payload too large\"}")
                val b = GroupV2Json.parseObject(r.body.decodeToString(), 200_000, 64) ?: return json(400, "{\"error\":\"request rejected\"}")
                val version = b["version"] as? Long
                val slots = (b["slots"] as? List<*>)?.map { it as? Long }
                val rs = b["roster"] as? String
                val blob = rs?.let { GroupV2Json.decodeBase64Canonical(it, 49_152) }
                if (b["v"] != 1L || version == null || version < 1 || version > Int.MAX_VALUE || slots == null || slots.isEmpty() ||
                    slots.any { it == null || it !in 0 until MAX_SLOTS } || slots.toSet().size != slots.size || blob == null) {
                    return json(400, "{\"error\":\"request rejected\"}")
                }
                if (g == null || !adminOk(g, h)) return reject()
                val v = version.toInt()
                if (v == g.version && g.roster?.contentEquals(blob) == true) return json(200, "{\"version\":$v}")
                if (v <= g.version) return json(409, "{\"error\":\"version conflict\",\"version\":${g.version}}")
                val bad = slots.firstOrNull { g.slots[it!!.toInt()].state != "JOINED" && g.slots[it.toInt()].state != "ACTIVE" }
                if (bad != null) return json(409, "{\"error\":\"slot not joined\",\"slot\":$bad}")
                val listed = slots.map { it!!.toInt() }.toSet()
                for (n in 0 until MAX_SLOTS) {
                    if (n in listed) g.slots[n].state = "ACTIVE" else if (g.slots[n].state == "ACTIVE") freeSlot(g, n)
                }
                if (gid !in historyNotKept) g.roster?.let { g.history.add(Hist(g.version, it, clock())) }
                g.version = v; g.roster = blob; g.stale = false
                pruneHistory(g)
                snap(gid)
                return json(200, "{\"version\":$v}")
            }
            (sub == "roster" || sub == "") && arg == null && r.method == "GET" -> {
                // 5.1 (amended): a malformed `?version=` (or the parameter twice) is a 400, but only after
                // the group id and the capability headers passed their shape checks (else the generic 404).
                var rosterVersion: Int? = null
                if (sub == "roster") {
                    val hdrOk = if (h.containsKey("x-group-capability")) isCap(h["x-group-capability"])
                        else parseSlot(h["x-group-slot"]) >= 0 && isCap(h["x-member-capability"])
                    if (!hdrOk) return reject()
                    rosterVersion = when {
                        r.query.isEmpty() -> 0
                        Regex("^version=[1-9][0-9]{0,9}$").matches(r.query) && r.query.removePrefix("version=").toLong() <= Int.MAX_VALUE ->
                            r.query.removePrefix("version=").toInt()
                        else -> return json(400, "{\"error\":\"request rejected\"}")
                    }
                }
                val asAdmin = h.containsKey("x-group-capability")
                val admin = g != null && asAdmin && adminOk(g, h)
                if (g == null || (if (asAdmin) !admin else memberSlot(g, h, listOf("JOINED", "ACTIVE")) < 0)) return reject()
                if (sub == "roster") {
                    if (gid in withholdRoster) return HttpResult(-1, null, false)
                    pruneHistory(g)
                    val current = g.version
                    val oldest = g.history.firstOrNull()?.version ?: current
                    val req = rosterVersion!!
                    // With a version: the LOWEST held version >= req; empty only when req > current.
                    val (v, blob) = when {
                        req == 0 -> serveRoster[gid] ?: (g.version to g.roster)
                        req > g.version -> req to null
                        else -> g.history.firstOrNull { it.version >= req }?.let { it.version to it.blob } ?: (g.version to g.roster)
                    }
                    return json(200, "{\"version\":$v,\"roster\":\"${blob?.let { encodeBase64(it) } ?: ""}\",\"current\":$current,\"oldest\":$oldest}")
                }
                return json(200, "{\"version\":${g.version},\"active\":[${list(g, "ACTIVE")}],\"joined\":[${list(g, "JOINED")}]," +
                    "\"reserved\":[${if (admin) list(g, "RESERVED") else ""}],\"stale\":${g.stale},\"expiresAt\":1}")
            }
            sub == "" && arg == null && r.method == "POST" -> {
                if (parseSlot(h["x-group-slot"]) < 0 || !isCap(h["x-member-capability"])) return reject()
                if (r.body.size > 16_384) return json(413, "{\"error\":\"payload too large\"}")
                val vs = h["x-roster-version"]
                val version = if (vs != null && Regex("^(0|[1-9][0-9]{0,9})$").matches(vs) && vs.toLong() <= Int.MAX_VALUE) vs.toInt() else -1
                if (version < 0) return json(400, "{\"error\":\"request rejected\"}")
                if (r.body.isEmpty()) return json(400, "{\"error\":\"empty body\"}")
                val from = if (g != null) memberSlot(g, h, listOf("ACTIVE")) else -1
                if (from < 0) return reject()
                if (version != g!!.version) return json(409, "{\"error\":\"roster version\",\"version\":${g.version}}")
                // RELAY_SPEC 3.27 charged-byte budgets: size x other ACTIVE slots, both must have room.
                val recipients = g.slots.indices.count { it != from && g.slots[it].state == "ACTIVE" }
                val charge = r.body.size.toLong() * recipients
                if (charge > 0) {
                    val win = clock() / 60_000L
                    val sb = g.slotBytes[from]?.takeIf { it.first == win }?.second ?: 0L
                    val gb = g.groupBytes.takeIf { it.first == win }?.second ?: 0L
                    if (sb + charge > postBytesPerSlot || gb + charge > postBytesPerGroup) return json(429, "{\"error\":\"cap rate limited\"}")
                    g.slotBytes[from] = win to (sb + charge)
                    g.groupBytes = win to (gb + charge)
                }
                // RELAY_SPEC 3.27: a group post lives at most the default lifetime (a larger ttl is lowered).
                val ttlMs = Regex("(?:^|&)ttl=([0-9]{1,9})(?:&|$)").find(r.query)?.groupValues?.get(1)?.toLong()?.times(1000L)
                val lifetime = minOf(ttlMs ?: defaultTtlMs, defaultTtlMs)
                var delivered = 0; var skipped = 0
                g.slots.forEachIndexed { n, s ->
                    if (n == from || s.state != "ACTIVE") return@forEachIndexed
                    val box = inboxes[s.inboxId]
                    if (box == null) { skipped++; return@forEachIndexed }
                    if (box.blobs.size >= inboxMaxBlobs) { skipped++; return@forEachIndexed }
                    box.blobs.add(Blob(r.body.copyOf(), b64url(16).take(22), expiresAt = clock() + lifetime, quiet = h["x-no-push"] == "1"))
                    delivered++
                }
                postsApplied++
                if (h["x-no-push"] != "1") loudPostsApplied++
                return json(202, "{\"stored\":true,\"delivered\":$delivered,\"skipped\":$skipped,\"version\":${g.version}}")
            }
            sub == "member" && arg != null && r.method == "DELETE" -> {
                val n = parseSlot(arg)
                val sent = h["x-group-slot"]
                val s = if (g != null && n >= 0) g.slots[n] else null
                if (s == null || (sent != null && parseSlot(sent) != n) || !isCap(h["x-member-capability"]) ||
                    s.state !in listOf("JOINED", "ACTIVE") || h["x-member-capability"] != s.memberCap) return reject()
                if (s.state == "ACTIVE") g!!.stale = true
                freeSlot(g!!, n)
                return HttpResult(204, "", true)
            }
            sub == "admin-capability" && arg == null && r.method == "PUT" -> {
                val next = h["x-new-group-capability"]
                if (g == null || !adminOk(g, h) || !isCap(next)) return reject()
                g.adminCap = next!!
                return json(200, "{\"rotated\":true}")
            }
            sub == "" && arg == null && r.method == "DELETE" -> {
                if (g == null || !adminOk(g, h)) return reject()
                for (n in 0 until MAX_SLOTS) freeSlot(g, n)
                groups.remove(gid)
                return HttpResult(204, "", true)
            }
        }
        return reject()
    }
}

// ---------------------------------------------------------------------------
// The test world: phones, a pairwise control bus, one clock.
// ---------------------------------------------------------------------------

/** Phones create and accept Rún 3.0 format-8 groups (the only kind). */
internal class GroupV2World(seed: Int = 1) {
    val relay = FakeGroupRelay()
    var now = 1_700_000_000_000L
    val phones = LinkedHashMap<String, GroupV2Phone>()
    val bus = ArrayList<BusMsg>()
    val rnd = Random(seed)

    class BusMsg(val to: String, val fromContact: String, val gid: String, val kind: String, val body: String)

    /** Fault: a pairwise control for which this answers true is lost on the way (the sender saw it accepted). */
    var dropControl: (BusMsg) -> Boolean = { false }
    var controlsDropped = 0

    init {
        relay.clock = { now }
        relay.rnd = Random(seed + 1000)
    }

    fun phone(name: String): GroupV2Phone = phones.getOrPut(name) { GroupV2Phone(this, name) }

    fun phones(vararg names: String) = names.map { phone(it) }

    fun contactId(owner: String, peer: String) = "c-$owner-$peer"

    /**
     * Pairs two phones (contract 6.2 / 6.3 need real contacts): each vault gets a contact row for
     * the other, alias = the other's name, and both rows hold the SAME pairing secret (as a real
     * pairing does). Idempotent. [GroupV2Phone.contactOf] pairs on first use.
     */
    fun pair(a: GroupV2Phone, b: GroupV2Phone) {
        if (a === b) return
        val secret = sha256("test-pair|${minOf(a.name, b.name)}|${maxOf(a.name, b.name)}".encodeToByteArray())
        for ((me, other) in listOf(a to b, b to a)) {
            val cid = contactId(me.name, other.name)
            if (me.vault.getContact(cid) == null) {
                me.vault.insertContact(ContactRecord(cid, secret.copyOf(), 1, other.name, 0L))
            }
        }
    }

    /** Removes [owner]'s contact row for [peer] (the pairing is forgotten on that phone only). */
    fun unpair(owner: GroupV2Phone, peer: GroupV2Phone) { owner.vault.deleteContact(contactId(owner.name, peer.name)) }

    /** Delivers every queued pairwise control (in order, including those sent while delivering). */
    fun deliver(max: Int = 10_000) {
        var n = 0
        while (bus.isNotEmpty() && n < max) {
            val m = bus.removeAt(0)
            if (dropControl(m)) { controlsDropped++; n++; continue }
            phones[m.to]?.mgr?.onControl(m.fromContact, m.gid, m.kind, m.body)
            n++
        }
    }

    /** Admin creates a group with [members], every member accepts, every roster lands. Returns the group id. */
    fun formGroup(admin: GroupV2Phone, members: List<GroupV2Phone>, name: String = "Group"): String {
        val r = admin.mgr.create(name, members.map { admin.contactOf(it) })
        check(r.status == GroupV2CreateStatus.CREATED) { "create: ${r.status}" }
        val gid = r.groupId!!
        deliver()
        for (m in members) {
            check(m.mgr.acceptInvite(gid) in setOf(GroupV2OpResult.OK, GroupV2OpResult.PENDING)) { "accept failed" }
            deliver()
        }
        settle(gid)
        return gid
    }

    /**
     * Contract 6.3: every phone holding [gid] drains, the asks are answered (the clock moves past
     * the 10-minute answer limit and past any running re-send gap: an answer goes out through the
     * sweep's one-group-per-gap pass), and the answers are drained — the tags have crossed and
     * nothing silent is left queued. Use before a test counts queued blobs.
     */
    fun settleTags(gid: String) {
        val members = phones.values.filter { it.mgr.isV2(gid) }
        repeat(3) {
            for (p in members) p.drain(gid)
            now += GroupV2Manager.TAG_GAP_MAX_MS + 1
            for (p in members) p.mgr.sweepAll()
            settle(gid)
        }
        for (p in members) p.drain(gid)
    }

    /** Refresh every phone holding [gid] a few times (rosters land, joiners activate). */
    fun settle(gid: String, rounds: Int = 3) {
        repeat(rounds) {
            for (p in phones.values) if (p.mgr.isV2(gid)) p.mgr.refresh(gid)
            deliver()
        }
    }
}

/** An in-memory vault whose `_meta` writes can be made to throw (iOS: a locked keybag). */
internal class FlakyVault : InMemoryVault() {
    var failPuts = 0
    /** Reads of a key for which this answers true throw (the store cannot be read just now). */
    var failGets: (String) -> Boolean = { false }
    /** Called after every successful `_meta` write (a test can interleave another write there). */
    var onPut: (String) -> Unit = {}
    override fun putMeta(key: String, value: String) {
        if (failPuts > 0) { failPuts--; throw IllegalStateException("vault locked") }
        super.putMeta(key, value)
        onPut(key)
    }
    override fun getMeta(key: String): String? {
        if (failGets(key)) throw IllegalStateException("vault not readable")
        return super.getMeta(key)
    }
    /** The `_meta` key scan throws (the store cannot be listed just now). */
    var failKeyScan = false
    /** Keys left out of the scan without an error (the iOS bridge's answer to a failed query). */
    var hideFromScan: (String) -> Boolean = { false }
    override fun metaKeys(): List<String> {
        if (failKeyScan) throw IllegalStateException("vault not readable")
        return super.metaKeys().filterNot(hideFromScan)
    }
    /** Deletes of a key for which this answers true throw (the store cannot be written just now). */
    var failDelete: (String) -> Boolean = { false }
    override fun deleteMeta(key: String) {
        if (failDelete(key)) throw IllegalStateException("vault locked")
        super.deleteMeta(key)
    }
    /** When true, a throw inside [withTransaction] puts `_meta` back as it was (as both real stores do). */
    var transactional = false
    override fun withTransaction(block: () -> Unit) {
        if (!transactional) return super.withTransaction(block)
        val before = meta.toMap()
        try { block() } catch (e: Throwable) { meta.clear(); meta.putAll(before); throw e }
    }
}

internal class GroupV2Phone(val world: GroupV2World, val name: String) {
    val vault = FlakyVault()
    var mintFails = false
    var controlFails = false
    var killAt: String? = null
    /** Kill on the n-th time [killAt] is reached. */
    var killHit = 1
    val api = RelayGroupApi(world.relay) { FakeGroupRelay.BASE }
    val host = object : GroupV2Host {
        override fun mintDeliveryInbox(): GroupV2MintedInbox? = if (mintFails) null else world.relay.mintInbox()
        override fun sendControl(contactId: String, groupId: String, kind: String, body: String): Boolean {
            if (controlFails) return false
            val peer = contactId.removePrefix("c-$name-")
            world.bus.add(GroupV2World.BusMsg(peer, world.contactId(peer, name), groupId, kind, body))
            return true
        }
        override fun now(): Long = world.now
    }
    var mgr: GroupV2Manager = newManager()

    /** Received texts per group: dedupeId → text, and per-session duplicates seen. */
    val received = HashMap<String, MutableMap<String, String>>()
    /** First-seen texts per group in the order the drains surfaced them. */
    val drainOrder = HashMap<String, MutableList<String>>()
    var sessionDuplicates = 0
    private var sessionSeen = HashSet<String>()

    /** Test seam: the manager's secure random source (null = the real one); read at each call, survives [kill]. */
    var random: ((Int) -> ByteArray)? = null

    private fun newManager(): GroupV2Manager = GroupV2Manager(vault, api, host, { n -> random?.invoke(n) ?: generateSecureRandom(n) }).also { m ->
        m.checkpoint = { p -> if (p == killAt && --killHit <= 0) { killAt = null; throw GroupV2KillSignal(p) } }
    }

    /** This phone's contact id for [other]; pairs the two on first use (see [GroupV2World.pair]). */
    fun contactOf(other: GroupV2Phone): String { world.pair(this, other); return world.contactId(name, other.name) }

    /**
     * A format-8 hand-off to [toSlot] carried through: `transferAdmin` freezes and sends the values
     * (PENDING), the pairwise bus brings them to the successor and its acknowledgement back, which
     * seals and commits the hand-off roster (OK; a later call finishes it if that did not). Delivers whatever else is queued too.
     */
    fun handOff(gid: String, toSlot: Int, rounds: Int = 4): GroupV2OpResult {
        var r = mgr.transferAdmin(gid, toSlot)
        var i = 0
        while (r == GroupV2OpResult.PENDING && i++ < rounds) {
            world.deliver()
            // The acknowledgement usually carries the hand-off through at once (sealed and PUT).
            if (mgr.memberNames(gid).firstOrNull { it.isSelf }?.isAdmin == false) return GroupV2OpResult.OK
            r = mgr.transferAdmin(gid, toSlot)
        }
        return r
    }

    /**
     * The member names as this phone shows them (contract 6.2), the own entry as this phone's name
     * (screens show "You"; the drawn rule would give "Member N").
     */
    fun names(gid: String): Set<String> = mgr.memberNames(gid).map { if (it.isSelf) name else it.name }.toSet()

    /** Introductions this phone's admin role would start: (group, contactA, pubA, contactB, pubB). */
    val introsStarted = ArrayList<List<Any>>()

    /** A process death: RAM gone, a fresh manager over the same vault, leases this phone held expire. */
    fun kill() {
        mgr = newManager()
        sessionSeen = HashSet()
        world.relay.expireLeases()
    }

    /** Runs [block]; a kill signal at [point] simulates the process dying there. True if it died. */
    fun runKilledAt(point: String, hit: Int = 1, block: () -> Unit): Boolean {
        killAt = point
        killHit = hit
        val died = try { block(); false } catch (k: GroupV2KillSignal) { true }
        killAt = null
        if (died) kill()
        return died
    }

    /** Screen-style drain: show (record), then commit. Returns texts newly seen. */
    fun drain(gid: String, commit: Boolean = true): List<String> {
        val out = ArrayList<String>()
        repeat(20) {
            val p = mgr.drainPending(gid)
            val msgs = p.result.messages
            for (m in msgs) {
                val map = received.getOrPut(gid) { HashMap() }
                val prev = map[m.dedupeId]
                check(prev == null || prev == m.text) { "conflicting text for one id" }
                if (!sessionSeen.add(gid + m.dedupeId)) sessionDuplicates++
                if (prev == null) { out.add(m.text); drainOrder.getOrPut(gid) { ArrayList() }.add(m.text) }
                map[m.dedupeId] = m.text
            }
            if (commit) p.commit() else p.abandon()
            if (msgs.isEmpty() && p.result.events.isEmpty()) return out
        }
        return out
    }

    /** True when this phone's delivery inbox for [gid] is bound to an ACTIVE slot at the relay. */
    fun activeAt(gid: String): Boolean {
        val ib = mgr.deliveryInboxes().firstOrNull { it.groupId == gid && it.role == GroupV2InboxRole.MEMBER }?.inboxId ?: return false
        return world.relay.state(gid)?.slots?.any { it.state == "ACTIVE" && it.inboxId == ib } == true
    }

    fun texts(gid: String): Set<String> = received[gid]?.values?.toSet() ?: emptySet()
    fun textList(gid: String): List<String> = received[gid]?.values?.toList() ?: emptyList()
}
