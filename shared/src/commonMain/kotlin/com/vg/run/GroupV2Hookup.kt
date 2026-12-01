package com.vg.run

// ---------------------------------------------------------------------------
// Relay groups (v2) hook-up: the glue between GroupManager (the one entry point
// both platforms call) and GroupV2Manager. Contract: docs/relay-groups-wire.md
// (section 5 wins over 2-4); plan: docs/plan-relay-groups-2026-11-27.md.
//
//  * GroupV2Presence  — "is this group id a relay group?" from the vault record.
//  * GroupV1VaultView — the vault as the OLD group code sees it: relay groups are
//    invisible to it (their member rows mostly have no contact, which the v1 code
//    would treat as "resolution in flight" forever) and it cannot write them.
//  * MessageManagerGroupV2Host / SessionGroupRelayHttp — the v2 manager's host and
//    relay transport, both over the session's (gated) MessageManager provider, so
//    the move freeze stops them exactly like every v1 path.
//  * groupV2InboundInboxes — the delivery inboxes for the push surface.
//  * GroupV2MoveRotation — the post-move read-capability rotation of the
//    delivery inboxes (they have no inbox_ids row, so the ordinary pass skips them).
//
// No identifier, capability, key or nickname in any log line.
// ---------------------------------------------------------------------------

/**
 * Relay-group presence by group id, from the v2 record key (`grp_v2s:<gid>`).
 * Tri-state: true = a v2 record exists, false = positively none, null = the read
 * failed. Only POSITIVE answers are cached (a relay group never becomes an old-style
 * one; a fresh v2 group is written record-first, rows second), so a v1 group costs
 * one indexed lookup per question and can never be cached into the wrong path.
 */
internal class GroupV2Presence(private val vault: VaultDatabase) {
    private val lock = SyncLock()
    private val known = HashSet<String>()
    // Ids POSITIVELY known to be old-style groups: no v2 record AND a group row at the
    // time of the read. Such an id never becomes a relay group (the façade refuses a v2
    // accept over an existing old-style group, and [noteV2] clears it for any id that
    // does become one), so the v1 handlers reading the group again after the façade's
    // check cannot hit a second, failing presence read.
    private val knownV1 = HashSet<String>()

    fun state(groupId: String): Boolean? {
        if (!GroupV2Store.isGroupId(groupId)) return false
        lock.withLock {
            if (groupId in known) return true
            if (groupId in knownV1) return false
        }
        val present = try {
            vault.getMeta(GroupV2MetaKeys.stateKey(groupId)) != null
        } catch (_: Exception) {
            return null
        }
        if (present) lock.withLock { known.add(groupId); knownV1.remove(groupId) }
        else {
            val oldStyleRow = try { vault.getGroup(groupId) != null } catch (_: Exception) { false }
            if (oldStyleRow) lock.withLock { if (groupId !in known) knownV1.add(groupId) }
        }
        return present
    }

    /** The v1 view hides anything that is not POSITIVELY an old-style group. */
    fun hidesFromV1(groupId: String): Boolean = state(groupId) != false

    fun noteV2(groupId: String) = lock.withLock { known.add(groupId); knownV1.remove(groupId) }

    /** After a local delete: the next question reads the vault again. */
    fun forget(groupId: String) = lock.withLock { known.remove(groupId) }

    /** Like [state] but always from the vault (a group deleted by a background step reads false). */
    fun stateUncached(groupId: String): Boolean? {
        if (!GroupV2Store.isGroupId(groupId)) return false
        val present = try { vault.getMeta(GroupV2MetaKeys.stateKey(groupId)) != null } catch (_: Exception) { return null }
        lock.withLock { if (present) { known.add(groupId); knownV1.remove(groupId) } else known.remove(groupId) }
        return present
    }

    /** Group ids are social-graph state: dropped with the session. */
    fun scrub() = lock.withLock { known.clear(); knownV1.clear() }
}

/** A write of a relay group's rows attempted through the v1 view. */
internal class RelayGroupWriteRefused : IllegalStateException("relay group rows are not writable from the old group code")

/**
 * The vault as GroupManager's old-style (v1) code sees it. Every group enumeration
 * and lookup of the v1 code goes through this view, so a relay group is simply not
 * there for it: no pairwise roster, no unresolved-member fast polling, no buffered
 * texts, no unread tally, no redrive. Writes of a relay group's rows throw (every v1
 * writer already handles a throwing vault). Everything else is the real vault.
 */
internal class GroupV1VaultView(
    private val inner: VaultDatabase,
    private val hidden: (String) -> Boolean,
) : VaultDatabase by inner {
    override fun getAllGroups(): List<GroupRecord> = inner.getAllGroups().filter { !hidden(it.groupId) }
    override fun getGroup(groupId: String): GroupRecord? = if (hidden(groupId)) null else inner.getGroup(groupId)
    override fun getGroupMembers(groupId: String): List<GroupMemberRecord> =
        if (hidden(groupId)) emptyList() else inner.getGroupMembers(groupId)
    override fun insertGroup(group: GroupRecord): Long {
        if (hidden(group.groupId)) throw RelayGroupWriteRefused()
        return inner.insertGroup(group)
    }
    override fun insertGroupMember(member: GroupMemberRecord): Long {
        if (hidden(member.groupId)) throw RelayGroupWriteRefused()
        return inner.insertGroupMember(member)
    }
    override fun deleteGroup(groupId: String) {
        if (hidden(groupId)) throw RelayGroupWriteRefused()
        inner.deleteGroup(groupId)
    }
    override fun deleteGroupMember(groupId: String, memberId: String) {
        if (hidden(groupId)) throw RelayGroupWriteRefused()
        inner.deleteGroupMember(groupId, memberId)
    }
}

/**
 * [GroupV2Host] over the session's MessageManager provider. [transport] MUST be the
 * session's GATED provider (null while move-frozen); the freeze is re-checked here
 * too because [MessageManager.mintInbox] is deliberately not freeze-gated.
 */
internal class MessageManagerGroupV2Host(
    private val vault: VaultDatabase,
    private val transport: () -> MessageManager?,
) : GroupV2Host {
    override fun mintDeliveryInbox(): GroupV2MintedInbox? {
        if (isMoveFrozen(vault)) return null
        val mm = transport() ?: return null
        val minted = try { mm.mintInbox() } catch (e: Exception) {
            platformLogWarn(TAG, "delivery inbox mint failed: ${e::class.simpleName}")
            null
        } ?: return null
        // The write capability is discarded here: binding replaces it at the relay.
        return GroupV2MintedInbox(minted.inboxId, minted.readCapability)
    }

    override fun sendControl(contactId: String, groupId: String, kind: String, body: String): Boolean {
        if (isMoveFrozen(vault)) return false
        val mm = transport() ?: return false
        return try {
            mm.sendGroupControl(
                contactId, groupId, kind, body,
                // No membership view: the v1 hash machinery never sees relay groups.
                membershipHash = "",
                // An invite is user-visible (consent prompt) and wakes, like a v1 invite;
                // a join / decline is bookkeeping, like a v1 join.
                noPush = kind != GroupV2Manager.KIND_INVITE,
                ttlSeconds = MessageManager.CONTROL_APPEND_TTL_SECONDS,
            )
        } catch (e: Exception) {
            platformLogWarn(TAG, "relay-group control send failed: ${e::class.simpleName}")
            false
        }
    }

    override fun now(): Long = currentTimeMillis()

    private companion object { const val TAG = "GroupV2Hookup" }
}

/**
 * The relay transport of the v2 manager: the CURRENT session MessageManager's own
 * transport (Tor in production), resolved per request because a MessageManager is
 * rebuilt on every Tor reconnect. No transport, or a move-frozen vault, answers a
 * transport failure (code 0) without touching the network.
 */
internal class SessionGroupRelayHttp(
    private val vault: VaultDatabase,
    private val transport: () -> MessageManager?,
) : RelayHttp {
    private fun live(): RelayHttp? = if (isMoveFrozen(vault)) null else transport()?.relayTransport()

    private val none get() = HttpResult(0, null, false)

    override fun post(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        live()?.post(url, body, contentType, headers, timeoutSeconds) ?: none

    override fun put(url: String, body: ByteArray, contentType: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        live()?.put(url, body, contentType, headers, timeoutSeconds) ?: none

    override fun get(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        live()?.get(url, headers, timeoutSeconds) ?: none

    override fun delete(url: String, headers: Map<String, String>, timeoutSeconds: Int): HttpResult =
        live()?.delete(url, headers, timeoutSeconds) ?: none

    /** The base URL the current MessageManager sends to ("" with no transport: every call then fails). */
    fun baseUrl(): String = (if (isMoveFrozen(vault)) null else transport()?.currentRelayBaseUrl()) ?: ""
}

/**
 * Every relay-group delivery inbox this vault owns (member, healing and creating
 * roles), for the push surface ([allPushableInboxes] / [allInboundInboxes]): a
 * wipe captures them with the contact inboxes before the crypto-erase, and a move
 * deregisters them before the freeze. Read straight from the vault so it needs no
 * session. Empty on any failure (the next pass repeats).
 */
internal fun groupV2InboundInboxes(db: VaultDatabase): List<InboundInboxRef> = try {
    val store = GroupV2Store(db)
    val out = LinkedHashMap<String, InboundInboxRef>()
    fun add(id: String?, cap: String?) {
        if (id != null && cap != null && isValidInboxId(id) && isValidCapability(cap)) out.getOrPut(id) { InboundInboxRef(id, cap) }
    }
    for (gid in store.groupIds()) {
        val s = (store.readGroup(gid) as? GroupV2Read.Present)?.state ?: continue
        try {
            add(s.inboxId, s.readCap)
            add(s.heal?.inboxId, s.heal?.readCap)
        } finally {
            s.wipe()
        }
    }
    for (op in store.loadCreates()) {
        try { add(op.inboxId, op.readCap) } finally { op.ownPriv.secureWipe() }
    }
    // Codex review a205c5d (P2): a leave whose relay half is still owed keeps receiving fan-out until
    // then, so its inboxes stay on this list (as the LEAVING record kept them before 2.0.2): an
    // opt-out, a move or a wipe in between still deregisters them.
    // A failed scan or read here never costs the inboxes already collected (review c6370c0).
    val keys = try { db.metaKeys() } catch (_: Exception) { emptyList() }
    for (k in keys) {
        if (!k.startsWith(GroupV2MetaKeys.LEAVE_PREFIX)) continue
        val ob = try { db.getMeta(k) } catch (_: Exception) { null }?.let { GroupV2LeaveObligation.decode(it) } ?: continue
        for ((id, cap) in ob.inboxes) add(id, cap)
    }
    out.values.toList()
} catch (e: Exception) {
    platformLogWarn("GroupV2Hookup", "delivery inbox enumeration failed: ${e::class.simpleName}")
    emptyList()
}

/**
 * Post-move read-capability rotation of the relay-group delivery inboxes (NEW phone).
 * The ordinary pass ([MoveRotation]) works on inbox_ids rows; delivery inboxes live
 * inside the v2 group records, so they get this small twin with the same rules:
 *
 *  * Seeded ONCE per import ([DONE_KEY] = the `mig_imported` bundle id) from the
 *    member/healing delivery inboxes the vault holds at that moment.
 *  * Crash-safe: the new capability is written to [PEND_PREFIX]`<inboxId>` BEFORE the
 *    relay call; the outcome is decided by a probe (peek with the new capability ⇒
 *    rotated ⇒ written back with [GroupV2Manager.replaceReadCap], compare-and-set;
 *    peek with the old one ⇒ not rotated ⇒ marker dropped, retried later; neither ⇒
 *    kept for the next pass).
 *  * Every key is under `mig_` (never carried by a later move, survives group and
 *    contact deletes, dies with the wipe), bounded per pass, never while frozen.
 */
internal object GroupV2MoveRotation {
    const val LIST_KEY = "mig_g2rot"
    const val DONE_KEY = "mig_g2rot_done"
    const val PEND_PREFIX = "mig_g2rc:"
    /**
     * `<bundle id>|<fingerprint>` of the inventory the last pass saw (review 7baa237): seeding waits
     * until two passes saw the same one, because a failed read on iOS can look like a shorter list.
     */
    const val INV_KEY = "mig_g2rot_inv"
    const val BUDGET = 4
    /**
     * A rotation PUT that timed out can still land later (review 7baa237); a probe that finds both
     * capabilities refused retires the obligation only when the PUT is at least this old.
     */
    const val LATE_PUT_MS = 10L * 60 * 1000
    private const val TAG = "GroupV2MoveRotation"

    private fun readList(db: VaultDatabase): MutableList<String>? = try {
        db.getMeta(LIST_KEY)?.split(',')?.filter { it.isNotEmpty() }?.toMutableList() ?: mutableListOf()
    } catch (_: Exception) { null }

    private fun writeList(db: VaultDatabase, list: List<String>) {
        if (list.isEmpty()) db.deleteMeta(LIST_KEY) else db.putMeta(LIST_KEY, list.joinToString(","))
    }

    /** One bounded pass. Never throws. */
    fun runPass(db: VaultDatabase, v2: GroupV2Manager, api: RelayGroupApi, http: RelayHttp, baseUrl: () -> String, clock: () -> Long = { currentTimeMillis() }) {
        try {
            val imported = try { db.getMeta(MoveMetaKeys.IMPORTED) } catch (_: Exception) { null }
            if (imported.isNullOrEmpty() || isMoveFrozen(db)) return
            if (db.getMeta(DONE_KEY) != imported) {
                // K-M1: the old phone's frozen copy holds every admin capability: each one is
                // replaced (written ahead here, rotated at the relay now or before the next admin
                // call). Done before DONE_KEY, so a kill in between repeats it (one more rotation
                // at worst). The member capability and member key cannot be replaced this way:
                // the relay has no call for it (docs/relay-groups-wire.md 5.4).
                // Review b6d61a4 (P1): only a COMPLETE inventory seeds; a failed key scan or a
                // record that cannot be read just now leaves DONE_KEY unwritten (the next pass
                // tries again), so no imported group's rotation is skipped for good.
                // Review 7baa237: on iOS a failed query is not an error but an empty or shortened
                // result. The inventory must list the key just read, and two passes must see the
                // same one before it seeds (a transient failure does not repeat itself exactly).
                val inv = v2.moveInventory(mustList = MoveMetaKeys.IMPORTED) ?: return
                val seen = "$imported|${inv.fingerprint}"
                if (db.getMeta(INV_KEY) != seen) { db.putMeta(INV_KEY, seen); return }
                for (gid in inv.groupIds) if (!v2.beginAdminRotationAfterMove(gid)) return
                val seed = inv.inboxes.map { "${it.groupId}|${it.inboxId}" }
                db.withTransaction {
                    val merged = LinkedHashSet(readList(db) ?: mutableListOf())
                    merged.addAll(seed)
                    writeList(db, merged.toList())
                    db.putMeta(DONE_KEY, imported)
                    db.deleteMeta(INV_KEY)
                }
            }
            val list = readList(db) ?: return
            if (list.isEmpty()) return
            var spent = 0
            // Entries tried this pass and still unresolved go to the back of the queue, so an
            // obligation that keeps failing never starves the ones behind it (review b6d61a4, P1).
            val tried = ArrayList<String>()
            for (entry in list.toList()) {
                if (spent >= BUDGET || isMoveFrozen(db)) break
                val gid = entry.substringBefore('|')
                val inboxId = entry.substringAfter('|', "")
                if (!GroupV2Store.isGroupId(gid) || !isValidInboxId(inboxId)) { settle(db, entry, inboxId); continue }
                val pend = db.getMeta(PEND_PREFIX + inboxId)
                if (pend != null) {
                    spent++
                    tried.add(entry)
                    reconcile(db, v2, api, entry, gid, inboxId, pend, clock)
                    continue
                }
                val current = v2.deliveryInboxes().firstOrNull { it.groupId == gid && it.inboxId == inboxId }
                if (current == null) {
                    // The group (or that inbox) is gone, or v2 state is unreadable: only a
                    // positively absent record retires the entry.
                    val st = try { db.getMeta(GroupV2MetaKeys.stateKey(gid)) } catch (_: Exception) { "?" }
                    if (st == null) settle(db, entry, inboxId)
                    continue
                }
                val newCap = encodeBase64Url(generateSecureRandom(32))
                db.putMeta(PEND_PREFIX + inboxId, "${current.readCap}|$newCap|${clock()}")
                spent++
                tried.add(entry)
                val base = baseUrl().trimEnd('/')
                if (base.isNotEmpty()) {
                    try {
                        http.put(
                            "$base/inbox/$inboxId/read-capability", ByteArray(0), "application/octet-stream",
                            mapOf("X-Read-Capability" to current.readCap, "X-New-Read-Capability" to newCap),
                        )
                    } catch (_: Exception) { /* the probe decides */ }
                }
                reconcile(db, v2, api, entry, gid, inboxId, "${current.readCap}|$newCap|${clock()}", clock)
            }
            if (tried.isNotEmpty()) db.withTransaction {
                val now = readList(db) ?: return@withTransaction
                val back = tried.filter { it in now }
                if (back.isNotEmpty()) writeList(db, now.filter { it !in back } + back)
            }
        } catch (e: Exception) {
            platformLogWarn(TAG, "relay-group rotation pass failed: ${e::class.simpleName}")
        }
    }

    private fun reconcile(db: VaultDatabase, v2: GroupV2Manager, api: RelayGroupApi, entry: String, gid: String, inboxId: String, pend: String, clock: () -> Long) {
        val parts = pend.split('|')
        val oldCap = parts.getOrElse(0) { "" }
        val newCap = parts.getOrElse(1) { "" }
        val putAt = parts.getOrNull(2)?.toLongOrNull()
        if (!GroupV2Wire.isCapability(oldCap) || !GroupV2Wire.isCapability(newCap)) {
            db.deleteMeta(PEND_PREFIX + inboxId)
            return
        }
        when (api.peek(inboxId, newCap)) {
            is RelayGroupResult.Ok -> {
                if (v2.replaceReadCap(gid, inboxId, oldCap, newCap)) settle(db, entry, inboxId)
            }
            RelayGroupResult.Rejected -> when (api.peek(inboxId, oldCap)) {
                // Not rotated: drop the marker, the entry stays for a later attempt.
                is RelayGroupResult.Ok -> db.deleteMeta(PEND_PREFIX + inboxId)
                // Refused with BOTH capabilities. A rotation PUT that timed out may have landed
                // between the two probes (review 7baa237): ask with the new one again.
                RelayGroupResult.Rejected -> when (api.peek(inboxId, newCap)) {
                    is RelayGroupResult.Ok -> if (v2.replaceReadCap(gid, inboxId, oldCap, newCap)) settle(db, entry, inboxId)
                    RelayGroupResult.Rejected -> {
                        // The inbox is gone at the relay (expired or deleted) — once a late PUT is
                        // ruled out by time. Until then the marker (the only copy of the new
                        // capability) stays; a marker without a time gets one now.
                        val t = clock()
                        if (putAt == null) db.putMeta(PEND_PREFIX + inboxId, "$oldCap|$newCap|$t")
                        else if (t - putAt >= LATE_PUT_MS) settle(db, entry, inboxId)
                    }
                    else -> Unit
                }
                else -> Unit
            }
            else -> Unit
        }
    }

    private fun settle(db: VaultDatabase, entry: String, inboxId: String) {
        db.withTransaction {
            val list = readList(db) ?: return@withTransaction
            list.remove(entry)
            writeList(db, list)
            if (inboxId.isNotEmpty()) db.deleteMeta(PEND_PREFIX + inboxId)
        }
    }
}
