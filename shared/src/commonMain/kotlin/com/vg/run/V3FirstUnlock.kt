package com.vg.run

/**
 * The one-time work of the first unlock on 3.0 (docs/build-spec-3.0.md 5.1, with the
 * corrections of 11, 13.4, 13.5 and 14). It runs before any manager of the session exists
 * (the platforms wait for it, off the main thread) and again inside a device-move import.
 *
 * Steps, each one idempotent, so a crash at any point is resumed by the next unlock:
 *  1. [MARKER_KEY] = [MARKER_STARTED], first. From here on [MessageManager] never sends
 *     on an old form: not to an older (pre-v3) contact, not on a v3 state that is not yet
 *     upgraded.
 *  2. Older (pre-v3) contacts are left to [removeOlderContacts], which the session runs
 *     once the managers exist: the ordinary delete (with the relay purge when the
 *     transport is up). Here only the leftovers of the 2.0 older-pairing notice go
 *     ([LEFTOVER_KEYS]).
 *  3. Every group of an old kind is removed: legacy fan-out groups and relay groups whose
 *     record is not format 8, with every key that names them (the leave obligations
 *     `grp_v2l:` stay, 11.6), plus the stores only old groups use. Nothing is sent here
 *     (no transport exists): the relay delete of every delivery inbox this phone owns for a
 *     removed relay group (member and heal inbox, read from the decoded 2.0 record) is
 *     queued in the relay purge list ([RelayPurgeQueue]) in the same commit as the removal
 *     list, before any group is deleted ([oldGroupPurges]); the control sweep runs it once a
 *     transport is up. Deleting the inbox frees the group slot and drops its push
 *     registration at the relay. An old group this phone administers is not dissolved: only
 *     its own inbox is queued (2.0 phones are cut off at the relay; the group withers). A
 *     post-move read-capability rotation 2.0 left pending for such a group (`mig_g2rot`
 *     entry, `mig_g2rc:` marker) is removed in that same commit ([oldRotations]).
 *  4. Every v3 contact is upgraded in place, in ONE vault transaction per contact: the
 *     ratchet state becomes an upgraded, unmarked RAT2 state holding its hello
 *     ([RatchetManager.upgradeStoredState]), the row secret is replaced by
 *     `HKDF(ss, "run-row-3.0")` with its row mark ([rowMarkKey]), and the address is
 *     marked confirmed (`dr-annc`). A contact with no state or a lost one keeps its state
 *     (it shows "pair again"; nothing is sent to it) but gets the new row secret too.
 *     Then, best effort and outside the proof, the per-contact keys 3.0 no longer uses
 *     ([retiredRatchetMetaKeysForContact]) are deleted for every v3 contact, and so are
 *     its 2.0 group-inbox rows, after our own group inbox was queued for a relay delete
 *     ([removeGroupInboxRows]); every 2.0 fan-out obligation (`grp_ctl_pend:`) goes too
 *     ([removeFanOutObligations]).
 *  5. Proof by read-back with [VaultDatabase.metaKeysOrNull]: no old group left, every
 *     upgradable v3 contact upgraded and marked. Then the vacuum at the next open is
 *     armed (when something was removed) and [MARKER_KEY] = [MARKER_DONE], last.
 *
 * Reads: the iOS store answers a failed read with null or a short list instead of
 * throwing. So nothing here deletes, derives or proves on a read that could be a failed
 * one: presence and absence are decided from the counted key list
 * ([VaultDatabase.metaKeysOrNull]) and the counted row lists
 * ([VaultDatabase.getAllContactsOrNull], [VaultDatabase.getAllGroupsOrNull]); a key the
 * list names that then reads back as nothing stops the run ("not proven, again at the next
 * unlock"), never "nothing there".
 *
 * Messages are never written by any step; no identifier reaches a log line.
 */
object V3FirstUnlock {
    /** The marker: absent = never started; [MARKER_STARTED]; [MARKER_DONE] (proven). Never carried by a move. */
    const val MARKER_KEY = "v3-first-unlock"
    internal const val MARKER_STARTED = "started"
    internal const val MARKER_DONE = "done"

    /** Decimal count of old groups the first unlock removed, kept until the user answered the dialog. Never carried by a move. */
    const val REMOVED_GROUPS_KEY = "v3-removed-groups"

    /** Write-ahead list of the old group ids being removed (comma-separated), gone when the removal finished. */
    internal const val REMOVING_KEY = "v3-removing-groups"

    /** Per contact: "1" = the row's stored secret is the 3.0 one (13.5). On the purge list and the move allow-list. */
    const val ROW_MARK_PREFIX = "dr-ss3/"
    fun rowMarkKey(contactId: String) = ROW_MARK_PREFIX + contactId

    private val ROW_INFO = "run-row-3.0".encodeToByteArray()
    private val ROW_SALT = ByteArray(32)
    private const val TAG = "V3FirstUnlock"
    /** Ids are matched inside keys by substring; a shorter one is never taken for an id. */
    private const val MIN_ID_CHARS = 8

    /** Stores and keys only old groups ever used; all of them go at the first unlock. */
    private val OLD_GROUP_ONLY_PREFIXES = listOf(
        // Parked invites of the fan-out groups, their admin tombstones, and the per-contact
        // unread hints of the per-contact group inboxes those groups used.
        V3OldData.PARKED_INVITE_PREFIX, GroupAdminTombstone.PREFIX, V3OldData.UNREAD_MARKER_PREFIX,
    )
    /** The fan-out groups' per-offer decline list. */
    private val OLD_GROUP_ONLY_KEYS = setOf(V3OldData.DECLINED_INVITES_KEY)

    class Outcome(val proven: Boolean, val removedGroups: Int)

    /** A read that could have been a failed one: the run stops, deletes nothing more and proves nothing. */
    private class NotProven : Exception()

    /** True when the sequence has finished and was proven for this vault. A failed read answers false (run again: it is idempotent). */
    fun isDone(vault: VaultDatabase): Boolean = try {
        vault.getMeta(MARKER_KEY) == MARKER_DONE
    } catch (_: Exception) {
        false
    }

    /**
     * True once this vault has entered 3.0 (the sequence started, here or in a move
     * import). Anything but a proven absence answers TRUE: refusing a send is never
     * destructive, a send on an old form would be. The iOS store answers a failed read
     * with null, so a null is confirmed against the counted key list.
     */
    fun hasStarted(vault: VaultDatabase): Boolean {
        try {
            if (vault.getMeta(MARKER_KEY) != null) return true
        } catch (_: Exception) {
            return true
        }
        val keys = vault.metaKeysOrNull() ?: return true
        return MARKER_KEY in keys
    }

    /** How many removed groups the user has not been told about yet (0 when none or unreadable). */
    fun removedGroupsPending(vault: VaultDatabase): Int = try {
        vault.getMeta(REMOVED_GROUPS_KEY)?.toIntOrNull()?.coerceAtLeast(0) ?: 0
    } catch (_: Exception) {
        0
    }

    /** The user answered the dialog. Best effort. */
    fun acknowledgeRemovedGroups(vault: VaultDatabase) {
        try { vault.deleteMeta(REMOVED_GROUPS_KEY) } catch (e: Exception) {
            platformLogWarn(TAG, "removed-groups acknowledge failed: ${e::class.simpleName}")
        }
    }

    /** The 3.0 row secret of an upgraded contact: `HKDF(ss, "run-row-3.0")`, 32 bytes. */
    internal fun rowSecret3(sharedSecret: ByteArray): ByteArray = hkdfSha256(sharedSecret, ROW_SALT, ROW_INFO, 32)

    /** The counted reads one decision is made from. */
    private class Snapshot(val keys: Set<String>, val contacts: List<ContactRecord>, val groups: List<GroupRecord>) {
        fun wipe() = contacts.forEach { it.sharedSecret.secureWipe() }

        companion object {
            /** Null when any of the three reads cannot be shown to be complete. */
            fun read(vault: VaultDatabase): Snapshot? {
                val keys = vault.metaKeysOrNull()?.toHashSet() ?: return null
                val contacts = vault.getAllContactsOrNull() ?: return null
                val groups = vault.getAllGroupsOrNull() ?: run { contacts.forEach { it.sharedSecret.secureWipe() }; return null }
                return Snapshot(keys, contacts, groups)
            }
        }
    }

    /** A key that only a vault with groups (or a removal in progress) holds. */
    private fun isGroupKey(k: String) =
        k.startsWith(GroupV2MetaKeys.STATE_PREFIX) || k.startsWith(GroupV2MetaKeys.INVITE_PREFIX) || k == REMOVING_KEY ||
            k in OLD_GROUP_ONLY_KEYS || OLD_GROUP_ONLY_PREFIXES.any { k.startsWith(it) } ||
            k.startsWith(GroupMetaKeys.CTL_PEND_PREFIX)

    /**
     * Runs the sequence (or proves it unnecessary). Blocking: call it off the main thread,
     * before the session's managers exist. Never throws.
     */
    fun run(vault: VaultDatabase, nowMs: Long = currentTimeMillis()): Outcome {
        if (isDone(vault)) return Outcome(true, removedGroupsPending(vault))
        return try {
            val snap = Snapshot.read(vault) ?: throw NotProven()
            try {
                // A vault with no contact and no group (a fresh 3.0 install): one write, the marker.
                if (snap.contacts.isEmpty() && snap.groups.isEmpty() && snap.keys.none { isGroupKey(it) }) {
                    vault.putMeta(MARKER_KEY, MARKER_DONE)
                    return Outcome(true, removedGroupsPending(vault))
                }
                if (MARKER_KEY !in snap.keys) vault.putMeta(MARKER_KEY, MARKER_STARTED)
                for (k in LEFTOVER_KEYS) if (k in snap.keys) vault.deleteMeta(k)
                val removed = removeOldGroups(vault, snap, nowMs)
                var upgradesComplete = true
                for (c in snap.contacts) {
                    if (c.ratchetBootstrapV3 && upgradeContact(vault, c.contactId, snap.keys, nowMs) == UpgradeOutcome.RETRY) {
                        upgradesComplete = false
                    }
                }
                // Keys 3.0 no longer writes or reads, of every contact that is kept. After the
                // upgrades and outside their transactions; not part of the proof below.
                removeRetiredKeys(vault, snap)
                // The 2.0 group-inbox rows of every kept contact (same rules: best effort,
                // outside the proof; see the KDoc for why).
                removeGroupInboxRows(vault, snap, nowMs)
                // 2.0's fan-out leave obligations (same rules: best effort, outside the proof).
                removeFanOutObligations(vault, snap)
                // The first check that failed, as one word of [NotProvenReason] (null: proven).
                val failed = removed.failed
                    ?: (if (!upgradesComplete) NotProvenReason.CONTACT_UPGRADE else null)
                    ?: proveByReadBack(vault)
                val proven = failed == null
                if (proven) {
                    if (removed.count > 0) {
                        try { vault.putMeta(LEGACY_VACUUM_PENDING_META_KEY, "1") } catch (e: Exception) {
                            platformLogWarn(TAG, "vacuum marker write failed: ${e::class.simpleName}")
                        }
                    }
                    vault.putMeta(MARKER_KEY, MARKER_DONE)
                }
                platformLog(TAG, "first unlock: ${if (proven) "done" else "not proven (${failed!!.word}), tried again at the next unlock"}, ${removed.count} old group(s) removed")
                Outcome(proven, removedGroupsPending(vault))
            } finally {
                snap.wipe()
            }
        } catch (_: NotProven) {
            platformLogWarn(TAG, "first unlock: a read could not be trusted — nothing more done, tried again at the next unlock")
            Outcome(false, removedGroupsPending(vault))
        } catch (e: Exception) {
            platformLogWarn(TAG, "first unlock failed, tried again at the next unlock: ${e::class.simpleName}")
            Outcome(false, removedGroupsPending(vault))
        }
    }

    /** The value of a key the counted list names; a null read of it is a failed read. */
    private fun listedValue(vault: VaultDatabase, keys: Set<String>, key: String): String? =
        if (key !in keys) null else vault.getMeta(key) ?: throw NotProven()

    // ------------------------------------------------------------------ step 2

    /**
     * Decimal count of older contacts removed (by [removeOlderContacts] or left out of a 2.0
     * move bundle) that the user has not been told about yet. The value written since the
     * 2.0 older-pairing notice; never carried by a move.
     */
    const val REMOVED_CONTACTS_KEY = "older_pairing_removed_v1"

    /** The 2.0 older-pairing notice's own keys (its deadline and its banner dismissal): nothing reads them in 3.0. */
    internal val LEFTOVER_KEYS = setOf("older_pairing_sunset_v1", "older_pairing_banner_v1")

    /** A contact made before the one-time key exchange (its row flag says so). 3.0 removes every one. */
    fun isOlderContact(record: ContactRecord): Boolean = !record.ratchetBootstrapV3

    private val removalLock = SyncLock()
    private var removing = false

    /** How many removed older contacts the user has not been told about yet (0 when none or unreadable). */
    fun removedContactsPending(vault: VaultDatabase): Int = try {
        parseCount(vault.getMeta(REMOVED_CONTACTS_KEY)) ?: 0
    } catch (_: Throwable) {
        0
    }

    /** The user answered the dialog. Best effort. */
    fun acknowledgeRemovedContacts(vault: VaultDatabase) {
        try {
            removalLock.withLock { vault.deleteMeta(REMOVED_CONTACTS_KEY) }
        } catch (e: Throwable) {
            platformLogWarn(TAG, "removed-contacts acknowledge failed: ${e::class.simpleName}")
        }
    }

    /**
     * Deletes every older (pre-v3) contact, exactly as the manual "Delete contact" does:
     * [deleteContactAndPurgeRelay] (the local delete first, then a best-effort relay delete of
     * its inbound inboxes; with no [messageManager] the relay deletes are written ahead) and
     * then [GroupManager.forgetContactInRelayGroups]. Runs once per unlocked session, after
     * the managers exist. Blocking; call off the main thread. Returns how many were deleted.
     *
     * Nothing is deleted on doubt: only once this vault has PROVABLY entered 3.0 (the marker
     * read back present; a failed read deletes nothing), only from a counted contact list,
     * and each contact only when its record was re-read just before its delete and says
     * older. A second call while one runs returns 0.
     */
    fun removeOlderContacts(
        vault: VaultDatabase,
        messageManager: MessageManager?,
        groupManager: GroupManager?,
        onLocalDeleted: ((String) -> Unit)? = null,
    ): Int {
        val due: List<String> = try {
            removalLock.withLock {
                if (removing) return 0
                if (vault.getMeta(MARKER_KEY) == null) return 0
                val all = vault.getAllContactsOrNull() ?: return 0
                val ids = ArrayList<String>()
                for (c in all) {
                    if (isOlderContact(c) && c.contactId.isNotEmpty()) ids.add(c.contactId)
                    c.sharedSecret.secureWipe()
                }
                if (ids.isEmpty()) return 0
                removing = true
                ids
            }
        } catch (e: Throwable) {
            platformLogWarn(TAG, "older contacts not removed (read failed): ${e::class.simpleName}")
            return 0
        }
        var deleted = 0
        var skipped = 0
        try {
            for (id in due) {
                if (!stillOlder(vault, id)) { skipped++; continue }
                val gone = try {
                    deleteContactAndPurgeRelay(vault, messageManager, id) { onLocalDeleted?.invoke(id) }
                } catch (e: Throwable) {
                    platformLogWarn(TAG, "older contact delete threw: ${e::class.simpleName}")
                    false
                }
                if (!gone) { skipped++; continue }
                deleted++
                groupManager?.forgetContactInRelayGroups(id)
            }
        } finally {
            try {
                removalLock.withLock {
                    if (deleted > 0) addRemovedContacts(vault, deleted)
                    removing = false
                }
            } catch (e: Throwable) {
                platformLogWarn(TAG, "older contacts wrap-up failed: ${e::class.simpleName}")
                removalLock.withLock { removing = false }
            }
        }
        if (deleted > 0 || skipped > 0) platformLog(TAG, "older contacts: $deleted removed, $skipped left for the next unlock")
        return deleted
    }

    /** True when [id] was READ just now and is an older contact. */
    private fun stillOlder(vault: VaultDatabase, id: String): Boolean {
        var c: ContactRecord? = null
        return try {
            c = vault.getContact(id)
            val r = c
            r != null && isOlderContact(r)
        } catch (e: Throwable) {
            platformLogWarn(TAG, "contact read failed, skipped: ${e::class.simpleName}")
            false
        } finally {
            c?.sharedSecret?.secureWipe()
        }
    }

    /** Adds [n] to the pending count (a move import sets it with [setRemovedContacts]). */
    private fun addRemovedContacts(vault: VaultDatabase, n: Int) {
        try {
            val before = try { parseCount(vault.getMeta(REMOVED_CONTACTS_KEY)) ?: 0 } catch (_: Throwable) { 0 }
            vault.putMeta(REMOVED_CONTACTS_KEY, (before.toLong() + n).coerceAtMost(MAX_COUNT.toLong()).toString())
        } catch (e: Throwable) {
            platformLogWarn(TAG, "removed-contacts count write failed: ${e::class.simpleName}")
        }
    }

    private const val MAX_COUNT = 999_999

    private fun parseCount(raw: String?): Int? {
        if (raw == null || raw.isEmpty() || raw.length > 6 || raw.any { it !in '0'..'9' }) return null
        return raw.toIntOrNull()?.takeIf { it > 0 }
    }

    // ------------------------------------------------------------------ step 3

    /**
     * Why a run was not proven, for its one debug line: a fixed word per check, never an
     * identifier or a count. Read in the debug-build log / the Debug-mode log buffer.
     */
    internal enum class NotProvenReason(val word: String) {
        /** A counted read (the key list, the contact or group rows) or a listed value could not be trusted. */
        READ("read"),
        /** An old group's delete threw. */
        GROUP_DELETE("group-delete"),
        /** A key naming a removed group, an old-only key or an old invite could not be deleted. */
        KEY_DELETE("key-delete"),
        /** A contact's upgrade transaction rolled back. */
        CONTACT_UPGRADE("contact-upgrade"),
        /** Read back: the write-ahead removal list is still there. */
        REMOVAL_LIST("removal-list"),
        /** Read back: a group of an old kind is still there. */
        OLD_GROUP("old-group"),
        /** Read back: a parked invite of the old format is still there. */
        OLD_INVITE("old-invite"),
        /** Read back: a v3 row without its row mark. */
        ROW_MARK("row-mark"),
        /** Read back: a v3 state the key list names is not RAT2 (and decodes). */
        OLD_STATE("old-state"),
    }

    /** [failed]: the first step that did not complete (null: all of it did). */
    private class Removal(val count: Int, val failed: NotProvenReason?)

    /**
     * Group ids of the old kinds, decided from the record's FORMAT BYTE, never from whether
     * it decodes: a fan-out group (a row, and the counted key list holds no record for it)
     * and a relay group whose record says a format below 8. A record that says format 8 (or
     * newer, or whose format cannot be told) is never removed here, even when it does not
     * decode. Throws [NotProven] when a listed record reads back as nothing.
     */
    private fun oldGroupIds(vault: VaultDatabase, keys: Set<String>, rows: List<GroupRecord>): List<String> {
        val records = keys.filter { it.startsWith(GroupV2MetaKeys.STATE_PREFIX) }.map { it.removePrefix(GroupV2MetaKeys.STATE_PREFIX) }
        val old = ArrayList<String>()
        for (gid in (rows.map { it.groupId } + records).distinct().sorted()) {
            val raw = listedValue(vault, keys, GroupV2MetaKeys.stateKey(gid))
            if (raw == null) { old.add(gid); continue }
            val format = V3OldData.stateFormatOf(raw) ?: continue
            if (V3OldData.isOldStateFormat(format)) old.add(gid)
        }
        return old
    }

    /** A parked relay-group invite of the old format (a format-8 invite, a decline tombstone or an unknown value stays). */
    private fun inviteIsOld(value: String): Boolean = V3OldData.isOldInviteValue(value)

    /**
     * What the removal of old relay groups owes the relay: [inboxes] = (inbox id, read
     * capability) of every delivery inbox this phone owns for them, [createKeys] = the
     * `grp_v2c:` create ops that already became one of those groups.
     */
    internal class OldGroupPurges(val inboxes: List<Pair<String, String>>, val createKeys: List<String>) {
        fun isEmpty() = inboxes.isEmpty() && createKeys.isEmpty()
    }

    /**
     * The relay deletes owed for the old relay groups in [gids] (decided before, by format
     * byte), from their records as READ and DECODED here with 2.0's layout
     * ([V3OldData.oldStateOwnInboxes]): the member inbox and the heal inbox of each, when
     * the id passes [isValidInboxId] and the capability [isValidCapability]. A record that
     * reads back as nothing, does not decode, or holds a malformed id or capability gives
     * nothing (the group is removed all the same).
     *
     * A pending create (`grp_v2c:`) names no group: in 3.0 it is finished as a NEW format-8
     * group ([GroupV2Manager] `finishCreate`), so its inbox is never queued for its own sake.
     * Only a create whose minted inbox IS the member inbox of one of these records is listed
     * in [OldGroupPurges.createKeys]: that create completed into the old group (a kill
     * between 2.0's record write and the op's removal, the case `abandonLocked` tidies), and
     * left in place it would be finished again on the very inbox the queue deletes.
     *
     * An old group this phone ADMINISTERS: only its own delivery inbox is queued; no
     * dissolve is attempted (2.0 phones are cut off at the relay on release day, the group
     * withers there). A leave obligation (`grp_v2l:`) is neither read nor changed: its
     * executor runs it; a delete of an inbox both name is harmless (the second one is
     * answered 404, which settles a queue entry and which the obligation ignores).
     * Never throws; no identifier is logged.
     */
    internal fun oldGroupPurges(read: (String) -> String?, keys: Collection<String>, gids: Collection<String>): OldGroupPurges {
        val inboxes = LinkedHashMap<String, String>()
        val memberInboxes = HashSet<String>()
        for (gid in gids) {
            val raw = try { read(GroupV2MetaKeys.stateKey(gid)) } catch (_: Throwable) { null } ?: continue
            val own = V3OldData.oldStateOwnInboxes(gid, raw) ?: continue
            for (pair in listOfNotNull(own.member, own.heal)) {
                val (id, cap) = pair
                if (!isValidInboxId(id) || !isValidCapability(cap)) continue
                inboxes.getOrPut(id) { cap }
                // The member inbox is the one a create mints.
                if (pair === own.member) memberInboxes.add(id)
            }
        }
        val createKeys = ArrayList<String>()
        if (memberInboxes.isNotEmpty()) {
            for (k in keys) {
                if (!k.startsWith(GroupV2MetaKeys.CREATE_PREFIX)) continue
                val raw = try { read(k) } catch (_: Throwable) { null } ?: continue
                val op = GroupV2Store.decodeCreate(k, raw) ?: continue
                // Only the inbox id is used; the key pair is wiped (the capabilities are Strings
                // and cannot be).
                try { if (op.inboxId in memberInboxes) createKeys.add(k) } finally { op.ownPriv.secureWipe(); op.ownPub.secureWipe() }
            }
        }
        return OldGroupPurges(inboxes.toList(), createKeys)
    }

    /**
     * The pending post-move read-capability rotations ([GroupV2MoveRotation], written only by
     * a pass after an import, here 2.0's) of the old groups being removed. [list]: the new
     * value of the `mig_g2rot` list (null: leave it as it is; empty: delete it); [markerKeys]:
     * the `mig_g2rc:<inbox>` markers to delete; [caps]: per inbox, the read capabilities its
     * queued relay delete tries, in order.
     */
    internal class OldRotations(val list: List<String>?, val markerKeys: List<String>, val caps: Map<String, List<String>>) {
        fun isEmpty() = list == null && markerKeys.isEmpty()
    }

    /**
     * [OldRotations] for the groups in [gids]. [recordCaps]: inbox id -> the read capability
     * the group's record holds ([oldGroupPurges]). A marker `<old>|<new>|<put ms>` holds the
     * only copy of the new capability, and the relay may hold any of them: the new one alone
     * when the record already holds it (the write-back committed and only the clean-up was
     * lost); otherwise the record's own capability first, then the marker's old and new one,
     * without duplicates (all of them read capabilities of this phone's own inbox). A marker
     * that does not parse leaves the record's capability.
     *
     * Best effort and never throws: only keys [keys] lists are read, and a read that fails
     * (null on iOS, a throw on Android) proves nothing, so what it concerns is left exactly as
     * it is: a failed list read removes nothing, a failed marker read keeps that entry and its
     * marker. A kept entry is settled later by the rotation pass ([GroupV2MoveRotation]),
     * which queues the relay delete of an entry whose group record is gone and drops it.
     */
    internal fun oldRotations(read: (String) -> String?, keys: Set<String>, gids: Set<String>, recordCaps: Map<String, String>): OldRotations {
        val none = OldRotations(null, emptyList(), emptyMap())
        if (gids.isEmpty() || GroupV2MoveRotation.LIST_KEY !in keys) return none
        fun readOrNull(k: String): String? = try { read(k) } catch (_: Throwable) { null }
        val raw = readOrNull(GroupV2MoveRotation.LIST_KEY) ?: return none
        val entries = raw.split(',').filter { it.isNotEmpty() }
        val removed = ArrayList<String>()
        val markerKeys = ArrayList<String>()
        val caps = LinkedHashMap<String, List<String>>()
        for (entry in entries) {
            if (entry.substringBefore('|') !in gids) continue
            val inbox = entry.substringAfter('|', "")
            val key = GroupV2MoveRotation.PEND_PREFIX + inbox
            if (!isValidInboxId(inbox) || key !in keys) { removed.add(entry); continue }
            // Listed but not read: left as it is, for the rotation pass.
            val parts = (readOrNull(key) ?: continue).split('|')
            removed.add(entry)
            markerKeys.add(key)
            val old = parts.getOrElse(0) { "" }
            val new = parts.getOrElse(1) { "" }
            if (!isValidCapability(old) || !isValidCapability(new) || old == new) continue
            val record = recordCaps[inbox]
            caps[inbox] = if (record == new) listOf(new) else listOfNotNull(record, old, new).distinct()
        }
        if (removed.isEmpty()) return none
        return OldRotations(entries - removed.toSet(), markerKeys, caps)
    }

    private fun removeOldGroups(vault: VaultDatabase, snap: Snapshot, nowMs: Long): Removal {
        val found = oldGroupIds(vault, snap.keys, snap.groups)
        // The ids being removed are written ahead (with the count, once), so a crash after
        // a group's rows are gone still finds the keys that name it on the resumed run.
        val pending = listedValue(vault, snap.keys, REMOVING_KEY)?.split(',').orEmpty()
        val old = (pending + found).filter { it.length >= MIN_ID_CHARS }.distinct()
        if (found.isNotEmpty()) {
            val writeAhead = {
                vault.putMeta(REMOVING_KEY, old.joinToString(","))
                // Written once, before the first delete: a crash halfway still shows the
                // dialog, and a resumed run never counts a group twice.
                if (REMOVED_GROUPS_KEY !in snap.keys) vault.putMeta(REMOVED_GROUPS_KEY, found.size.toString())
            }
            // The relay deletes of this phone's own delivery inboxes of these groups go into
            // the relay purge list in the SAME commit as the removal list, i.e. strictly before
            // any group is deleted (a group's delete is its own transaction on both platforms
            // and cannot be nested). A crash after it leaves queued deletes only for groups the
            // removal list makes the resumed run remove. A failure of this commit is retried
            // once without the purge entries (today's behaviour: the relay keeps those inboxes
            // until it expires them); it never keeps an old group or fails the unlock.
            val purges = oldGroupPurges({ vault.getMeta(it) }, snap.keys, found)
            // A read-capability rotation 2.0 left pending for one of these groups goes in the
            // same commit: its entry and marker are removed, and its inbox's queued delete
            // tries every capability the relay may hold. Best effort: a read that failed
            // leaves that entry to the rotation pass, it never stops the run.
            val rotations = oldRotations({ vault.getMeta(it) }, snap.keys, old.toSet(), purges.inboxes.toMap())
            val removeRotations = {
                rotations.list?.let { if (it.isEmpty()) vault.deleteMeta(GroupV2MoveRotation.LIST_KEY) else vault.putMeta(GroupV2MoveRotation.LIST_KEY, it.joinToString(",")) }
                for (k in rotations.markerKeys) vault.deleteMeta(k)
            }
            val inboxes = LinkedHashMap<String, String>()
            for ((id, cap) in purges.inboxes) inboxes[id] = cap
            for ((id, caps) in rotations.caps) inboxes[id] = caps.joinToString("|")
            val queued = !(purges.isEmpty() && rotations.isEmpty()) && try {
                val expiresAt = nowMs + RelayPurgeQueue.LIFETIME_MS
                vault.withTransaction {
                    for ((id, caps) in inboxes) vault.putMeta(RelayPurgeQueue.key(id), "$expiresAt|$caps")
                    for (k in purges.createKeys) vault.deleteMeta(k)
                    removeRotations()
                    writeAhead()
                }
                true
            } catch (e: Throwable) {
                platformLogWarn(TAG, "first unlock: old-group relay deletes not queued (${inboxes.size}): ${e::class.simpleName}")
                false
            }
            if (!queued) {
                vault.withTransaction { writeAhead() }
                // Without the queue the relay keeps those inboxes until it expires them; a
                // rotation entry left behind would only keep probing one. Best effort.
                if (!rotations.isEmpty()) {
                    try { vault.withTransaction { removeRotations() } } catch (e: Throwable) {
                        platformLogWarn(TAG, "first unlock: old-group rotation not removed: ${e::class.simpleName}")
                    }
                }
            }
            if (queued && inboxes.isNotEmpty()) {
                platformLog(TAG, "first unlock: ${inboxes.size} old-group inbox(es) queued for a relay delete")
            }
        }
        var failed: NotProvenReason? = null
        for (gid in old) {
            try {
                // Rows, members, the relay record, parked invites and every group-scoped key
                // of the shared purge classifiers, in one transaction (both platforms).
                vault.deleteGroup(gid)
            } catch (e: Exception) {
                platformLogWarn(TAG, "old group not removed: ${e::class.simpleName}")
                failed = failed ?: NotProvenReason.GROUP_DELETE
            }
        }
        // Whatever else still names a removed group (a tombstone, a move-rotation entry,
        // a deferred control), except the leave obligations the relay has not answered.
        val keys = vault.metaKeysOrNull() ?: return Removal(old.size, failed ?: NotProvenReason.READ)
        val deletedHere = HashSet<String>()
        for (k in keys) {
            val residue = old.any { gid -> k.contains(gid) } && !k.startsWith(GroupV2MetaKeys.LEAVE_PREFIX)
            val oldOnly = k in OLD_GROUP_ONLY_KEYS || OLD_GROUP_ONLY_PREFIXES.any { k.startsWith(it) }
            if (residue || oldOnly) {
                try { vault.deleteMeta(k); deletedHere.add(k) } catch (_: Exception) { failed = failed ?: NotProvenReason.KEY_DELETE }
            }
        }
        if (failed == null && old.isNotEmpty()) {
            try { vault.deleteMeta(REMOVING_KEY) } catch (_: Exception) { failed = NotProvenReason.KEY_DELETE }
        }
        // Parked invites of the old relay format. A key the loop above has just deleted is
        // not read again: its absence now is our own delete, not a failed read.
        for (k in keys) {
            if (!k.startsWith(GroupV2MetaKeys.INVITE_PREFIX) || k in deletedHere) continue
            // Listed but read back as nothing: a failed read, left for the next unlock.
            val v = try { vault.getMeta(k) } catch (_: Exception) { null }
            if (v == null) { failed = failed ?: NotProvenReason.READ; continue }
            if (inviteIsOld(v)) {
                try { vault.deleteMeta(k) } catch (_: Exception) { failed = failed ?: NotProvenReason.KEY_DELETE }
            }
        }
        return Removal(old.size, failed)
    }

    // ------------------------------------------------------------------ step 4

    /**
     * One contact's upgrade in ONE transaction (or, with [inTransaction], inside the
     * caller's, where a throw rolls the caller back; a RETRY there is only returned, with
     * nothing of this contact changed): the ratchet state, the
     * hello, the confirmed address, and the row secret with its mark. [keys] is a complete
     * key list taken before. Idempotent.
     *
     * The row secret is replaced for EVERY v3 row (13.5) whatever happens to the state (a
     * lost, absent or corrupt state included: both sides must seal the channel-lost notice
     * with the same secret), and only when [keys] PROVES the mark missing, so it is derived
     * exactly once.
     *
     * A state that was ALREADY RAT2 before this call (lost or not) never gets the row secret
     * derived: every write of a RAT2 state puts the mark in the same transaction (the
     * upgrade here, the QR birth in [PairingVault], the introduction's commit in
     * [ReferralManager]; 2.0 never wrote one), so its row secret is already the 3.0 one.
     * Such a state without its mark can only come from a move bundle that lost the mark
     * (an export that took a failed read for an absent key): only the mark is written, as
     * a second derivation would silently break the channel-lost notice and the relay-group
     * contact tags with the peer.
     */
    internal fun upgradeContact(
        vault: VaultDatabase, contactId: String, keys: Set<String>, nowMs: Long, inTransaction: Boolean = false,
    ): UpgradeOutcome {
        val lost = MessageManager.drLostKey(contactId) in keys
        val stateListed = VaultRatchetStore.stateKey(contactId, MessageManager.RATCHET_TEXT_CHANNEL) in keys
        val markMissing = rowMarkKey(contactId) !in keys
        var outcome = UpgradeOutcome.RETRY
        val work = {
            outcome = if (lost) UpgradeOutcome.CORRUPT
            else RatchetManager.upgradeStoredState(VaultRatchetStore(vault), contactId, MessageManager.RATCHET_TEXT_CHANNEL) { nowMs }
            // The list names a state that read back as nothing: a failed read.
            if (outcome == UpgradeOutcome.ABSENT && stateListed) throw NotProven()
            if (outcome == UpgradeOutcome.UPGRADED) {
                // The peer's address came from the code shown in person, in 2.0: confirmed.
                vault.putMeta(MessageManager.drAnnounceConfirmedKey(contactId), "1")
            }
            if (outcome != UpgradeOutcome.RETRY && markMissing) {
                val alreadyRat2 = outcome == UpgradeOutcome.ALREADY || (lost && storedStateIsRat2(vault, keys, contactId))
                if (alreadyRat2) vault.putMeta(rowMarkKey(contactId), "1") else replaceRowSecret(vault, contactId)
            }
        }
        if (inTransaction) {
            work()
            return outcome
        }
        try {
            vault.withTransaction { work() }
        } catch (e: Throwable) {
            platformLogWarn(TAG, "contact upgrade rolled back: ${e::class.simpleName}")
            return UpgradeOutcome.RETRY
        }
        return outcome
    }

    /**
     * Deletes [retiredRatchetMetaKeysForContact] of every v3 contact in [snap] (the ones
     * the sequence keeps; an older contact goes whole with [removeOlderContacts]). Only
     * keys the counted list names are touched, and nothing here reads or changes a key
     * 3.0 uses. Best effort and never retried: a failed delete is logged (no identifier)
     * and neither fails nor blocks the upgrade or its proof; the key then stays until the
     * contact is deleted, where the purge list removes it.
     */
    private fun removeRetiredKeys(vault: VaultDatabase, snap: Snapshot) {
        var failed = 0
        for (c in snap.contacts) {
            if (!c.ratchetBootstrapV3) continue
            for (k in retiredRatchetMetaKeysForContact(c.contactId)) {
                if (k !in snap.keys) continue
                try { vault.deleteMeta(k) } catch (_: Throwable) { failed++ }
            }
        }
        if (failed > 0) platformLogWarn(TAG, "first unlock: $failed retired key(s) not deleted (they go with the contact)")
    }

    /**
     * Removes the 2.0 per-contact group inbox of every v3 contact in [snap]: the rows
     * [MessageManager.DIR_OUTBOUND_GRP] (the peer's inbox and its write capability) and
     * [MessageManager.DIR_INBOUND_GRP] (our own inbox and its read capability). Nothing
     * in 3.0 sends, drains, peeks, rotates or registers either.
     *
     * Per contact, ONE transaction, decided on the rows read inside it:
     *  - every own (`inbound-grp`) row with a well-formed id and capability is WRITTEN AHEAD
     *    into the relay purge list ([RelayPurgeQueue]: `relay-purge/<inbox>` = `<expiry>|<read
     *    cap>`, 7 days, run a few per control sweep once a transport is up; no transport exists
     *    here) and then deleted, row by row ([VaultDatabase.deleteInboxRow]). So an own row is
     *    never deleted without its queued relay delete in the same commit. The relay delete
     *    also drops a push registration the old inbox still had (the relay keeps it in the
     *    inbox object).
     *  - an own row whose id or capability is malformed is left alone (nothing could delete
     *    it on the relay);
     *  - every peer (`outbound-grp`) row that was read is deleted; that inbox is the peer's to
     *    delete, nothing is sent.
     * A row the read did not return is not touched (a short read removes less, never more).
     * A throw rolls the whole contact back: nothing queued, nothing deleted.
     * The pending read-cap rotation marker of our group inbox (`cap-pend/<id>/inbound-grp`)
     * is a retired key: [removeRetiredKeys] deletes it.
     *
     * Best effort, OUTSIDE [proveByReadBack], like [removeRetiredKeys]: a failure here is a
     * count in the log and never fails or blocks the unlock, and the marker still reaches
     * "done" in the same run, so this step is NOT tried again. A row it left is inert: it has
     * no reader, is no longer rotated or push-registered, and goes with the contact (the
     * contact delete removes every direction and deletes our own inbox on the relay,
     * [MessageManager.CONTACT_DELETE_READ_DIRECTIONS]). Inside the proof, a delete that kept
     * failing would keep the marker from ever reaching "done", and an unproven first unlock
     * keeps the phone from working normally; that is far worse than an inert row.
     *
     * Known residual: an own group inbox whose read capability was mid-rotation under 2.0
     * (`cap-pend/<id>/inbound-grp` present) may hold the other capability at the relay, so its
     * queued delete can fail until the entry expires; the inbox then lives until the relay's
     * own expiry.
     */
    private fun removeGroupInboxRows(vault: VaultDatabase, snap: Snapshot, nowMs: Long) {
        val dirs = setOf(MessageManager.DIR_OUTBOUND_GRP, MessageManager.DIR_INBOUND_GRP)
        val v3 = snap.contacts.filter { it.ratchetBootstrapV3 }.map { it.contactId }.toSet()
        if (v3.isEmpty()) return
        fun rowsOf(contactId: String): List<InboxIdRecord> = try {
            vault.getAllInboxIds().filter { it.contactId == contactId && it.direction in dirs }
        } catch (_: Throwable) {
            dirs.mapNotNull { d -> try { vault.getInboxIdForContact(contactId, d) } catch (_: Throwable) { null } }
        }
        val expiresAt = nowMs + RelayPurgeQueue.LIFETIME_MS
        var removed = 0
        var failed = 0
        for (id in v3) {
            if (rowsOf(id).isEmpty()) continue
            try {
                vault.withTransaction {
                    for (r in rowsOf(id)) {
                        if (r.direction == MessageManager.DIR_INBOUND_GRP) {
                            val cap = r.cap
                            if (!isValidInboxId(r.inboxId) || cap == null || !isValidCapability(cap)) continue
                            vault.putMeta(RelayPurgeQueue.key(r.inboxId), "$expiresAt|$cap")
                        }
                        vault.deleteInboxRow(id, r.direction, r.inboxId)
                    }
                }
                removed++
            } catch (_: Throwable) {
                failed++
            }
        }
        if (removed > 0 || failed > 0) {
            platformLog(TAG, "first unlock: group inbox removed for $removed contact(s), $failed left (they go with the contact)")
        }
    }

    /**
     * True when the stored state of [contactId] is a RAT2 state (format byte). Only a key
     * [keys] lists is read; a listed key that reads back as nothing is a failed read
     * ([NotProven]). Absent, not base64 or empty: false.
     */
    private fun storedStateIsRat2(vault: VaultDatabase, keys: Set<String>, contactId: String): Boolean {
        val raw = listedValue(vault, keys, VaultRatchetStore.stateKey(contactId, MessageManager.RATCHET_TEXT_CHANNEL)) ?: return false
        val bytes = try { decodeBase64(raw) } catch (_: Exception) { return false }
        try {
            return bytes.isNotEmpty() && bytes[0] == DoubleRatchet.SER_VERSION_RAT2
        } finally {
            bytes.secureWipe()
        }
    }

    /**
     * Deletes every 2.0 fan-out group obligation (`grp_ctl_pend:<groupId>:<contactId>`,
     * [GroupMetaKeys.CTL_PEND_PREFIX]) the counted key list names, whatever group it names:
     * 2.0 wrote one per member a leave did not reach AFTER the group's local delete, so most
     * name a group this run no longer sees. Nothing in 3.0 writes or reads one (no fan-out
     * group, no control sweep that redrives it), so it is only residue naming a group and a
     * contact. Only listed keys are touched; nothing is read. Best effort, never retried,
     * outside [proveByReadBack] (like [removeRetiredKeys]): a key a failed delete left goes
     * with its contact ([isGroupMetaResidueForContact]).
     */
    private fun removeFanOutObligations(vault: VaultDatabase, snap: Snapshot) {
        var failed = 0
        for (k in snap.keys) {
            if (!k.startsWith(GroupMetaKeys.CTL_PEND_PREFIX)) continue
            try { vault.deleteMeta(k) } catch (_: Throwable) { failed++ }
        }
        if (failed > 0) platformLogWarn(TAG, "first unlock: $failed old group obligation(s) not deleted (they go with the contact)")
    }

    /** 13.5: the row secret becomes the 3.0 one, with the mark, in the caller's transaction. */
    private fun replaceRowSecret(vault: VaultDatabase, contactId: String) {
        // The contact is in a counted list: a null here is a failed read.
        val row = vault.getContact(contactId) ?: throw NotProven()
        val ss3 = rowSecret3(row.sharedSecret)
        try {
            vault.insertContact(row.copy(sharedSecret = ss3))
            vault.putMeta(rowMarkKey(contactId), "1")
        } finally {
            row.sharedSecret.secureWipe()
            ss3.secureWipe()
        }
    }

    // ------------------------------------------------------------------ step 5

    /**
     * Spec 5.1 step 4, from counted reads only: no old group and no removal list left, no
     * old-format invite, every v3 row carries its row mark, and every v3 state the key list
     * names is RAT2 (a lost contact's, or one that does not decode at all, excepted: those
     * show "pair again"). Older (pre-v3) contacts are allowed: [removeOlderContacts] removes them.
     */
    /** Null when proven; otherwise the first check that failed. */
    private fun proveByReadBack(vault: VaultDatabase): NotProvenReason? {
        val snap = Snapshot.read(vault) ?: return NotProvenReason.READ
        return try {
            if (REMOVING_KEY in snap.keys) return NotProvenReason.REMOVAL_LIST
            if (oldGroupIds(vault, snap.keys, snap.groups).isNotEmpty()) return NotProvenReason.OLD_GROUP
            for (k in snap.keys) {
                if (k.startsWith(GroupV2MetaKeys.INVITE_PREFIX) && inviteIsOld(listedValue(vault, snap.keys, k)!!)) return NotProvenReason.OLD_INVITE
            }
            for (c in snap.contacts) {
                if (!c.ratchetBootstrapV3) continue
                val id = c.contactId
                if (rowMarkKey(id) !in snap.keys) return NotProvenReason.ROW_MARK
                if (MessageManager.drLostKey(id) in snap.keys) continue
                val raw = listedValue(vault, snap.keys, VaultRatchetStore.stateKey(id, MessageManager.RATCHET_TEXT_CHANNEL)) ?: continue
                if (!isRat2OrUndecodable(raw)) return NotProvenReason.OLD_STATE
            }
            null
        } catch (_: NotProven) {
            NotProvenReason.READ
        } finally {
            snap.wipe()
        }
    }

    /** True for a RAT2 state, and for one no build can read (left to show "pair again"). */
    private fun isRat2OrUndecodable(raw: String): Boolean {
        val bytes = try { decodeBase64(raw) } catch (_: Exception) { return true }
        try {
            if (bytes.isEmpty()) return true
            if (bytes[0] == DoubleRatchet.SER_VERSION_RAT2) return true
            val r = try { DoubleRatchet.deserialize(bytes.copyOf()) } catch (_: Exception) { return true }
            r.wipe()
            return false
        } finally {
            bytes.secureWipe()
        }
    }

    // ------------------------------------------------------------------ device move

    /**
     * A bundle after [filterSnapshot]: what is imported, and how much was left out.
     * [groupInboxPurges]: (inbox id, read capability) of every own inbox the filter left out:
     * the kept contacts' own 2.0 group inboxes, this phone's delivery inboxes of the dropped
     * old relay groups ([oldGroupPurges]) and the own inboxes of the dropped older contacts
     * ([droppedContactPurges]); the import queues their relay delete.
     */
    class Filtered(
        val snapshot: VaultSnapshot,
        val removedGroups: Int,
        val removedContacts: Int,
        val groupInboxPurges: List<Pair<String, String>> = emptyList(),
    )

    /** A 2.0 group-inbox row (`outbound-grp` / `inbound-grp`). 3.0 keeps none. */
    internal fun isGroupInboxRow(r: InboxIdRecord): Boolean =
        r.direction == MessageManager.DIR_OUTBOUND_GRP || r.direction == MessageManager.DIR_INBOUND_GRP

    /**
     * [snapshot] without its 2.0 group-inbox rows, and the (inbox id, read capability) of
     * each of OUR group inboxes among them whose id and capability are well formed (the
     * relay delete a move import queues, [RelayPurgeQueue]). The peer's inboxes
     * (`outbound-grp`) are only dropped. Used for every move import, whatever the bundle
     * version ([VaultSnapshotIo.import]).
     */
    internal fun withoutGroupInboxRows(snapshot: VaultSnapshot): Pair<VaultSnapshot, List<Pair<String, String>>> {
        if (snapshot.inboxes.none { isGroupInboxRow(it) }) return snapshot to emptyList()
        val purges = snapshot.inboxes.mapNotNull { r ->
            val cap = r.cap
            if (r.direction == MessageManager.DIR_INBOUND_GRP && isValidInboxId(r.inboxId) &&
                cap != null && isValidCapability(cap)
            ) r.inboxId to cap else null
        }.distinctBy { it.first }
        return snapshot.copy(inboxes = snapshot.inboxes.filterNot { isGroupInboxRow(it) }) to purges
    }

    /**
     * A 2.0 bundle is filtered BEFORE it is written (5.1): older contacts and every group of
     * an old kind (by the record's format byte, as in [run]) are dropped with every row and
     * key that names them, and so are the kept contacts' group-inbox rows
     * ([withoutGroupInboxRows]). The dropped old relay groups' own delivery inboxes are added
     * to [Filtered.groupInboxPurges] (queued inside the import transaction, as in [run]) and a
     * create op that already became one of them is not imported ([oldGroupPurges]). The
     * dropped older contacts' own inboxes get their relay delete queued the same way
     * ([droppedContactPurges]), as the first unlock's [deleteContactAndPurgeRelay] does for
     * an older contact already in the vault. The 2.0 fan-out leave obligations
     * (`grp_ctl_pend:`) are not imported: nothing in 3.0 reads them. What remains is
     * upgraded inside the import transaction by [upgradeAllInImport]; the counts go to the
     * two removed-dialogs.
     */
    fun filterSnapshot(snapshot: VaultSnapshot): Filtered {
        val droppedContacts = snapshot.contacts.filter { isOlderContact(it) }.map { it.contactId }.toSet()
        val groupIds = (snapshot.groups.map { it.groupId } +
            snapshot.meta.keys.filter { it.startsWith(GroupV2MetaKeys.STATE_PREFIX) }.map { it.removePrefix(GroupV2MetaKeys.STATE_PREFIX) }).toSet()
        val droppedGroups = groupIds.filter { gid ->
            val raw = snapshot.meta[GroupV2MetaKeys.stateKey(gid)] ?: return@filter true
            val format = V3OldData.stateFormatOf(raw) ?: return@filter false
            V3OldData.isOldStateFormat(format)
        }.toSet()
        val dropped = (droppedContacts + droppedGroups).filter { it.length >= MIN_ID_CHARS }
        fun names(k: String) = dropped.any { k.contains(it) }
        // The kept contacts' keys 3.0 no longer uses are not imported.
        val retired = snapshot.contacts.filter { it.contactId !in droppedContacts }
            .flatMap { retiredRatchetMetaKeysForContact(it.contactId) }.toHashSet()
        // The dropped old relay groups' own delivery inboxes get their relay delete queued by
        // the import, like the group inboxes below; a create that became one of them is dropped.
        val oldPurges = oldGroupPurges({ snapshot.meta[it] }, snapshot.meta.keys, droppedGroups)
        val createsDone = oldPurges.createKeys.toHashSet()
        val meta = snapshot.meta.filter { (k, v) ->
            !names(k) && k !in retired && k !in createsDone && k !in OLD_GROUP_ONLY_KEYS && OLD_GROUP_ONLY_PREFIXES.none { k.startsWith(it) } &&
                !k.startsWith(GroupMetaKeys.CTL_PEND_PREFIX) &&
                !(k.startsWith(GroupV2MetaKeys.INVITE_PREFIX) && inviteIsOld(v))
        }
        val contactPurges = droppedContactPurges(snapshot.inboxes, droppedContacts)
        snapshot.contacts.filter { it.contactId in droppedContacts }.forEach { it.sharedSecret.secureWipe() }
        // The kept contacts' 2.0 group-inbox rows are not imported either; our own group
        // inbox gets its relay delete queued by the import.
        val (kept, groupInboxPurges) = withoutGroupInboxRows(
            VaultSnapshot(
                contacts = snapshot.contacts.filter { it.contactId !in droppedContacts },
                inboxes = snapshot.inboxes.filter { it.contactId !in droppedContacts },
                groups = snapshot.groups.filter { it.groupId !in droppedGroups },
                members = snapshot.members.filter { it.groupId !in droppedGroups },
                meta = meta,
            ),
        )
        return Filtered(
            kept,
            removedGroups = droppedGroups.size,
            removedContacts = droppedContacts.size,
            groupInboxPurges = (groupInboxPurges + oldPurges.inboxes + contactPurges).distinctBy { it.first },
        )
    }

    /**
     * (inbox id, read capability) of every OWN inbox row of the [dropped] contacts: the
     * directions a contact delete relay-deletes ([MessageManager.CONTACT_DELETE_READ_DIRECTIONS]),
     * with a well-formed id and capability. Every such row the bundle holds is taken (a
     * superseded one too: it is ours and the contact is gone, so a delete of it is at worst
     * answered 404). The peer's inboxes (outbound rows) are only dropped.
     */
    internal fun droppedContactPurges(inboxes: List<InboxIdRecord>, dropped: Set<String>): List<Pair<String, String>> {
        if (dropped.isEmpty()) return emptyList()
        return inboxes.mapNotNull { r ->
            val cap = r.cap
            if (r.contactId in dropped && r.direction in MessageManager.CONTACT_DELETE_READ_DIRECTIONS &&
                isValidInboxId(r.inboxId) && cap != null && isValidCapability(cap)
            ) r.inboxId to cap else null
        }.distinctBy { it.first }
    }

    /**
     * Inside a move import's transaction, after the bundle's rows and keys were written:
     * every imported v3 contact is upgraded and its row secret replaced (one the bundle
     * carries upgraded and marked is left as it is; one already RAT2 without its mark only
     * gets the mark, see [upgradeContact]). A throw (a failed write, or a state the key
     * list names that reads back as nothing) rolls the whole import back. A contact whose
     * upgrade answers RETRY (the state read or the key generation failed; nothing of that
     * contact was changed) does NOT stop the import: it is imported as it came, on its
     * 2.0 state and row secret with no mark, and the first unlock the import re-arms
     * upgrades it at the next session start, as it does for a RETRY there. Until then
     * that contact is waiting (sends refused, as for any contact not upgraded yet).
     * [importedKeys]: the keys the import wrote, the complete list of what the bundle
     * holds for these contacts.
     */
    fun upgradeAllInImport(vault: VaultDatabase, contacts: List<ContactRecord>, importedKeys: Set<String>, nowMs: Long = currentTimeMillis()) {
        for (c in contacts) {
            if (!c.ratchetBootstrapV3) continue
            upgradeContact(vault, c.contactId, importedKeys, nowMs, inTransaction = true)
        }
    }
}
