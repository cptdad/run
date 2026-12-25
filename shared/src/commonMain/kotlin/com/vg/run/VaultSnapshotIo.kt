package com.vg.run

// ---------------------------------------------------------------------------
// VaultSnapshotIo — export/import between VaultDatabase and VaultSnapshot
// (docs/device-move.md, "Move to new device", area 2).
//
// Pure vault I/O: no relay, no sealing/chunking (MigrationBundle.kt), no
// orchestration (MoveManager.kt). Both directions run against the
// commonMain VaultDatabase interface so they are identical on Android and
// iOS by construction — only the interface's Android/iOS actuals differ.
// ---------------------------------------------------------------------------

object VaultSnapshotIo {

    /**
     * Reads every migratable record out of [db]: all contacts, EVERY inbox row
     * of every direction (not just the operational one — [VaultDatabase.getAllInboxIds]),
     * all groups and their members, and every `_meta` row that passes
     * [MoveMetaPolicy.isAllowedKey]. Read-only — never calls a mutating
     * [VaultDatabase] method, so the vault is unchanged by exporting it.
     *
     * No `_meta` row is ever dropped silently: the key list must be a complete one
     * ([VaultDatabase.metaKeysOrNull]), and a listed key whose value reads back as
     * nothing (on iOS a failed read answers null instead of throwing) fails the whole
     * export with [IncompleteSnapshotException], exactly as the throwing read does on
     * Android. The one exception is a key a fresh complete list no longer names: it was
     * deleted between the listing and the read, so it is not part of the vault any more.
     * A dropped row would otherwise go unnoticed on the new phone: a lost row mark
     * (`dr-ss3/`) makes its first unlock see an unmarked row, a lost ratchet state a dead
     * contact.
     */
    fun export(db: VaultDatabase): VaultSnapshot {
        val keys = db.metaKeysOrNull() ?: throw IncompleteSnapshotException()
        val meta = LinkedHashMap<String, String>()
        for (key in keys) {
            if (!MoveMetaPolicy.isAllowedKey(key)) continue
            val value = db.getMeta(key)
            if (value != null) { meta[key] = value; continue }
            val again = db.metaKeysOrNull()
            if (again == null || key in again) throw IncompleteSnapshotException()
        }
        val groups = db.getAllGroups()
        val snapshot = VaultSnapshot(
            contacts = db.getAllContacts(),
            inboxes = db.getAllInboxIds(),
            groups = groups,
            members = groups.flatMap { db.getGroupMembers(it.groupId) },
            meta = meta,
        )
        // A v3 contact is ONLY its stored ratchet state — it can never be re-initialised
        // (docs/ratchet-bootstrap-plan.md §3.5). A `_meta` read that answered null (an
        // iOS read error does) would otherwise drop that state silently while the row
        // and its v3 flag travel: a dead contact on the new phone with no "pair again".
        // Refuse the whole export instead; the caller reports the existing retryable
        // move failure and this vault is not touched. A legacy contact is unaffected.
        if (v3ContactsMissingRatchetState(snapshot)) throw IncompleteSnapshotException()
        return snapshot
    }

    /** A snapshot that would leave out a vault row it lists, such as a v3 contact's ratchet state. */
    class IncompleteSnapshotException : Exception("a vault row is missing from the snapshot")

    /**
     * True when a contact with [ContactRecord.ratchetBootstrapV3] has no
     * `dr/<id>/text` entry in [snapshot]'s meta. Checked on export, on encode and on
     * decode, so no bundle — from this build or an older one — can create a v3
     * contact without its state. Never true for a snapshot with no v3 contact.
     */
    fun v3ContactsMissingRatchetState(snapshot: VaultSnapshot): Boolean =
        snapshot.contacts.any { c ->
            c.ratchetBootstrapV3 &&
                snapshot.meta[VaultRatchetStore.stateKey(c.contactId, MessageManager.RATCHET_TEXT_CHANNEL)].isNullOrEmpty()
        }

    /**
     * Imports [snapshot] into [db] inside ONE [VaultDatabase.withTransaction]:
     * every row lands together or (on a throw) none do.
     *
     * - Contacts are upserted with `+[counterJump]` on the outbound counters —
     *   [ContactRecord.outboundCounter] and [ContactRecord.outboundCtlCounter] (D3,
     *   docs/device-move.md) — cheap insurance against anything the old phone sent
     *   between the snapshot and the freeze: the peer enforces strict-monotonic per
     *   channel, so a counter the old phone already spent would be dropped as a replay
     *   and the message silently lost. The 2.0 group counter
     *   [ContactRecord.outboundGrpCounter] gets the same jump; it is inert (3.0 has no
     *   group inbox) and kept only because the row encoding keeps the column. Inbound counters and
     *   [ContactRecord.inboundEpoch] travel unchanged (they are baselines we
     *   learned from the peer, not values we spend).
     * - The 2.0 group-inbox rows are NOT imported (any bundle version); each of our own
     *   group inboxes among them gets a `relay-purge/<inbox>` entry in the same
     *   transaction, so the control sweep deletes it on the relay ([RelayPurgeQueue]).
     * - The other inboxes, groups and members are upserted verbatim
     *   (`insertInboxId`/`insertGroup`/`insertGroupMember` are all INSERT-OR-REPLACE
     *   on both actuals, keyed by their primary key, so a contact already present
     *   — should not happen on a fresh vault, but this must be safe regardless —
     *   is replaced, never duplicated).
     * - `_meta` rows are written ONLY when [MoveMetaPolicy.isAllowedKey] passes —
     *   re-checked here rather than trusted from the caller, so a snapshot built
     *   by hand (or a future bug in [export]) can never smuggle a `vlt_*` or other
     *   denied key into the vault.
     * - The post-import read-cap rotation obligations ([moveRotationObligations]:
     *   every owned inbox plus every inbox a pending introduction minted) are
     *   written into [MoveMetaKeys.ROTATE_PENDING], together with the
     *   [MoveMetaKeys.ROTATE_VERSION] marker, INSIDE this transaction and before
     *   [MoveMetaKeys.IMPORTED]. So the store shows either no committed import or a
     *   committed import with every obligation, never an import whose obligations
     *   an interruption lost; a failed obligation write rolls the import back.
     * - [MoveMetaKeys.IMPORTED] is written LAST, strictly after every other write
     *   in the batch, so its presence is proof the whole import landed.
     *
     * Idempotent: if [db] already carries [MoveMetaKeys.IMPORTED] == [bundleId],
     * the transaction no-ops immediately — the counter jump is applied AT MOST
     * ONCE per bundle, so re-running an import (the documented partial-import
     * recovery path) converges instead of double-jumping counters.
     */
    fun import(db: VaultDatabase, bundled: VaultSnapshot, counterJump: Long, bundleId: String, firstUnlockWork: Boolean = false) {
        // 3.0 (build spec 5.1), on the import of a move ([firstUnlockWork]): older contacts
        // and every group of an old kind are dropped BEFORE anything is written; the rest
        // is upgraded inside the transaction below.
        val filtered = if (firstUnlockWork) V3FirstUnlock.filterSnapshot(bundled) else null
        // 3.0 keeps no 2.0 group-inbox row (`outbound-grp` / `inbound-grp`), whatever the
        // bundle version: they are left out here and our own group inbox gets its relay
        // delete written ahead below ([RelayPurgeQueue]; the peer's inbox is the peer's).
        val (snapshot, groupInboxPurges) =
            if (filtered != null) filtered.snapshot to filtered.groupInboxPurges
            else V3FirstUnlock.withoutGroupInboxRows(bundled)
        // Before anything is written (the decoder already refuses such a bundle; this
        // keeps every other caller of import from creating the dead contact either).
        if (v3ContactsMissingRatchetState(snapshot)) throw IncompleteSnapshotException()
        // Pure function of the snapshot: computed before the transaction, so nothing
        // inside it can fail on a scan.
        val obligations = moveRotationObligations(snapshot)
        db.withTransaction {
            if (db.getMeta(MoveMetaKeys.IMPORTED) == bundleId) return@withTransaction

            for (contact in snapshot.contacts) {
                db.insertContact(
                    contact.copy(
                        outboundCounter = contact.outboundCounter + counterJump,
                        outboundCtlCounter = contact.outboundCtlCounter + counterJump,
                        outboundGrpCounter = contact.outboundGrpCounter + counterJump,
                    )
                )
            }
            for (inbox in snapshot.inboxes) db.insertInboxId(inbox)
            if (groupInboxPurges.isNotEmpty()) {
                val expiresAt = currentTimeMillis() + RelayPurgeQueue.LIFETIME_MS
                for ((inboxId, cap) in groupInboxPurges) db.putMeta(RelayPurgeQueue.key(inboxId), "$expiresAt|$cap")
            }
            for (group in snapshot.groups) db.insertGroup(group)
            for (member in snapshot.members) db.insertGroupMember(member)
            for ((key, value) in snapshot.meta) {
                if (MoveMetaPolicy.isAllowedKey(key)) db.putMeta(key, value)
            }
            // Every import arms the first-unlock sequence again, so the next unlock runs and
            // proves it for what this phone now holds (a phone whose own first unlock already
            // finished on an empty vault included).
            db.putMeta(V3FirstUnlock.MARKER_KEY, V3FirstUnlock.MARKER_STARTED)
            if (filtered != null) {
                // Upgrade in place of every v3 contact a 2.0 bundle carries, and what the
                // filter left out is told to the user once (5.1 step 6).
                val importedKeys = snapshot.meta.keys.filter { MoveMetaPolicy.isAllowedKey(it) }.toHashSet()
                V3FirstUnlock.upgradeAllInImport(db, snapshot.contacts, importedKeys)
                if (filtered.removedGroups > 0) db.putMeta(V3FirstUnlock.REMOVED_GROUPS_KEY, filtered.removedGroups.toString())
                if (filtered.removedContacts > 0) db.putMeta(V3FirstUnlock.REMOVED_CONTACTS_KEY, filtered.removedContacts.toString())
            }

            // The rotation obligations commit WITH the import (see the KDoc). `putMeta`
            // throws on failure, which rolls everything above back too.
            if (obligations.isEmpty()) db.deleteMeta(MoveMetaKeys.ROTATE_PENDING)
            else db.putMeta(MoveMetaKeys.ROTATE_PENDING, MoveRotation.encode(obligations))
            db.putMeta(MoveMetaKeys.ROTATE_VERSION, MoveRotation.VERSION)

            // Must be the LAST write in the batch — its presence is what the
            // idempotency guard above (and the caller's "did it land" check) trusts.
            db.putMeta(MoveMetaKeys.IMPORTED, bundleId)
        }
    }
}
