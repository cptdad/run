package com.vg.run

import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Pins the move allowlist to the ratchet purge list: every per-contact ratchet key the
 * codebase knows (`ratchetMetaKeysForContact`) must travel with a move, or the new phone
 * silently loses a per-contact security flag (`ib-bound-seen/` was
 * once missing).
 */
class MoveMetaPolicyPinTest {
    @Test
    fun everyRatchetMetaKeyIsAllowed() {
        val missing = ratchetMetaKeysForContact("c-pin")
            .filterNot { MoveMetaPolicy.isAllowedKey(it) || it in DELIBERATELY_NOT_CARRIED }
        assertTrue(missing.isEmpty(), "ratchet keys not covered by MoveMetaPolicy: $missing")
    }

    /**
     * The ONE purge-list key that deliberately does NOT travel: the old groups'
     * persisted unread attribution (nothing writes it on 3.0). Pinned both ways — it IS purged with the contact, and a bundle
     * never carries it — so the exemption above cannot quietly grow.
     */
    @Test
    fun theGroupUnreadAttributionIsPurgedButNeverCarried() {
        val k = V3OldData.unreadMarkerKey("c-pin")
        assertTrue(k in ratchetMetaKeysForContact("c-pin"), "it must die with the contact")
        assertFalse(MoveMetaPolicy.isAllowedKey(k), "it must not travel in a move bundle")
        assertFalse(k.startsWith("grp_"), "the hyphen keeps the `grp_` allow prefix off it")
        assertTrue(DELIBERATELY_NOT_CARRIED == setOf(k), "the exemption list is exactly this one key")
    }

    /** The interrupted-send mark and its notice are device-local: no allowed prefix matches them. */
    @Test
    fun interruptedSendKeysAreNeverCarried() {
        assertFalse(MoveMetaPolicy.isAllowedKey(InterruptedSend.IN_FLIGHT_META_KEY))
        assertFalse(MoveMetaPolicy.isAllowedKey(InterruptedSend.NOTICE_META_KEY))
    }

    private companion object {
        val DELIBERATELY_NOT_CARRIED = setOf(V3OldData.unreadMarkerKey("c-pin"))
    }

    /**
     * RÚN-06 (owner decision): persisted screenshot notices do not travel, by the
     * same rule as the unread markers — denied explicitly, so a future broad allow
     * prefix cannot pick them up and a bundle from an older build is filtered too.
     */
    @Test
    fun screenshotNoticesAreNeverCarried() {
        for (k in listOf("ssn:g-pin:c-pin:1700000000000", "ssn:c-pin:c-pin:1")) {
            assertFalse(MoveMetaPolicy.isAllowedKey(k), "must not travel: $k")
        }
        assertTrue(ScreenshotNoticeMetaKeys.PREFIX in MoveMetaPolicy.deniedPrefixes)
    }

    /**
     * The two role-collision keys by name. The generic pin above already
     * covers them through `ratchetMetaKeysForContact`, but they are the newest members
     * of that list and the failure mode is silent (a bundle that quietly drops the
     * refusal hands the new phone a fresh window of no-forward-secrecy traffic), so
     * they are named here too.
     */
    @Test
    fun roleCollisionKeysTravelWithTheRatchetState() {
        assertTrue(MoveMetaPolicy.isAllowedKey(MessageManager.drRatUnackedKey("c-pin")))
        assertTrue(MoveMetaPolicy.isAllowedKey(MessageManager.drRefusedKey("c-pin")))
        // …and so does the ratchet state they describe, or the verdict would arrive
        // without the role that produced it.
        assertTrue(MoveMetaPolicy.isAllowedKey("dr/c-pin/${MessageManager.RATCHET_TEXT_CHANNEL}"))
    }

    /**
     * The two role INPUTS by name, for the same reason — the failure
     * mode is silent and one-sided. A bundle that drops them leaves the new phone on
     * the id-order rule, so the first `onCorruptReinit` there can pick the OPPOSITE
     * role from the peer, which is the collision the role-binding exists to remove.
     */
    @Test
    fun roleRuleInputsTravelWithTheRatchetState() {
        assertTrue(MoveMetaPolicy.isAllowedKey(MessageManager.drRoleOrderKey("c-pin")))
        assertTrue(MoveMetaPolicy.isAllowedKey(MessageManager.drPeerRoleRuleV2Key("c-pin")))
    }

    /**
     * The anti-eclipse tombstone travels.
     *
     * It is the only `group_`-prefixed key in the vault — every other group key is
     * `grp_` — so the allowlist's `"grp_"` entry did NOT cover it and a move dropped
     * it silently. The consequence is one-sided and invisible: the tombstone is what
     * makes a later invite to a group the user already LEFT, from a DIFFERENT contact
     * than the original admin, show the eclipse warning. Losing it on a move re-opens
     * that attack for every group the old phone ever left.
     *
     * Pinned in BOTH directions — the allowlist entry and the `grp_` near-miss that
     * hid it — plus the import-side re-filter, which is a second, independent call to
     * the same predicate (`MigrationBundle.decode` and `VaultSnapshotIo.import` both
     * re-filter, so an export-only fix would still be dropped on arrival).
     */
    @Test
    fun antiEclipseAdminTombstoneTravels() {
        assertTrue(
            MoveMetaPolicy.isAllowedKey("group_admin:g-pin"),
            "the M2 anti-eclipse tombstone must survive a device move",
        )
        assertTrue(
            MoveMetaPolicy.isAllowedKey("group_admin:${"g".repeat(40)}"),
            "any groupId suffix, not just a short one",
        )
        // The near-miss that produced the bug: `grp_` does not match `group_admin:`.
        assertFalse(
            "group_admin:g-pin".startsWith("grp_"),
            "if this ever becomes true the explicit prefix above is redundant — check the key name",
        )
        // A group-scoped key that is NOT the tombstone must still travel via `grp_`,
        // so the new entry is additive and did not replace anything.
        assertTrue(MoveMetaPolicy.isAllowedKey("grp_ctl_pend:g-pin:c-pin"))
        assertTrue(MoveMetaPolicy.isAllowedKey("grp_declined"))
    }

    /**
     * v10: the GROUP inbox pair adds a third OWNED read direction, and
     * `cap-pend/<id>/<direction>` is per direction. That marker holds a live inbox
     * OWNER capability mid-rotation, so a move that dropped it would leave the new
     * phone unable to finish a rotation it inherited (the "union {record cap,
     * pending marker}" invariant spans the move). The generic pin above already
     * covers it through `ratchetMetaKeysForContact`; named here because the
     * direction list is the coupling that is easy to forget.
     */
    @Test
    fun theGroupInboxPendingCapMarkerTravels() {
        assertTrue(
            MoveMetaPolicy.isAllowedKey(
                MessageManager.capPendingKey("c-pin", MessageManager.DIR_INBOUND_GRP)
            ),
            "cap-pend/<id>/inbound-grp must survive a device move",
        )
        // 3.0: the group inbox is no longer an owned direction (no rotation, no push);
        // its rows are dropped by the import and by the first unlock, and the marker
        // above is removed by the first unlock's retired-key sweep after the move.
        assertFalse(MessageManager.DIR_INBOUND_GRP in MessageManager.OWNED_READ_DIRECTIONS)
        assertTrue(
            MessageManager.capPendingKey("c-pin", MessageManager.DIR_INBOUND_GRP) in retiredRatchetMetaKeysForContact("c-pin"),
        )
    }

    /**
     * The group-inbox BACKFILL THROTTLE travels, and it is spelled with a
     * HYPHEN so the `grp_` group-manager prefix cannot swallow it by accident.
     *
     * `grp-ann/<contactId>`: the old group-inbox backfill throttle. Nothing writes it
     * on 3.0, but a leftover is not removed by V3FirstUnlock, so it keeps travelling
     * with its contact exactly as before and dies with it.
     */
    @Test
    fun theGroupInboxBackfillThrottleTravels() {
        assertTrue(
            MoveMetaPolicy.isAllowedKey(V3OldData.groupInboxBackfillKey("c-pin")),
            "grp-ann/<id> keeps travelling with its contact",
        )
        // The near-miss that made this need its own entry.
        assertFalse(
            V3OldData.groupInboxBackfillKey("c-pin").startsWith("grp_"),
            "if this ever becomes true the explicit prefix is redundant — check the key name",
        )
        // …and it dies with the contact.
        assertTrue(V3OldData.groupInboxBackfillKey("c-pin") in ratchetMetaKeysForContact("c-pin"))
    }

    @Test
    fun moveOwnKeysAndSelectorKeysNeverTravel() {
        listOf(
            MoveMetaKeys.FROZEN, MoveMetaKeys.HANDLE, MoveMetaKeys.IMPORTED, "mig_rotate_pending", "mig_rot_v",
            "vlt_a", "vlt_c", "vlt_rc", "pin_failed_attempts_v2", "inactivity_armed_v1",
            "review_prompt_v1", "update_nudge_v1", "onboard_push_prompt_v1",
            // The one-time push-consent migration latch. It must NOT
            // travel — the new phone has no legacy plaintext level to migrate,
            // so carrying the latch would only stop it establishing its own.
            NotificationLevelStore.VAULT_MARKER_KEY,
            // The 2.0 older-pairing notice's leftovers (3.0 deletes them at first unlock).
            *V3FirstUnlock.LEFTOVER_KEYS.toTypedArray(),
            // K-09: the pending-VACUUM marker is housekeeping for THIS phone's file;
            // the new phone's vault never held the legacy table.
            LEGACY_VACUUM_PENDING_META_KEY,
        ).forEach { assertFalse(MoveMetaPolicy.isAllowedKey(it), "must not travel: $it") }
    }

    /**
     * The contact-list headings (`list_headings_v1`) are the user's own arrangement of the
     * list and travel with the vault: allowed, and matched by NO denied prefix.
     */
    @Test
    fun theContactListHeadingsTravel() {
        assertTrue(ListHeadings.META_KEY in MoveMetaPolicy.allowedPrefixes)
        assertFalse(MoveMetaPolicy.deniedPrefixes.any { ListHeadings.META_KEY.startsWith(it) })
        assertTrue(MoveMetaPolicy.isAllowedKey(ListHeadings.META_KEY))
        assertTrue(MoveMetaPolicy.isAllowedKey("list_headings_v1"), "the key name itself is pinned")
    }

    /**
     * The 2.0 older-pairing notice's leftovers are denied explicitly (a future broad allow
     * prefix cannot pick them up), and the count of contacts 3.0 removed stays on the old
     * phone (a move import sets its own). The key names themselves are pinned.
     */
    @Test
    fun theOlderPairingLeftovers_andTheRemovedCount_areNeverCarried() {
        for (k in V3FirstUnlock.LEFTOVER_KEYS) {
            assertTrue(MoveMetaPolicy.deniedPrefixes.any { k.startsWith(it) }, "$k is denied")
        }
        for (k in V3FirstUnlock.LEFTOVER_KEYS + listOf(V3FirstUnlock.REMOVED_CONTACTS_KEY,
                "older_pairing_sunset_v1", "older_pairing_banner_v1", "older_pairing_removed_v1")) {
            assertFalse(MoveMetaPolicy.allowedPrefixes.any { k.startsWith(it) }, "no allowed prefix matches $k")
            assertFalse(MoveMetaPolicy.isAllowedKey(k), "$k must not travel")
        }
    }
}
