package com.vg.run

// ---------------------------------------------------------------------------
// RÚN-03 — which kind of pairing a contact was made with, as both contact menus
// show it ("Current" / "Older pairing"), and the contact list's one dismissible
// banner while at least one contact still uses an older pairing.
//
// ONE rule for both platforms. The label is a projection of the persisted row flag
// `ContactRecord.ratchetBootstrapV3` (DB v11, docs/vault-relay-internals.md, the
// one-time ratchet bootstrap section), read from the record the contact list has
// already loaded — never `MessageManager.isRatchetBootstrapV3`, which needs a live
// transport and answers false on a read error (that would mislabel a current
// contact "older"). Nothing here changes a pairing: an app update never flips the
// flag, and pairing again makes a NEW contact; [PairAgain] below carries the name and
// memory note over and retires the old contact once the new one is saved.
// ---------------------------------------------------------------------------

/** The pairing a contact was made with. A label, not a health state (`dr-lost` is separate). */
enum class ContactPairingKind {
    /** Made with the one-time key exchange (both phones on 1.6.70 or later). */
    CURRENT,
    /** Made before it, or with a phone running an older build. Stays so for life. */
    OLDER,
}

object ContactPairing {
    /** The label of [record], from its persisted row flag. */
    fun kindOf(record: ContactRecord): ContactPairingKind =
        if (record.ratchetBootstrapV3) ContactPairingKind.CURRENT else ContactPairingKind.OLDER

    /** Swift-friendly shorthand for `kindOf(record) == OLDER`. */
    fun isOlder(record: ContactRecord): Boolean = kindOf(record) == ContactPairingKind.OLDER

    /** How many of [kinds] are older pairings (what the banner counts). */
    fun olderCount(kinds: List<ContactPairingKind>): Int = kinds.count { it == ContactPairingKind.OLDER }

    /**
     * True when a NEW pairing just came out as an older one: the other phone's code
     * had no one-time key, i.e. it runs a build before the exchange. Drives the
     * add-contact note ("ask them to update, then pair again").
     */
    fun savedAsOlder(outcome: PairingSaveOutcome): Boolean = outcome == PairingSaveOutcome.SAVED_LEGACY
}

/**
 * What "Pair again" keeps of the contact it replaces: the alias and the memory note, nothing
 * else (not the trust level, vouch provenance, counters or block state — the person is paired
 * in person now). Holds no secret.
 */
data class PairAgainCarryOver(val alias: String, val mnemonic: String)

/**
 * "Pair again" for an existing contact (owner order 2026-12-05). The pairing itself is the
 * normal one: a NEW random contact id through [PairingSession.save], with this carry-over as its
 * alias and mnemonic (aliases are not unique in the vault, so the old and the new contact may
 * share one for a moment). Then, and only then, the OLD contact is deleted through the
 * platform's ordinary full delete path. Order is load-bearing: the new contact is saved FIRST
 * and its pairing COMPLETE ([retireDue]: not while this phone still waits for the other one's
 * scan-back), the old one deleted AFTER, so a cancelled or failed pairing never costs the
 * existing contact.
 * Both screens call these two rules; neither hardcodes them.
 */
object PairAgain {
    /** The alias and memory note of [old], to put on the new contact. */
    fun carryOver(old: ContactRecord): PairAgainCarryOver = PairAgainCarryOver(old.alias, old.mnemonic)

    /** True when [outcome] means the new contact exists, so the old one is replaced (deleted). */
    fun replacesOld(outcome: PairingSaveOutcome): Boolean =
        outcome == PairingSaveOutcome.SAVED_V3 || outcome == PairingSaveOutcome.SAVED_LEGACY

    /**
     * True when the old contact goes NOW: the new one is saved ([replacesOld]) AND its pairing is
     * complete on this phone, i.e. the screen is at its Done step and is not waiting for the
     * other phone's scan-back. While it waits, the user can still cancel or start again, which
     * deletes the half-made NEW contact; the old one must still be there then.
     *
     * [announcePending]: this phone scanned the other one's full code and must hand its own
     * inboxes over in an announce, and the relay has not accepted that announce yet. Until it
     * has, the other phone cannot complete the pairing, so the old contact stays: a phone whose
     * announce never gets through keeps its working contact.
     */
    fun retireDue(
        savedOutcome: PairingSaveOutcome?,
        atDoneStep: Boolean,
        awaitingScanBack: Boolean,
        announcePending: Boolean,
    ): Boolean =
        savedOutcome != null && replacesOld(savedOutcome) && atDoneStep && !awaitingScanBack && !announcePending

    /**
     * Retires the replaced contact [oldId] once the new pairing is saved and complete ([retireDue]): the ordinary full
     * delete ([deleteContactAndPurgeRelay], then [GroupManager.forgetContactInRelayGroups]) —
     * exactly what the manual "Delete contact" runs on both platforms — behind ONE extra rule:
     * while a relay-group invite between this phone and [oldId] is unfinished
     * ([blockedByGroupInvite]) the old contact is KEPT (false), because `forgetContact` would
     * withdraw that invite and take someone who already answered it back out. The menu refuses
     * Pair again in that state; this re-check covers an invite that became unfinished while the
     * pairing ran. The old contact then stays in the list and can be deleted by hand once the
     * invite is finished. Blocking (vault + relay); call off the main thread.
     *
     * [newId] (the new contact, when the caller knows it): it takes the old contact's place
     * under the same contact-list heading ([ListHeadings.replaceMember]) BEFORE the old one is
     * deleted, because the delete takes the old id out of the headings. Best effort: when it
     * does not land, the new contact is simply under no heading (never hidden), and the delete
     * still runs. [ListHeadings.replaceMember] places it only when it is a contact in the vault
     * at that moment (checked under the headings lock).
     */
    fun retire(
        vault: VaultDatabase,
        messageManager: MessageManager?,
        groupManager: GroupManager?,
        oldId: String,
        newId: String? = null,
        onLocalDeleted: (() -> Unit)? = null,
    ): Boolean {
        if (oldId.isEmpty()) return false
        if (blockedByGroupInvite(vault, oldId)) {
            platformLogWarn(LOG_TAG, "pair again: a relay-group invite is unfinished — the old contact is kept")
            return false
        }
        if (newId != null && newId.isNotEmpty() && newId != oldId) {
            if (ListHeadings.replaceMember(vault, oldId, newId) == null) {
                platformLogWarn(LOG_TAG, "pair again: the heading place was not carried over")
            }
        }
        if (!deleteContactAndPurgeRelay(vault, messageManager, oldId, onLocalDeleted)) return false
        groupManager?.forgetContactInRelayGroups(oldId)
        return true
    }

    /**
     * True while a relay-group invite between this phone and [contactId] is unfinished here
     * ([relayGroupInviteUnfinished]) — the "Pair again" menu action then shows a notice instead
     * of the confirmation. The same rule as [GroupManager.pairAgainBlockedByGroupInvite], usable
     * before a session's GroupManager exists. Blocking (vault reads); never throws (true on failure).
     */
    fun blockedByGroupInvite(vault: VaultDatabase, contactId: String): Boolean =
        relayGroupInviteUnfinished(vault, contactId, currentTimeMillis())

    private const val LOG_TAG = "PairAgain"
}

/**
 * The contact list's older-pairing banner. Its dismissal is ONE global vault
 * singleton (owner decision): no contact or group id in the key, so no purge
 * classifier matches it and no per-contact delete resets it; denied by
 * [MoveMetaPolicy] so a move does not carry it (the new phone shows the banner
 * again); erased with every other `_meta` row by a wipe.
 */
object OlderPairingBanner {
    const val META_KEY = "older_pairing_banner_v1"

    /** True once the user dismissed the banner in this vault. A read error answers false (show it). */
    fun isDismissed(vault: VaultDatabase): Boolean = try {
        vault.getMeta(META_KEY) != null
    } catch (_: Exception) {
        false
    }

    /** Records the dismissal. Never throws; false when the write failed (the banner simply returns next load). */
    fun dismiss(vault: VaultDatabase): Boolean = try {
        vault.putMeta(META_KEY, "1")
        true
    } catch (_: Exception) {
        false
    }

    /** Show while at least one contact uses an older pairing and the user has not dismissed it. */
    fun shouldShow(olderCount: Int, dismissed: Boolean): Boolean = olderCount > 0 && !dismissed
}
