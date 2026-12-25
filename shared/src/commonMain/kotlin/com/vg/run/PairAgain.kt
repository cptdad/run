package com.vg.run

// ---------------------------------------------------------------------------
// "Pair again" (owner order 2026-12-05): a person paired again in person becomes a NEW
// contact; [PairAgain] carries the name and memory note over and retires the old contact
// once the new one is saved. 3.0 has no older pairings any more: a contact made before the
// one-time key exchange is removed at the first unlock ([V3FirstUnlock.removeOlderContacts]),
// and the only way one still enters a vault is a 2.0 move bundle, which drops it first.
// ---------------------------------------------------------------------------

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

    /**
     * True when [outcome] means the new contact exists, so the old one is replaced (deleted).
     * Only [PairingSaveOutcome.SAVED_V3]: a save from an older app's code is refused
     * ([PairingSaveOutcome.OLDER_REFUSED], nothing saved).
     */
    fun replacesOld(outcome: PairingSaveOutcome): Boolean =
        outcome == PairingSaveOutcome.SAVED_V3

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
        // D-02, second guard at the delete itself: a contact made with the one-time key exchange
        // is never retired for a new one made without it. The save refuses every pairing
        // without it; this holds for any caller that got past it. A record that cannot be read
        // here decides nothing (the delete below has its own checks).
        if (newId != null && newId.isNotEmpty() && newId != oldId) {
            var old: ContactRecord? = null
            var new: ContactRecord? = null
            val weaker = try {
                old = vault.getContact(oldId)
                new = vault.getContact(newId)
                val o = old
                val n = new
                o != null && n != null &&
                    !V3FirstUnlock.isOlderContact(o) && V3FirstUnlock.isOlderContact(n)
            } catch (_: Exception) {
                false
            } finally {
                // Only the row flag was needed: the records' copies of the pairing secrets go at once.
                old?.sharedSecret?.secureWipe()
                new?.sharedSecret?.secureWipe()
            }
            if (weaker) {
                platformLogWarn(LOG_TAG, "pair again: the new pairing is an older one — the old contact is kept")
                return false
            }
        }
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
