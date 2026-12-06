package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * RÚN-03 parity: both contact lists label a contact from the SAME shared rule over the
 * record they already loaded (never a live MessageManager read), both expose the same
 * accessibility ids for the label, the guide and the banner, both persist the banner
 * dismissal only through the shared [OlderPairingBanner], and both add-contact screens
 * show the "ask them to update" note from the shared outcome rule. No per-row marker.
 *
 * SOURCE-LEVEL (the screens need a live vault this JVM tier cannot build); comments
 * are stripped first so prose cannot satisfy a check.
 */
class PairingKindUiParitySourceTest {

    private val androidList = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
    private val androidAdd = SourcePins.stripped(SourcePins.ADD_CONTACT_SCREEN)
    private val androidEdits = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ContactListEdits.kt")
    private val androidItem = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ContactListItem.kt")
    private val iosList = SourcePins.stripped("iosApp/iosApp/ContactListView.swift")
    private val iosAdd = SourcePins.stripped("iosApp/iosApp/AddContactView.swift")
    private val ios = iosAdd

    private val sharedIds = listOf(
        "menu_pairing_kind", "menu_pair_again_help", "pair_again_guide", "pair_again_guide_close",
        "older_pairing_banner", "older_pairing_banner_close",
    )

    @Test
    fun bothListsExposeTheSameIds_once() {
        for (id in sharedIds) {
            assertEquals("Android \"$id\"", 1, androidList.split("\"$id\"").size - 1)
            assertEquals("iOS \"$id\"", 1, iosList.split("\"$id\"").size - 1)
        }
        assertEquals(1, androidAdd.split("\"add_contact_older_pairing_note\"").size - 1)
        assertEquals(1, iosAdd.split("\"add_contact_older_pairing_note\"").size - 1)
    }

    @Test
    fun bothProjectTheLabelFromTheRowThroughTheSharedRule() {
        assertTrue(androidItem.contains("pairingKind = ContactPairing.kindOf(this)"))
        assertTrue(iosList.contains("olderPairing: ContactPairing.shared.isOlder(record: contact)"))
        for (src in listOf(androidList, androidEdits, androidItem, iosList)) {
            assertFalse("the label must never come from a live MessageManager read", src.contains("isRatchetBootstrapV3"))
        }
    }

    @Test
    fun bothPersistTheDismissalOnlyThroughTheSharedFlag() {
        assertTrue(androidEdits.contains("OlderPairingBanner.isDismissed(vault)"))
        assertTrue(androidEdits.contains("OlderPairingBanner.dismiss(vault)"))
        assertTrue(iosList.contains("OlderPairingBanner.shared.isDismissed(vault: vault)"))
        assertTrue(iosList.contains("OlderPairingBanner.shared.dismiss(vault: vault)"))
        assertTrue(iosList.contains("OlderPairingBanner.shared.shouldShow("))
        assertTrue(SourcePins.stripped("androidApp/src/main/java/com/vg/run/ContactListState.kt")
            .contains("OlderPairingBanner.shouldShow("))
        // The literal key lives only in commonMain.
        for (src in listOf(androidList, androidEdits, iosList)) {
            assertFalse(src.contains("older_pairing_banner_v1"))
        }
    }

    @Test
    fun bothAddContactScreensShowTheNoteFromTheSharedOutcomeRule() {
        assertTrue(androidAdd.contains("ContactPairing.savedAsOlder(outcome)"))
        assertTrue(iosAdd.contains("ContactPairing.shared.savedAsOlder(outcome: outcome)"))
    }

    @Test
    fun bothMenusExposeThePairAgainIdsOnce_andTheSameRulesDriveBothFlows() {
        for (id in listOf("menu_pair_again", "pair_again_alert", "pair_again_confirm_button", "pair_again_cancel_button")) {
            assertEquals("Android \"$id\"", 1, androidList.split("\"$id\"").size - 1)
            assertEquals("iOS \"$id\"", 1, iosList.split("\"$id\"").size - 1)
        }
        // The two rules live in commonMain; neither screen spells them out.
        assertTrue(androidAdd.contains("PairAgain.carryOver(old)"))
        assertTrue(androidAdd.contains("PairAgain.replacesOld(outcome)"))
        assertTrue(iosAdd.contains("PairAgain.shared.carryOver(old: old)"))
        assertTrue(iosAdd.contains("PairAgain.shared.replacesOld(outcome: outcome)"))
        for (src in listOf(androidAdd, iosAdd)) {
            assertFalse("the rule must not be re-spelled", src.contains("SAVED_V3 ||") || src.contains(".savedV3 ||"))
        }
        // Both menus offer the row for EVERY contact: it is not inside the older-pairing branch.
        val androidMenu = androidList.substring(androidList.indexOf("private fun ContactMenuDialog("))
        assertTrue(androidMenu.indexOf("menu_pair_again\"") > androidMenu.indexOf("menu_pair_again_help"))
        val olderBlockAt = androidMenu.indexOf("if (older) {")
        val olderBlock = androidMenu.substring(olderBlockAt, androidMenu.indexOf("\n        }\n", olderBlockAt))
        assertFalse(olderBlock.contains("\"menu_pair_again\""))
        val iosActions = iosList.substring(iosList.indexOf("\"menu_pair_again\"") - 700, iosList.indexOf("\"menu_pair_again\""))
        assertFalse(iosActions.contains("if c.olderPairing"))
        // Both dialogs name the contact and spell the same buttons.
        assertTrue(iosList.contains("L10n.contactListPairAgainConfirmTitle(pendingPairAgainAlias)"))
        assertTrue(androidList.contains("R.string.contact_list_pair_again_confirm_title, c.alias"))
    }

    @Test
    fun bothAddContactScreens_saveTheNewContactFirst_thenDeleteTheOldOne_onlyOnASavedOutcome() {
        // Android: the delete call sits behind replacesOld, after the save, and the alias + note ride into save().
        val retire = androidAdd.substring(androidAdd.indexOf("fun retireOldContact("))
            .let { it.substring(0, it.indexOf("\n    }\n")) }
        assertTrue(retire.contains("PairAgain.replacesOld(outcome)"))
        assertTrue(retire.contains("viewModel.retireReplacedContactInBackground(oldId, session.pendingContactId, pairAgainEpoch)"))
        // The saves only RECORD their outcome; the delete waits for the pairing to be complete
        // (PairAgain.retireDue), so cancelling a half-done pairing never costs the old contact.
        assertEquals("no save retires the old contact itself", 0, androidAdd.split("retireOldContact(outcome)").size - 1)
        assertTrue(androidAdd.contains("session.pairAgainSavedOutcome = outcome"))
        assertTrue(androidAdd.contains("onSavedOutcome = { outcome -> session.pairAgainSavedOutcome = outcome }"))
        assertTrue(androidAdd.contains("PairAgain.retireDue("))
        assertTrue(androidAdd.contains("awaitingScanBack = addContactDoneState(savedPeerInboxId, peerInboxArrived) == AddContactDoneState.AWAITING_SCAN_BACK"))
        assertTrue(androidAdd.contains("if (pairAgainRetireDue && pairAgainSaved != null) retireOldContact(pairAgainSaved)"))
        assertEquals("the one retire call", 1, androidAdd.split("retireOldContact(pairAgainSaved)").size - 1)
        val restart = SourcePins.stripped("androidApp/src/main/java/com/vg/run/AddContactSessionViewModel.kt")
            .substringAfter("fun restartPairing(").substringBefore("\n    }\n")
        assertTrue("Start again deletes the new contact: nothing is saved any more", restart.contains("pairAgainSavedOutcome = null"))
        assertEquals("paste save reports its outcome", 1, androidAdd.split("onSavedOutcome(outcome)").size - 1)
        assertEquals("alias rides into both saves", 2, androidAdd.split("pairAgainCarry?.alias ?: generateRandomAlias()").size - 1)
        assertEquals("memory note rides into both saves", 2, androidAdd.split("mnemonic = pairAgainCarry?.mnemonic ?: \"\"").size - 1)
        assertEquals("the outcome is recorded after the save, never before",
            true, androidAdd.indexOf("pairing.save(") < androidAdd.indexOf("session.pairAgainSavedOutcome = outcome"))
        // iOS: same order, same rule, same delete path as the manual delete.
        val iosRetire = ios.substring(ios.indexOf("private func retireOldContact("))
            .let { it.substring(0, it.indexOf("\n    }\n")) }
        assertTrue(iosRetire.contains("PairAgain.shared.replacesOld(outcome: outcome)"))
        assertTrue(iosRetire.contains("appState.retireReplacedContact(oldId: oldId, newId: newId, session: session)"))
        assertTrue("a missing new id never stops the retire", !iosRetire.contains("guard let newId"))
        // Both platform wrappers run the ONE shared retire (the ordinary delete + the invite guard).
        assertTrue(SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunViewModel.kt")
            .contains("PairAgain.retire(it, openMessages, openGroups, oldId, newId)"))
        assertTrue(SourcePins.stripped("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")
            .contains("PairAgain.retire(v, messageManager, groupManager, oldId, newId)"))
        assertTrue(iosAdd.indexOf("pairing.save(") < iosAdd.indexOf("pairAgainSavedOutcome = outcome"))
        assertTrue(iosAdd.contains("mnemonic: pairAgainCarry?.mnemonic ?? \"\""))
        assertTrue(iosAdd.contains("PairAgain.shared.retireDue(savedOutcome: pairAgainSavedOutcome, atDoneStep: step == .done, awaitingScanBack: scanBackNeeded,"))
        // A phone that scanned the full code keeps the old contact until the relay has accepted
        // its announce; the delivered callback retires it even after the screen is gone.
        assertTrue(iosAdd.contains("announcePending: pairAgainAnnouncePending)"))
        assertTrue(androidAdd.contains("announcePending = session.pairAgainAnnouncePending,"))
        assertTrue(androidAdd.contains("if (replacingContactId != null) session.pairAgainAnnouncePending = true"))
        assertTrue(androidAdd.contains("session.pairAgainSavedOutcome?.let { saved -> retireOldContact(saved) }"))
        assertTrue(iosAdd.contains("if oldIdToRetire != nil { pairAgainAnnouncePending = true }"))
        assertTrue(iosAdd.contains("_ = await appState.retireReplacedContact(oldId: oldId, newId: contactId, session: session)"))
        // A cancel question left open while the pairing completes deletes nothing.
        assertTrue(androidAdd.contains("if (!scanBackNeeded) return"))
        assertTrue(iosAdd.contains("guard scanBackNeeded else { return }"))
        // No name and note carried over (the old record was unreadable): the old contact is kept.
        assertTrue(androidAdd.contains("if (session.pairAgainCarry == null) {"))
        assertTrue(iosAdd.contains("guard pairAgainCarry != nil else {"))
        // Whenever the old contact is kept after a saved pairing, the contact list says so once:
        // no carried name, a retire that did not delete (invite unfinished, delete failed), an
        // announce the relay never accepted.
        assertEquals("no carry + announce failed", 2, androidAdd.split("viewModel.notePairAgainOldKept(").size - 1)
        assertEquals("no carry (both paths) + announce failed", 3, iosAdd.split("appState.notePairAgainOldKept(").size - 1)
        assertTrue(androidAdd.contains("onFailed = { replacingContactId?.let { viewModel.notePairAgainOldKept(it, pairAgainEpoch) } }"))
        assertTrue(iosAdd.contains("onFailed: { if let keptId = oldIdToRetire { appState.notePairAgainOldKept(oldId: keptId, session: session) } }"))
        val androidVm = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunViewModel.kt")
        val iosState = SourcePins.stripped("iosApp/iosApp/AppState.swift")
        assertTrue(androidVm.contains("if (!retired) withContext(Dispatchers.Main) { notePairAgainOldKept(oldId, epoch) }"))
        assertTrue(SourcePins.stripped("iosApp/iosApp/AppState+Conversations.swift")
            .contains("if !retired { notePairAgainOldKept(oldId: oldId, session: session) }"))
        // A result that arrives after a lock or wipe is dropped, and the notice shows only while
        // the old contact is still listed and no other prompt is up.
        assertTrue(androidVm.contains("if (oldId.isNotEmpty() && sessionStillCurrent(epoch)) _pairAgainOldKept.value = oldId"))
        assertTrue(iosState.contains("guard !oldId.isEmpty, isUnlocked, session == sessionGeneration else { return }"))
        // The delete itself is bound to the session the pairing started in.
        val androidRetire = androidVm.substring(androidVm.indexOf("fun retireReplacedContactInBackground("))
            .let { it.substring(0, it.indexOf("\n    }\n")) }
        assertTrue(androidRetire.contains("if (!sessionStillCurrent(epoch)) return"))
        assertTrue(androidRetire.contains("openVault?.let { PairAgain.retire(it, openMessages, openGroups, oldId, newId)"))
        assertTrue(SourcePins.stripped("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")
            .contains("if (v == null || v !== openVault) false else PairAgain.retire(v, messageManager, groupManager, oldId, newId)"))
        assertTrue(SourcePins.stripped("iosApp/iosApp/AppState+Conversations.swift")
            .contains("guard isUnlocked, session == pairAgainSessionToken else { return false }"))
        assertTrue(androidList.contains("contacts.any { it.contactId == pairAgainOldKept }"))
        assertTrue(iosList.contains("contacts.contains(where: { \$0.id == keptId })"))
        assertTrue(androidList.contains("groupInvite == null && referralOffer == null"))
        assertTrue(iosList.contains("pendingOffer == nil && pendingGroupInvite == nil"))
        for (id in listOf("pair_again_kept_dialog", "pair_again_kept_ok")) {
            assertEquals("Android $id", 1, androidList.split("\"$id\"").size - 1)
            assertEquals("iOS $id", 1, iosList.split("\"$id\"").size - 1)
        }
        assertTrue(androidList.contains("R.string.contact_list_pair_again_kept_message"))
        assertTrue(iosList.contains("L10n.contactListPairAgainKeptMessage"))
        assertTrue(iosAdd.contains("if due, let outcome = pairAgainSavedOutcome { retireOldContact(outcome) }"))
        assertEquals("the one retire call", 1, iosAdd.split("retireOldContact(outcome)").size - 1)
        assertTrue(ios.substringAfter("private func resetForNewPairingSession()").substringBefore("\n    }\n").contains("pairAgainSavedOutcome = nil"))
    }

    @Test
    fun bothMenusCheckTheRelayGroupInviteGuard_beforeTheConfirmation_withTheSameIds() {
        for (id in listOf("pair_again_blocked_alert", "pair_again_blocked_ok")) {
            assertEquals("Android \"$id\"", 1, androidList.split("\"$id\"").size - 1)
            assertEquals("iOS \"$id\"", 1, iosList.split("\"$id\"").size - 1)
        }
        assertTrue(androidList.contains("viewModel.checkPairAgainBlockedInBackground(c.contactId)"))
        assertTrue(androidList.contains("if (blocked) ContactListDialog.PairAgainBlocked(c) else ContactListDialog.PairAgainConfirm(c)"))
        assertTrue(iosList.contains("await appState.pairAgainBlockedByGroupInvite(contactId: id)"))
        assertTrue(iosList.contains("if blocked { showPairAgainBlocked = true } else { showPairAgainConfirm = true }"))
        assertTrue(SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunViewModel.kt")
            .contains("PairAgain.blockedByGroupInvite(it, contactId)"))
        assertTrue(SourcePins.stripped("shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt")
            .contains("PairAgain.blockedByGroupInvite(v, contactId)"))
        assertTrue(androidList.contains("R.string.contact_list_pair_again_blocked_message, c.alias"))
        assertTrue(iosList.contains("L10n.contactListPairAgainBlockedMessage(pendingPairAgainAlias)"))
    }

    @Test
    fun noPerRowMarker() {
        // Owner decision: the label lives in the menu and the banner; the rows stay as they are.
        val androidRow = androidList.substring(androidList.indexOf("private fun ContactRow("))
            .let { it.substring(0, it.indexOf("private fun GroupRow(")) }
        assertFalse(androidRow.contains("pairingKind"))
        assertFalse(iosList.contains("contact_older_pairing_"))
        assertFalse(androidList.contains("contact_older_pairing_"))
    }
}
