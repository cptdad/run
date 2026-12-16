package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * RÚN-03 parity: both contact lists label a contact from the SAME shared rule over the
 * record they already loaded (never a live MessageManager read), both expose the same
 * accessibility ids for the label, the guide and the banner, the banner cannot be closed and
 * reads the shared [OlderPairingSunset] state, the pairing block of the menu is drawn only for
 * an older pairing, the sunset sweep runs at the unlock seam off the main thread, the
 * conversation notice and the removed dialog exist on both platforms, and both add-contact
 * screens answer OLDER_REFUSED. No per-row marker.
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
        "older_pairing_banner",
    )

    @Test
    fun bothListsExposeTheSameIds_once() {
        for (id in sharedIds) {
            assertEquals("Android \"$id\"", 1, androidList.split("\"$id\"").size - 1)
            assertEquals("iOS \"$id\"", 1, iosList.split("\"$id\"").size - 1)
        }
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
    fun theBannerCannotBeClosed_andReadsTheSunsetState() {
        for ((name, src) in listOf("Android" to androidList, "iOS" to iosList)) {
            assertFalse("$name: no close control", src.contains("older_pairing_banner_close"))
            assertFalse("$name: no dismissal plumbing", src.contains("OlderPairingBanner."))
            assertFalse("$name: no dismissal plumbing", src.contains("dismissOlderPairingBanner"))
        }
        val androidState = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ContactListState.kt")
        assertTrue(androidState.contains("olderPairing.olderCount > 0"))
        assertFalse(androidState.contains("OlderPairingBanner."))
        assertTrue(androidEdits.contains("OlderPairingSunset.state(vault)"))
        assertTrue(androidEdits.contains("OlderPairingSunset.removedCount(vault)"))
        assertTrue(iosList.contains("OlderPairingSunset.shared.state(vault: vault"))
        assertTrue(iosList.contains("OlderPairingSunset.shared.removedCount(vault: vault)"))
        assertTrue(iosList.contains("if olderPairingCount > 0 {"))
        // Days in the text, with the no-number fallback, on both.
        assertTrue(androidList.contains("R.plurals.contact_list_older_pairing_banner, daysLeft, daysLeft"))
        assertTrue(androidList.contains("R.string.contact_list_older_pairing_banner_soon"))
        assertTrue(iosList.contains("L10n.contactListOlderPairingBanner(days)"))
        assertTrue(iosList.contains("L10n.contactListOlderPairingBannerSoon"))
    }

    @Test
    fun theMenuDrawsThePairingBlockOnlyForAnOlderPairing_onBothPlatforms() {
        // No "Current" label or note any more.
        for (src in listOf(androidList, iosList)) {
            assertFalse(src.contains("contact_list_pairing_current"))
            assertFalse(src.contains("contactListPairingCurrent"))
            assertFalse(src.contains("contact_list_pairing_older_note\""))
        }
        val androidMenu = androidList.substring(androidList.indexOf("private fun ContactMenuDialog("))
        val labelAt = androidMenu.indexOf("R.string.contact_list_pairing_label")
        assertTrue(androidMenu.lastIndexOf("if (older) {", labelAt) in 0 until labelAt)
        assertTrue(androidMenu.contains("R.plurals.contact_list_pairing_older_note_days"))
        assertTrue(androidMenu.contains("R.string.contact_list_pairing_older_note_soon"))
        val iosMenu = iosList.substring(iosList.indexOf("private func contactMenuPairingSection("))
        assertTrue(iosMenu.indexOf("if c.olderPairing {") in 0 until iosMenu.indexOf("L10n.contactListPairingLabel"))
        assertTrue(iosMenu.contains("L10n.contactListPairingOlderNoteDays(days)"))
        assertTrue(iosMenu.contains("L10n.contactListPairingOlderNoteSoon"))
    }

    @Test
    fun theMemoryHasItsOwnRow_shownInFull_andTheMenuScrolls() {
        val androidMenu = androidList.substring(androidList.indexOf("private fun ContactMenuDialog("))
        val textAt = androidMenu.indexOf("\"menu_memory_text\"")
        val buttonsAt = androidMenu.indexOf("\"menu_memory\"")
        assertTrue("Edit comes after the memory text", textAt in 0 until buttonsAt)
        assertFalse("the note is not truncated",
            androidMenu.substring(androidMenu.indexOf("R.string.contact_list_memory_label"), buttonsAt).contains("maxLines"))
        assertTrue(androidMenu.contains("verticalScroll(rememberScrollState())"))
        val iosMemory = iosList.substring(iosList.indexOf("private func contactMenuMemorySection("))
            .let { it.substring(0, it.indexOf("private func contactMenuPairingSection(")) }
        assertTrue(iosMemory.indexOf("\"menu_memory_text\"") < iosMemory.indexOf("\"menu_memory\""))
        assertFalse("the note is not truncated", iosMemory.contains("lineLimit(3)"))
        assertTrue(iosList.contains("ViewThatFits(in: .vertical)"))
    }

    @Test
    fun bothCallTheSunsetSweepAtTheUnlockSeam_offTheMainThread() {
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        assertTrue(vm.contains("sweepOlderPairingsInBackground(openedVault)"))
        val androidSweep = vm.substringAfter("private fun sweepOlderPairingsInBackground(").substringBefore("\n    }\n")
        assertTrue(androidSweep.contains("viewModelScope.launch(Dispatchers.IO)"))
        assertTrue(androidSweep.contains("OlderPairingSunset.sweep("))
        val onOpened = vm.substringAfter("fun onVaultOpened(").substringBefore("\n    }\n")
        assertTrue(onOpened.contains("sweepOlderPairingsInBackground(openedVault)"))
        val iosState = SourcePins.stripped("iosApp/iosApp/AppState.swift")
        val iosSweep = iosState.substringAfter("private func runOlderPairingSunset()").substringBefore("\n    }\n")
        assertTrue(iosSweep.contains("DispatchQueue.global("))
        assertTrue(iosSweep.contains("OlderPairingSunset.shared.sweep("))
        assertEquals("both unlock paths", 2, iosState.split("self.runOlderPairingSunset()").size - 1)
    }

    @Test
    fun theConversationNoticeAndTheRemovedDialogExistOnBothPlatforms() {
        val androidConv = SourcePins.stripped(SourcePins.CONVERSATION_SCREEN)
        val iosConv = SourcePins.stripped("iosApp/iosApp/ConversationView.swift")
        assertEquals(1, androidConv.split("\"conversation_older_pairing_notice\"").size - 1)
        assertEquals(1, iosConv.split("\"conversation_older_pairing_notice\"").size - 1)
        assertTrue(androidConv.contains("R.plurals.conversation_older_pairing_notice, daysLeft, daysLeft"))
        assertTrue(androidConv.contains("R.string.conversation_older_pairing_notice_soon"))
        assertTrue(iosConv.contains("L10n.conversationOlderPairingNotice(days)"))
        assertTrue(iosConv.contains("L10n.conversationOlderPairingNoticeSoon"))
        assertTrue(androidConv.contains("OlderPairingSunset.state(vault).daysLeft"))
        assertTrue(iosConv.contains("OlderPairingSunset.shared.state(vault: vault"))
        for (id in listOf("older_pairing_removed_alert", "older_pairing_removed_ok")) {
            assertEquals("Android \"$id\"", 1, androidList.split("\"$id\"").size - 1)
            assertEquals("iOS \"$id\"", 1, iosList.split("\"$id\"").size - 1)
        }
        assertTrue(androidList.contains("R.plurals.contact_list_older_removed_body"))
        assertTrue(iosList.contains("L10n.contactListOlderRemovedBody(count)"))
        assertTrue(androidList.contains("acknowledgeOlderPairingRemovedInBackground()"))
        assertTrue(iosList.contains("OlderPairingSunset.shared.acknowledgeRemoved(vault: vault)"))
    }

    @Test
    fun bothAddContactScreensAnswerOlderRefused_andKnowNoOlderSavedNote() {
        assertTrue(androidAdd.contains("PairingSaveOutcome.OLDER_REFUSED"))
        assertTrue(androidAdd.contains("R.string.add_contact_pair_again_older_refused"))
        assertTrue(iosAdd.contains("PairingSaveOutcome.olderRefused"))
        assertTrue(iosAdd.contains("L10n.addContactPairAgainOlderRefused"))
        for (src in listOf(androidAdd, iosAdd)) {
            assertFalse(src.contains("savedAsOlder"))
            assertFalse(src.contains("savedOlderPairing"))
            assertFalse(src.contains("requireCurrent"))
            assertFalse(src.contains("add_contact_older_pairing_note"))
        }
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
        val olderBlock = androidMenu.substring(olderBlockAt, androidMenu.indexOf("\n            }\n", olderBlockAt))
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
