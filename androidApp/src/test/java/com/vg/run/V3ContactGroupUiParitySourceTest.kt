package com.vg.run

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The 3.0 contact and group states in the two apps (owner decisions 2026-12-22): the ids of
 * `e2e-tests/helpers/V3Contract.ts` exist on BOTH platforms, the debug hooks sit inside
 * debug-only code, the 1:1 composer reads the contact's state, the pickers leave out a waiting
 * contact, and the two launch knobs are debug only. Comments are stripped first so prose cannot
 * satisfy a check.
 *
 * SOURCE-LEVEL: Compose / SwiftUI drawing needs a runtime this JVM tier does not have; the look
 * is checked by build and on a device. The pure decisions ([contactV3ComposerOpen],
 * [contactV3Waiting]) are unit-tested below.
 */
class V3ContactGroupUiParitySourceTest {

    private val contract = File(repoRoot(), "e2e-tests/helpers/V3Contract.ts").readText()
    private val ios = "iosApp/iosApp/"
    private val main = "androidApp/src/main/java/com/vg/run/"

    private val androidAll: String = File(repoRoot(), main).walkTopDown()
        .filter { it.isFile && it.extension == "kt" }
        .joinToString("\n") { stripComments(it.readText()) }
    private val iosAll: String = File(repoRoot(), ios).walkTopDown()
        .filter { it.isFile && it.extension == "swift" && it.name != "L10n.swift" }
        .joinToString("\n") { stripComments(it.readText()) }

    /** Contract ids inside the `V3Ids` object: constants (exact) and functions (prefix before `${`). */
    private val v3Ids: List<String> = run {
        val body = contract.substringAfter("export const V3Ids = {").substringBefore("} as const")
        val consts = Regex("""'([a-z0-9_]+)'""").findAll(body).map { it.groupValues[1] }
        val prefixes = Regex("""`([a-z0-9_]+_)\$\{""").findAll(body).map { it.groupValues[1] }
        (consts + prefixes).toList().also { assertTrue("the contract lists its ids", it.size >= 10) }
    }

    /** Ids the contract names that this job did not build (and says so); pinned ABSENT on both. */
    private val notBuilt = emptySet<String>()

    private fun iosInsideDebug(src: String, at: Int): Boolean {
        val ifDebug = src.lastIndexOf("#if DEBUG", at)
        return ifDebug >= 0 && ifDebug > src.lastIndexOf("#endif", at) && ifDebug > src.lastIndexOf("#else", at)
    }

    @Test
    fun everyContractIdExistsOnBothPlatforms() {
        for (id in v3Ids) {
            if (id in notBuilt) continue
            assertTrue("Android lacks \"$id\"", androidAll.contains("\"$id"))
            assertTrue("iOS lacks \"$id\"", iosAll.contains("\"$id"))
        }
        for (id in notBuilt) {
            assertFalse("\"$id\" was built on Android: drop it from notBuilt", androidAll.contains("\"$id"))
            assertFalse("\"$id\" was built on iOS: drop it from notBuilt", iosAll.contains("\"$id"))
        }
    }

    @Test
    fun debugHooksAreInsideDebugOnlyCodeOnBothPlatforms() {
        val debugIds = v3Ids.filter { it.startsWith("debug_") }
        assertEquals(3, debugIds.size)
        for (id in debugIds) {
            // Android: every occurrence sits in an `if (BuildConfig.DEBUG ...` block.
            var from = 0
            var seen = 0
            while (true) {
                val at = androidAll.indexOf("\"$id", from)
                if (at < 0) break
                seen++
                val window = androidAll.substring(maxOf(0, at - 400), at)
                assertTrue("Android \"$id\" is not under BuildConfig.DEBUG", window.contains("BuildConfig.DEBUG"))
                from = at + 1
            }
            assertTrue("Android has \"$id\"", seen > 0)
            // iOS: every occurrence is inside the active branch of `#if DEBUG`.
            val iosRaw = File(repoRoot(), ios).walkTopDown().filter { it.isFile && it.extension == "swift" }
                .map { stripComments(it.readText()) }.filter { it.contains("\"$id") }.toList()
            assertTrue("iOS has \"$id\"", iosRaw.isNotEmpty())
            for (src in iosRaw) {
                var f = 0
                while (true) {
                    val at = src.indexOf("\"$id", f)
                    if (at < 0) break
                    assertTrue("iOS \"$id\" is outside #if DEBUG", iosInsideDebug(src, at))
                    f = at + 1
                }
            }
        }
    }

    @Test
    fun theTwoFlagsDefaultToFalseOnBothPlatforms() {
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        assertTrue(vm.contains("private val _v3RemovedOldAlertPending = MutableStateFlow(false)"))
        assertTrue(vm.contains("private val _v3FirstUnlockDone = MutableStateFlow(false)"))
        val app = stripComments(iosAppStateSources())
        assertTrue(app.contains("@Published var v3RemovedOldAlertPending = false"))
        assertTrue(app.contains("@Published var v3FirstUnlockDone = false"))
        // The lock clears the per-contact states on both (a read straddling it is dropped).
        assertTrue(vm.contains("_contactV3States.value = emptyMap()"))
        assertTrue(app.contains("contactV3States = [:]"))
    }

    @Test
    fun composerReadsTheContactState_andNoBubbleIsMadeWhileClosed() {
        val a = SourcePins.stripped(SourcePins.CONVERSATION_SCREEN)
        assertTrue(a.contains("contactV3ComposerOpen(v3State)"))
        assertTrue(a.contains("hasOutbound && v3ComposerOpen"))
        assertTrue("retry is gated too", a.contains("if (v3ComposerOpen) viewModel.sendMessageInBackground"))
        val i = stripComments(File(repoRoot(), ios + "ConversationView.swift").readText())
        assertTrue(i.contains("hasOutbound && appState.contactV3ComposerOpen(contactId)"))
        // The keyboard's return key reaches sendMessage() without the button's disabled state.
        val send = functionBody(i, "private func sendMessage()")
        assertTrue(send.indexOf("contactV3ComposerOpen") in 0 until send.indexOf("messages.append"))
        val retry = functionBody(i, "private func retryFailedSend(")
        assertTrue(retry.contains("contactV3ComposerOpen"))
        // Banners.
        assertTrue(a.contains("V3Banner.WAITING") && a.contains("V3Banner.PAIR_AGAIN"))
        assertTrue(i.contains("v3.needsInPersonPairing") && i.contains("v3.waiting"))
    }

    @Test
    fun pickersLeaveOutAWaitingContact() {
        assertTrue(stripComments(File(repoRoot(), main + "CreateGroupScreen.kt").readText()).contains("contactV3Waiting(v3States"))
        assertTrue(SourcePins.stripped(SourcePins.GROUP_INFO_SCREEN).contains("contactV3Waiting(v3States"))
        val g = stripComments(File(repoRoot(), ios + "GroupViews.swift").readText())
        assertEquals("create picker, add picker, its empty state and the create call", 4, Regex("contactV3Waiting\\(").findAll(g).count())
    }

    @Test
    fun shutOutLocksTheComposerOnBothPlatforms() {
        val a = SourcePins.stripped(SourcePins.GROUP_CONVERSATION_SCREEN)
        assertTrue(a.contains("relayStatus?.shutOut == true"))
        assertTrue(a.contains("val composerLocked = shutOut ||"))
        val g = stripComments(File(repoRoot(), ios + "GroupViews.swift").readText())
        assertTrue(g.contains("if st.shutOut { return true }"))
        assertTrue(g.contains("relayStatus?.shutOut == true"))
    }

    @Test
    fun rowStatesAreLoadedOffMain_andNeverPerFrame() {
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        // The list loader, the control-poll cycle and the conversation (open / tick / send) refresh.
        assertTrue(vm.contains("refreshAllContactV3States()"))
        assertTrue(vm.contains("refreshContactV3State(contactId)"))
        assertTrue(SourcePins.stripped(SourcePins.CONVERSATION_SCREEN).contains("withContext(Dispatchers.IO) { viewModel.refreshContactV3State(contactId) }"))
        // The row only COLLECTS the flow; no vault or manager call in the composable.
        val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
        assertFalse(list.contains("contactV3State("))
        val app = stripComments(iosAppStateSources())
        assertTrue(app.contains("DispatchQueue.global(qos: .utility).async"))
        assertTrue(app.contains("self.refreshAllContactV3States()"))
    }

    @Test
    fun theAbsenceKnobIsDebugOnly_onBothPlatforms() {
        val dbg = stripComments(File(repoRoot(), "androidApp/src/debug/java/com/vg/run/TestHooks.kt").readText())
        val rel = stripComments(File(repoRoot(), "androidApp/src/release/java/com/vg/run/TestHooks.kt").readText())
        assertTrue(dbg.contains("setGroupAbsenceOverrideForTest(ms)"))
        assertTrue(dbg.contains("\"TEST_GROUP_ABSENCE_MS\""))
        assertFalse("the release stub never reads the extra", rel.contains("TEST_GROUP_ABSENCE_MS") || rel.contains("setGroupAbsenceOverrideForTest"))
        assertTrue(rel.contains("fun handleTestGroupAbsence("))
        assertFalse("main never names the knob", SourcePins.stripped(SourcePins.MAIN_ACTIVITY).contains("TEST_GROUP_ABSENCE_MS"))
        val app = stripComments(File(repoRoot(), ios + "RunApp.swift").readText())
        val at = app.indexOf("--test-group-absence-ms=")
        assertTrue(at > 0)
        assertTrue("the iOS argument is read inside #if DEBUG", iosInsideDebug(app, at))
        // The shared setter refuses outside a debug build.
        val bridge = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/V3UiBridge.kt").readText())
        assertTrue(bridge.contains("if (!isDebugBuild) return"))
        assertTrue(bridge.contains("if (isDebugBuild) groupManager.v2?.debugV3GroupState(groupId) else null"))
    }

    @Test
    fun theDraftTextsAreEnglishOnly_andNamedV3() {
        val xml = File(repoRoot(), main.replace("java/com/vg/run/", "res/values/strings_v3.xml")).readText()
        val keys = Regex("""<string name="(v3_[a-z_]+)">""").findAll(xml).map { it.groupValues[1] }.toList()
        assertEquals(
            listOf(
                "v3_pair_again_row_notice", "v3_pair_again_banner", "v3_upgrade_waiting_row",
                "v3_upgrade_waiting_banner", "v3_setting_up_banner", "v3_removed_old_title", "v3_removed_old_message",
                "v3_group_shut_out", "v3_group_invite_again", "v3_group_invite_again_note",
                "v3_group_handoff_pending", "v3_group_handoff_frozen", "v3_group_handoff_cancel",
                "v3_group_handoff_cancel_title", "v3_group_handoff_cancel_message", "v3_group_handoff_keep",
                "v3_group_handoff_cancel_too_late", "v3_first_unlock_progress",
            ),
            keys,
        )
    }

    @Test
    fun composerIsOpenOnlyWhenThereIsNoStateOrItIsReady() {
        assertTrue(contactV3ComposerOpen(null))
        assertTrue(contactV3ComposerOpen(ContactV3State("qr", ready = true, marked = true, waiting = false)))
        assertFalse(contactV3ComposerOpen(ContactV3State("qr", ready = false, marked = true, waiting = false)))
        assertFalse(contactV3ComposerOpen(ContactV3State("upgrade", ready = false, marked = false, waiting = true)))
        assertFalse("waiting wins over ready", contactV3ComposerOpen(ContactV3State("upgrade", ready = true, marked = false, waiting = true)))
        assertTrue(contactV3ComposerOpen(ContactV3State("introduction", ready = true, marked = true, waiting = false)))
    }

    @Test
    fun onlyAWaitingContactIsLeftOutOfThePickers() {
        val states = mapOf(
            "w" to ContactV3State("upgrade", ready = false, marked = false, waiting = true),
            "u" to ContactV3State("upgrade", ready = true, marked = true, waiting = false),
        )
        assertTrue(contactV3Waiting(states, "w"))
        assertFalse(contactV3Waiting(states, "u"))
        assertFalse(contactV3Waiting(states, "none"))
        // The notice rule: upgrade and introduction need it, a QR pairing never.
        assertTrue(states.getValue("u").needsInPersonPairing)
        assertFalse(ContactV3State("qr", true, true, false).needsInPersonPairing)
        assertTrue(ContactV3State("introduction", true, true, false).needsInPersonPairing)
    }

    @Test
    fun settingUpBannerExistsOnBothPlatforms_andThePrecedenceIsPinned() {
        assertTrue(androidAll.contains("\"conversation_setting_up_notice\""))
        assertTrue(iosAll.contains("\"conversation_setting_up_notice\""))
        // Android reads the one pure rule; iOS spells the same order inline, lost first.
        assertTrue(SourcePins.stripped(SourcePins.CONVERSATION_SCREEN).contains("v3ConversationBanners(v3State, channelLostContacts[contactId] == true)"))
        val i = stripComments(File(repoRoot(), ios + "ConversationView.swift").readText())
        val block = i.substringAfter("secureChannelLost[contactId] != true, let v3").substringBefore("messageList")
        assertTrue(block.indexOf("v3.waiting") in 0 until block.indexOf("v3.settingUp"))
        assertTrue(block.indexOf("v3.settingUp") in 0 until block.indexOf("v3.needsInPersonPairing"))
        // The row: the lost badge wins over the 3.0 lines on both.
        assertTrue(SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN).contains("v3RowLinesShown(channelLost)"))
        assertTrue(stripComments(File(repoRoot(), ios + "ContactListView.swift").readText()).contains("!contact.channelLost, v3.waiting"))
        // No row label for setting up (the list stays quiet).
        assertFalse(SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN).contains("settingUp"))
    }

    @Test
    fun bannerPrecedence_lostThenWaitingThenSettingUpThenInPerson() {
        fun st(birth: String, waiting: Boolean = false, settingUp: Boolean = false) =
            ContactV3State(birth, ready = false, marked = !waiting, waiting = waiting, settingUp = settingUp)
        assertEquals(emptyList<V3Banner>(), v3ConversationBanners(st("upgrade", waiting = true), lost = true))
        assertEquals(emptyList<V3Banner>(), v3ConversationBanners(null, lost = false))
        assertEquals(listOf(V3Banner.WAITING, V3Banner.PAIR_AGAIN), v3ConversationBanners(st("upgrade", waiting = true), false))
        assertEquals(listOf(V3Banner.SETTING_UP), v3ConversationBanners(st("qr", settingUp = true), false))
        assertEquals(listOf(V3Banner.SETTING_UP), v3ConversationBanners(st("introduction", settingUp = true), false))
        assertEquals(listOf(V3Banner.PAIR_AGAIN), v3ConversationBanners(ContactV3State("upgrade", true, true, false), false))
        assertFalse(v3RowLinesShown(true))
        assertTrue(v3RowLinesShown(false))
    }

    @Test
    fun rowLabelsAreChipsOnBothPlatforms_readableOverTheStoneArt_andMayWrap() {
        val a = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
        val aLabel = functionBody(a, "private fun V3RowLabel(")
        assertTrue(aLabel.contains(".background(RunSurface)") && aLabel.contains("color = RunWhite"))
        assertFalse("a row label is never truncated", aLabel.contains("maxLines") || aLabel.contains("Ellipsis"))
        assertEquals(2, Regex("V3RowLabel\\(").findAll(a).count() - 1)
        val i = stripComments(File(repoRoot(), ios + "ContactListView.swift").readText())
        val iLabel = functionBody(i, "private struct V3RowLabel: View")
        assertTrue(iLabel.contains(".background(Color.runSurface)") && iLabel.contains("Color.runTextPrimary"))
        assertFalse(iLabel.contains("lineLimit") || iLabel.contains("truncationMode"))
        assertTrue(iLabel.contains(".fixedSize(horizontal: false, vertical: true)"))
        assertEquals(2, Regex("V3RowLabel\\(text:").findAll(i).count())
        // The two ids stay on the text itself.
        assertTrue(a.contains("contact_pair_again_notice_") && a.contains("contact_upgrade_waiting_"))
    }

    @Test
    fun theWhisperIsOneCaptionAtATime_onBothPlatforms() {
        val a = SourcePins.stripped(SourcePins.CONVERSATION_SCREEN)
        assertFalse("a Crossfade drew two captions on top of each other", a.contains("Crossfade("))
        assertTrue(a.contains("AnimatedContent(") && a.contains("togetherWith"))
        val i = stripComments(File(repoRoot(), ios + "ConversationView.swift").readText())
        assertTrue(i.contains(".transition(.asymmetric(") && i.contains(".delay(0.65)"))
    }

    // ---------------------------------------------------------------- invite again (spec 4 rule 6)

    @Test
    fun inviteAgain_onlyTheAdmin_onlyLinkedContacts_offWhileFrozen_onBothPlatforms() {
        val a = SourcePins.stripped(SourcePins.GROUP_INFO_SCREEN)
        assertTrue(a.contains("gm.relayGroupInviteAgain(groupId)"))
        assertTrue(a.contains("val cid = info.contactId ?: return@mapNotNull null"))
        assertTrue(a.contains("if (relay && group.isAdmin) {\n                items(relayInviteAgain"))
        assertTrue(a.contains(".testTag(\"group_invite_again_\$cid\")"))
        assertTrue(a.contains("val canInvite = !working && !membershipFrozen"))
        assertTrue(a.contains("runMembershipOp { viewModel.groupManager?.addMember(groupId, cid) }"))
        val i = stripComments(File(repoRoot(), ios + "GroupViews.swift").readText())
        assertTrue(i.contains("await appState.relayGroupInviteAgain(groupId: gid)"))
        assertTrue(i.contains("guard let cid = info.contactId"))
        val section = functionBody(i, "private var memberSection: some View")
        assertTrue(section.indexOf("if isRelay && isAdmin") in 0 until section.indexOf("ForEach(inviteAgain)"))
        val row = functionBody(i, "private func inviteAgainRow(")
        assertTrue(row.contains(".accessibilityIdentifier(\"group_invite_again_\\(cid)\")"))
        assertTrue(row.contains(".disabled(working || membershipFrozen)"))
        assertTrue(row.contains("appState.addGroupMember(groupId: groupId, contactId: cid)"))
        assertTrue("the row keeps the button's id", row.contains(".accessibilityElement(children: .contain)"))
        // The shared seal marks a left-out member for "invite again".
        val mgr = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/GroupV2Manager.kt").readText())
        val shut = mgr.substringAfter("is GroupV3RosterSeal.ShutOut ->").substringBefore("GroupV3RosterSeal.Failed")
        assertTrue(shut.contains("addLost(st, GroupV2Member(o.slot, o.pub))"))
    }

    // ---------------------------------------------------------------- hand-off pending (spec 13.6)

    @Test
    fun handoffPending_statusAndCancel_andTheFreeze_onBothPlatforms() {
        for (id in listOf("group_handoff_pending", "group_handoff_cancel", "group_handoff_cancel_alert", "group_handoff_cancel_confirm")) {
            assertTrue("Android lacks \"$id\"", androidAll.contains("\"$id\""))
            assertTrue("iOS lacks \"$id\"", iosAll.contains("\"$id\""))
        }
        val a = SourcePins.stripped(SourcePins.GROUP_INFO_SCREEN)
        assertTrue(a.contains("val membershipFrozen = relay && groupMembershipFrozen(group.isAdmin, handoffOpen || handoffPending != null)"))
        // The cancel is reachable whenever a hand-off is open, named or not (a successor no longer listed).
        assertTrue(a.contains("gm.relayGroupHandoffOpen(groupId)"))
        assertTrue(a.contains("groupHandoffStatusLine(group.isAdmin, handoffOpen, pendingTo != null)"))
        assertTrue(a.contains("if (handoffLine != GroupHandoffStatusLine.HIDDEN) {"))
        assertTrue(a.contains("else stringResource(R.string.group_info_transfer_pending_title)"))
        val aSection = a.substringAfter("if (handoffLine != GroupHandoffStatusLine.HIDDEN) {").substringBefore("item(key = \"add_member\")")
        assertFalse("the cancel never waits for a named successor", aSection.contains("pendingTo != null) {"))
        assertTrue(aSection.contains(".testTag(\"group_handoff_cancel\")") && aSection.contains(".testTag(\"group_handoff_frozen_reason\")"))
        assertTrue(a.contains("viewModel.groupManager?.cancelRelayGroupAdminHandoff(groupId)"))
        assertTrue(a.contains("handoffTooLate = r == GroupV2OpResult.RETRY_LATER"))
        // Add member and leave are off while frozen; member actions too.
        assertEquals(2, Regex("""clickable\(enabled = !working && !membershipFrozen\)""").findAll(a).count())
        assertTrue(a.contains("enabled = group.isAdmin && !member.isSelf && !working && !membershipFrozen"))
        val i = stripComments(File(repoRoot(), ios + "GroupViews.swift").readText())
        assertTrue(i.contains("isRelay && V3UiBridgeKt.groupMembershipFrozen(isAdmin: isAdmin, handoffPending: handoffOpen || handoffPending != nil)"))
        assertTrue(i.contains("await appState.relayGroupHandoffOpen(groupId: gid)"))
        assertTrue(i.contains("V3UiBridgeKt.groupHandoffStatusLine(isAdmin: isAdmin, handoffOpen: handoffOpen, successorKnown: handoffPending != nil) != .hidden"))
        assertTrue(i.contains("handoffSection(handoffPending)"))
        val iSection = functionBody(i, "private func handoffSection(")
        assertTrue(iSection.contains("?? L10n.groupInfoTransferPendingTitle"))
        assertTrue(iSection.contains("\"group_handoff_cancel\"") && iSection.contains("\"group_handoff_frozen_reason\""))
        assertTrue(i.contains("await appState.cancelRelayGroupAdminHandoff(groupId: groupId)"))
        assertTrue(i.contains("handoffTooLate = r == GroupV2OpResult.retryLater"))
        assertTrue(functionBody(i, "private var adminActions: some View").contains(".disabled(working || membershipFrozen)"))
        assertTrue(i.contains("if isAdmin && !member.isSelf && !working && !membershipFrozen { actionMember = member }"))
        val body = functionBody(i.substring(i.indexOf("struct GroupInfoView: View")), "var body: some View")
        assertTrue("leave is off while frozen", body.contains(".disabled(working || membershipFrozen)"))
    }

    // ---------------------------------------------------------------- first unlock (spec 11.2)

    @Test
    fun firstUnlockProgress_onlyWhileTheSequenceRuns_afterTheDelay_inEveryBuild_onBothPlatforms() {
        assertTrue(androidAll.contains("\"v3_first_unlock_progress\""))
        assertTrue(iosAll.contains("\"v3_first_unlock_progress\""))
        val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
        assertTrue(vm.contains("private val _v3FirstUnlockRunning = MutableStateFlow(false)"))
        val opened = functionBody(vm, "fun onVaultOpened(")
        val raise = opened.indexOf("_v3FirstUnlockRunning.value = v3FirstUnlockRuns.incrementAndGet() > 0")
        assertTrue("raised only on the not-done branch", raise > opened.indexOf("if (V3FirstUnlock.isDone(openedVault))") && raise > opened.indexOf("} else {"))
        assertTrue("lowered in a finally", opened.contains("} finally {\n                    _v3FirstUnlockRunning.value = v3FirstUnlockRuns.decrementAndGet() > 0"))
        val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
        assertTrue(list.contains("delay(V3_FIRST_UNLOCK_PROGRESS_DELAY_MS)"))
        assertTrue(list.contains("if (v3FirstUnlockLineShown) {"))
        val line = list.substringAfter("if (v3FirstUnlockLineShown) {").substringBefore("ConnectionLogPanel(")
        assertTrue(line.contains("R.string.v3_first_unlock_progress") && line.contains(".testTag(\"v3_first_unlock_progress\")"))
        assertFalse("not a debug hook", line.contains("BuildConfig.DEBUG"))
        val ctl = stripComments(File(repoRoot(), "shared/src/iosMain/kotlin/com/vg/run/IosAppController.kt").readText())
        assertTrue(ctl.contains("val firstUnlockWork = !V3FirstUnlock.isDone(opened)"))
        assertTrue(ctl.contains("if (firstUnlockWork) onV3FirstUnlockRunning?.invoke(true)"))
        assertTrue(ctl.contains("} finally {\n            if (firstUnlockWork) onV3FirstUnlockRunning?.invoke(false)"))
        val app = stripComments(iosAppStateSources())
        assertTrue(app.contains("@Published var v3FirstUnlockRunning = false"))
        assertTrue(app.contains("controller.onV3FirstUnlockRunning = {"))
        val pinRaw = stripComments(File(repoRoot(), ios + "PinEntryView.swift").readText())
        assertTrue(pinRaw.contains("let delayMs = V3UiBridgeKt.V3_FIRST_UNLOCK_PROGRESS_DELAY_MS"))
        assertTrue(pinRaw.contains("if firstUnlockLineShown && !isWiped {"))
        assertTrue(pinRaw.contains("Text(L10n.v3FirstUnlockProgress)"))
        val at = pinRaw.indexOf("\"v3_first_unlock_progress\"")
        assertFalse("not a debug hook", iosInsideDebug(pinRaw, at))
    }
}
