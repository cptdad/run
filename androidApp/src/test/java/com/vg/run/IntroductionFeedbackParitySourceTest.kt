package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Introductions say what is happening, and "Later" is remembered across unlocks (role-play
 * findings, 2026-12-24). Holds the two platforms together:
 *  - the introducer's one line (referral_sending_notice / referral_sent_notice) from the
 *    Introduce tap until every startReferral returned, its outcome read through the read-only
 *    ReferralManager.offersDelivered;
 *  - the approver's untappable waiting row (referral_waiting_row_<introId>) from
 *    ReferralManager.waitingIntroductions;
 *  - the remembered "Later" answers (DeferredConsents): loaded right after unlock, no consent
 *    dialog presented before that load, written on Later / un-defer / prune, cleared from RAM
 *    at lock.
 * Comments are stripped first so prose cannot satisfy a check.
 *
 * SOURCE-LEVEL: the screens need a real Android / iOS runtime this JVM tier does not have; the
 * decisions themselves are unit-tested in commonTest (DeferredConsentsTest,
 * ReferralProgressAccessorsTest), the result on screen by build and e2e.
 */
class IntroductionFeedbackParitySourceTest {

    private val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
    private val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
    private val appState = SourcePins.stripped("iosApp/iosApp/AppState.swift")
    private val appStateConv = SourcePins.stripped("iosApp/iosApp/AppState+Conversations.swift")
    private val iosList = SourcePins.stripped("iosApp/iosApp/ContactListView.swift")
    private val strings = SourcePins.text("androidApp/src/main/res/values/strings_contact_list.xml")

    @Test
    fun theFourNewStrings_existInEnglish() {
        for (k in listOf("referral_sending", "referral_sent", "referral_sent_partly",
            "contact_list_referral_waiting_row", "contact_list_referral_waiting_hint")) {
            assertTrue(k, strings.contains("<string name=\"$k\">"))
        }
    }

    @Test
    fun theNoticeIds_areTheSameOnBothPlatforms() {
        for (id in listOf("referral_sending_notice", "referral_sent_notice")) {
            assertTrue("android $id", list.contains("\"$id\""))
            assertTrue("ios $id", iosList.contains("\"$id\""))
        }
        assertTrue(list.contains("testTag = \"referral_waiting_row_\${waiting.introId}\""))
        assertTrue(iosList.contains(".accessibilityIdentifier(\"referral_waiting_row_\\(w.id)\")"))
        // The existing pending-row ids stay.
        assertTrue(list.contains("testTag = \"referral_offer_row_\${offer.introId}\""))
        assertTrue(iosList.contains(".accessibilityIdentifier(\"referral_offer_row_\\(off.id)\")"))
    }

    @Test
    fun theIntroducerLine_coversTheWholeFanOut_andReadsDeliveryReadOnly() {
        // Cut by indentation: the default argument `= {}` would end a brace match early.
        val android = vm.substringAfter("fun startReferralsInBackground(").substringBefore("\n    }\n")
        assertTrue(android.indexOf("beginReferralFanOut()") in 0 until android.indexOf("launchInSession"))
        // Delivery is read right after each introduction's own sends, inside the loop: a session
        // that both people already answered is gone, and must not count as "still owed".
        val androidLoop = android.substringAfter("for (toId in toContactIds) {").substringBefore("IntroductionSendOutcome.of(")
        assertTrue(androidLoop.contains("rm?.offersDelivered(introId)"))
        assertTrue(android.contains("IntroductionSendOutcome.of(started, delivered)"))
        assertTrue(android.contains("endReferralFanOut(outcome)"))
        val ios = appState.substringAfter("func startReferrals(").substringBefore("\n    }\n")
        assertTrue(ios.indexOf("beginReferralFanOut()") in 0 until ios.indexOf("Task.detached"))
        val iosLoop = ios.substringAfter("for id in toContactIds {").substringBefore("IntroductionSendOutcome.companion.of(")
        assertTrue(iosLoop.contains("offersDelivered(introId: introId)"))
        assertTrue(ios.contains("IntroductionSendOutcome.companion.of("))
        assertTrue(ios.contains("self.endReferralFanOut(outcome)"))
    }

    @Test
    fun theWaitingRow_isNotTappable_onBothPlatforms() {
        val android = functionBody(list, "private fun ReferralWaitingRow(")
        assertTrue(android.contains("onClick = null"))
        val ios = iosList.substringAfter("ForEach(referralWaitingRows) { w in").substringBefore("ForEach(groupInviteRows)")
        assertFalse("no Button around the waiting row", ios.contains("Button"))
    }

    @Test
    fun noConsentDialog_isPresentedBeforeTheRememberedLaterAnswersAreIn() {
        val refresh = functionBody(vm, "fun refreshPendingConsent()")
        val gate = refresh.indexOf("if (!deferredConsentsLoaded) return")
        assertTrue("android gate", gate >= 0 && gate < refresh.indexOf("_pendingConsent.value = PendingConsent("))
        assertTrue(refresh.contains("DeferredConsents.invitesDeferredAmong("))
        assertTrue(refresh.contains("DeferredConsents.offersDeferredAmong("))
        val start = functionBody(vm, "private fun startSessionAfterFirstUnlock(")
        assertTrue(start.contains("loadDeferredConsents(openedVault)\n        refreshPendingConsent()\n        startConsentTick()"))

        for (fn in listOf("private func syncReferralOffers()", "private func syncGroupInvites()")) {
            assertTrue("ios gate in $fn", functionBody(iosList, fn).contains("guard appState.deferredConsentsLoaded else { return }"))
        }
        assertTrue(functionBody(appStateConv, "func pruneDeferredGroupInvites(").contains("DeferredConsents.shared.invitesDeferredAmong("))
        assertTrue(functionBody(appStateConv, "func pruneDeferredReferralOffers(").contains("DeferredConsents.shared.offersDeferredAmong("))
        // Both iOS session-opening paths load it.
        assertTrue(appState.split("self.loadDeferredConsents()").size - 1 >= 2)
    }

    @Test
    fun laterAndUndefer_areWritten_onBothPlatforms() {
        assertTrue(functionBody(vm, "fun deferGroupInvite(").contains("persistDeferredConsents()"))
        assertTrue(functionBody(vm, "fun deferReferralOffer(").contains("persistDeferredConsents()"))
        assertTrue(functionBody(vm, "fun undeferReferralOffer(").contains("persistDeferredConsents()"))
        assertTrue(functionBody(appStateConv, "func deferGroupInvite(").contains("persistDeferredConsents()"))
        assertTrue(functionBody(appStateConv, "func deferReferralOffer(").contains("persistDeferredConsents()"))
        assertTrue(functionBody(appStateConv, "func undeferReferralOffer(").contains("persistDeferredConsents()"))
        // An empty copy never overwrites the row: no write before the load.
        assertTrue(functionBody(vm, "private fun persistDeferredConsents()").contains("!deferredConsentsLoaded"))
        assertTrue(functionBody(appState, "func persistDeferredConsents()").contains("guard deferredConsentsLoaded"))
    }

    @Test
    fun theSessionCopy_andTheLine_areClearedAtLock_onBothPlatforms() {
        val android = functionBody(vm, "private fun clearInMemoryIdentifierMaps()")
        for (s in listOf("deferredConsentTokens = emptySet()", "deferredConsentsLoaded = false",
            "_waitingIntroductions.value = emptyList()", "_referralNotice.value = null")) {
            assertTrue("android: $s", android.contains(s))
        }
        val ios = functionBody(appState, "private func clearInMemoryIdentifierMaps()")
        for (s in listOf("deferredConsentTokens = []", "deferredConsentsLoaded = false", "referralNotice = nil")) {
            assertTrue("ios: $s", ios.contains(s))
        }
    }
}
