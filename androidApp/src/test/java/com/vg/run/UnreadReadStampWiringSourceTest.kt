package com.vg.run

import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Both platforms write a contact dot only through the shared read-stamp guard
 * ([ReadStamps], 2026-12-06): `markContactRead` stamps BEFORE it clears, the
 * connect-time prime reads the counter before its pass and checks every per-contact
 * write inside the dot write (Android's dot lock / iOS main), and the steady sweep
 * publishes through `ContactUnreadSweep.applyTo`, which applies the guard.
 *
 * SOURCE-LEVEL (the view model and AppState need a live session); comments stripped.
 */
class UnreadReadStampWiringSourceTest {

    private val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
    private val ios = stripComments(iosAppStateSources())

    @Test
    fun markContactRead_stampsBeforeItClears_onBothPlatforms() {
        val android = functionBody(vm, "fun markContactRead(", "RunViewModel.kt")
        val stamp = android.indexOf("ReadStamps.markRead(contactId)")
        assertTrue("Android markContactRead must stamp the read", stamp >= 0)
        assertTrue("…before it clears the dot", stamp < android.indexOf("setContactDots(UnreadDotLog.OPENED)"))

        val swift = functionBody(ios, "func markContactRead(", "AppState sources")
        val iStamp = swift.indexOf("ReadStamps.shared.markRead(contactId: contactId)")
        assertTrue("iOS markContactRead must stamp the read", iStamp >= 0)
        assertTrue("…before it clears the dot", iStamp < swift.indexOf("setContactDots("))
    }

    @Test
    fun thePrimeWrite_goesThroughTheGuard_onBothPlatforms() {
        val android = functionBody(vm, "private fun startUnreadPrime(", "RunViewModel.kt")
        val aStamp = android.indexOf("val primeReadStamp = ReadStamps.current()")
        assertTrue("Android prime must read the counter", aStamp >= 0)
        assertTrue("…before the pass starts", aStamp < android.indexOf("gm.primeUnreadCounts("))
        val aWrite = android.indexOf("setContactDots(why = null) { m ->")
        val aGuard = android.indexOf("ReadStamps.answerStillCurrent(id, n, primeReadStamp)")
        assertTrue("Android prime write must check the guard inside the dot lock", aWrite >= 0 && aGuard > aWrite)

        val swift = functionBody(ios, "private func startUnreadPrime(", "AppState sources")
        val iStamp = swift.indexOf("let primeReadStamp = ReadStamps.shared.current()")
        assertTrue("iOS prime must read the counter", iStamp >= 0)
        assertTrue("…before the pass starts", iStamp < swift.indexOf("controller.primeUnreadCounts("))
        val iHop = swift.indexOf("hopToMain {")
        val iGuard = swift.indexOf("ReadStamps.shared.answerStillCurrent(")
        val iWrite = swift.indexOf("self.setContactDots(dots, why: nil)")
        assertTrue("iOS prime must check the guard on main, before its write", iHop in 0 until iGuard && iGuard < iWrite)
    }

    @Test
    fun theSweepPublishesThroughApplyTo_onBothPlatforms() {
        assertTrue(vm.contains("setContactDots(UnreadDotLog.SWEEP) { shown -> contactSweep.applyTo(shown) }"))
        assertTrue(ios.contains("contactSweep.applyTo(current: shown)"))
    }
}

/**
 * Leaving a conversation for the contact list calls the shared [UnreadSweepWake]
 * trigger on both platforms: Android from both conversation destinations' `onBack`
 * (the header arrow and system back both reach it via `requestBack`), iOS when the
 * navigation path empties (back button, swipe-back, dismiss).
 */
class UnreadSweepWakeSourceTest {

    @Test
    fun androidConversationExits_callTheSharedTrigger() {
        val main = SourcePins.stripped(SourcePins.MAIN_ACTIVITY)
        assertTrue(
            "both conversation destinations (1:1 and group) must call the trigger on back",
            main.split("UnreadSweepWake.backToList()").size - 1 == 2,
        )
        for (screen in listOf(SourcePins.CONVERSATION_SCREEN, SourcePins.GROUP_CONVERSATION_SCREEN)) {
            val src = SourcePins.stripped(screen)
            assertTrue("$screen: system back must route through onBack", src.contains("BackHandler { requestBack() }"))
            assertTrue("$screen: leaveCleanly must call onBack", src.contains("val leaveCleanly: () -> Unit = { onBack() }"))
        }
    }

    @Test
    fun iosConversationExit_callsTheSharedTrigger() {
        val content = SourcePins.stripped("iosApp/iosApp/ContentView.swift")
        assertTrue(content.contains(".onChange(of: navPath.count)"))
        assertTrue(content.contains("if count == 0 { UnreadSweepWake.shared.backToList() }"))
    }

    @Test
    fun theWaitHookAndTheSessionEnd_areShared() {
        val mm = SourcePins.stripped("shared/src/commonMain/kotlin/com/vg/run/MessageManager.kt")
        // An expression body (no braces of its own): read up to the next declaration.
        val at = mm.indexOf("fun controlPollIdleWaitShouldEnd(")
        assertTrue(at >= 0)
        val hook = mm.substring(at, mm.indexOf("private fun ", at))
        assertTrue(hook.contains("UnreadSweepWake.due()"))
        val end = functionBody(mm, "fun endProcessReceiveSession(", "MessageManager.kt")
        assertTrue(end.contains("ReadStamps.clear()"))
        assertTrue(end.contains("UnreadSweepWake.clear()"))
    }
}

/**
 * The GROUP dots (2026-12-06): `markGroupRead` clears the shared count, then stamps, then
 * clears the dot on both platforms, and every whole-map group-dot publish (sweep, in-round peek, prime done,
 * shown elsewhere) reads the counter before it computes the map and writes it through
 * the shared `ReadStamps.keepCurrentGroupDots` where `markGroupRead` clears.
 */
class GroupReadStampWiringSourceTest {

    private val vm = SourcePins.stripped(SourcePins.RUN_VIEW_MODEL)
    private val ios = stripComments(iosAppStateSources())
    private val publishes = listOf("SWEEP", "PEEK", "PRIME_DONE", "SHOWN_ELSEWHERE")

    @Test
    fun markGroupRead_stampsBeforeItClears_onBothPlatforms() {
        val android = functionBody(vm, "fun markGroupRead(", "RunViewModel.kt")
        val stamp = android.indexOf("ReadStamps.markGroupRead(groupId)")
        assertTrue(stamp >= 0 && stamp < android.indexOf("setGroupDots(UnreadDotLog.OPENED)"))
        val swift = functionBody(ios, "func markGroupRead(", "AppState sources")
        val iStamp = swift.indexOf("ReadStamps.shared.markGroupRead(groupId: groupId)")
        assertTrue(iStamp >= 0 && iStamp < swift.indexOf("setGroupDots("))
    }

    /**
     * The shared unread count is cleared before the stamp: a map computed after the stamp
     * must find nothing unread for the group. The other order let a map computed between
     * the stamp and the shared clear put the dot back until the next publish.
     */
    @Test
    fun markGroupRead_clearsTheSharedCountBeforeItStamps_onBothPlatforms() {
        val android = functionBody(vm, "fun markGroupRead(", "RunViewModel.kt")
        val shared = android.indexOf("groupManager?.markGroupRead(groupId)")
        assertTrue(shared >= 0 && shared < android.indexOf("ReadStamps.markGroupRead(groupId)"))
        val swift = functionBody(ios, "func markGroupRead(", "AppState sources")
        val iShared = swift.indexOf("controller.groupManager?.markGroupRead(groupId: groupId)")
        assertTrue(iShared >= 0 && iShared < swift.indexOf("ReadStamps.shared.markGroupRead(groupId: groupId)"))
    }

    @Test
    fun everyWholeMapGroupPublish_goesThroughTheGuard_onAndroid() {
        for (why in publishes) {
            val at = vm.indexOf("setGroupDots(UnreadDotLog.$why")
            assertTrue("Android $why publish must exist", at >= 0)
            assertTrue(
                "Android $why publish must go through keepCurrentGroupDots",
                vm.substring(at, at + 200).contains("ReadStamps.keepCurrentGroupDots("),
            )
        }
        // Every map the view model computes is computed right after a stamp.
        val computed = Regex("""\.groupUnreadCounts\(\)""").findAll(vm).count()
        val stamped = Regex("""= ReadStamps\.current\(\)\s*val \w+ = (try \{ )?\w+\.groupUnreadCounts\(\)""").findAll(vm).count()
        assertTrue("computed $computed, stamped $stamped", computed == 4 && stamped == computed)
    }

    @Test
    fun everyWholeMapGroupPublish_goesThroughTheGuard_onIos() {
        val helper = functionBody(ios, "func currentGroupDots(", "AppState sources")
        assertTrue(helper.contains("ReadStamps.shared.keepCurrentGroupDots("))
        val calls = Regex("""setGroupDots\(([^\n]*\n?[^\n]*?)why: UnreadDotLog\.shared\.(\w+)""").findAll(ios)
            .filter { it.groupValues[2] in publishes }.toList()
        assertTrue("all four iOS publishes found, got ${calls.size}", calls.map { it.groupValues[2] }.toSet() == publishes.toSet())
        for (c in calls) assertTrue("iOS ${c.groupValues[2]} must go through currentGroupDots", c.groupValues[1].contains("self.currentGroupDots("))
        assertTrue(Regex("""ReadStamps\.shared\.current\(\)""").findAll(ios).count() >= 5)   // prime + four group maps
    }
}
