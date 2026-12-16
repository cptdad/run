package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Source pins of the locked-screen inactivity alarm (InactivityAlarm.kt, owner order
 * 2026-12-10):
 *  - armed only at a real vault unlock (InactivityWipe.recordUnlock, after the stamp
 *    commit; RunViewModel passes the tier reader) and around tier writes in that
 *    session — never from the launch check or a bare launch;
 *  - one alarm slot, so every arm supersedes the previous one;
 *  - cancelled by every wipe (WipeRoutine), after the crypto-erase;
 *  - the receiver is not exported, wipes only through InactivityAlarmPolicy.decide's
 *    WIPE and InactivityWipe.wipeFromAlarm → WipeRoutine;
 *  - nothing is direct-boot aware; no exact-alarm permission in any manifest, and the
 *    one exact call sits on the API-30-only branch.
 */
class InactivityAlarmSourceTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val alarm: String by lazy { SourcePins.stripped(main + "InactivityAlarm.kt") }
    private val wipe: String by lazy { SourcePins.stripped(main + "InactivityWipe.kt") }
    private val viewModel: String by lazy { SourcePins.stripped(SourcePins.RUN_VIEW_MODEL) }
    private val wipeRoutine: String by lazy { SourcePins.stripped(SourcePins.WIPE_ROUTINE) }

    private fun appSources(): List<File> = listOf(
        "androidApp/src/main", "androidApp/src/google", "androidApp/src/foss",
        "androidApp/src/debug", "androidApp/src/release",
    ).map { File(repoRoot(), it) }.filter { it.isDirectory }
        .flatMap { root -> root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList() }

    /** Repo-relative paths of app sources whose comment-stripped text matches [re]. */
    private fun filesMatching(re: Regex): List<String> =
        appSources().filter { re.containsMatchIn(stripComments(it.readText())) }
            .map { it.relativeTo(repoRoot()).path }.sorted()

    private fun manifests(): List<File> =
        File(repoRoot(), "androidApp/src").walkTopDown().filter { it.isFile && it.name == "AndroidManifest.xml" }.toList()

    /** A manifest without its `<!-- -->` comments, so prose cannot trip (or satisfy) a check. */
    private fun manifestText(f: File): String = f.readText().replace(Regex("""<!--.*?-->""", RegexOption.DOT_MATCHES_ALL), " ")

    @Test
    fun theUnlockArm_followsTheStampCommit_inRecordUnlock_only() {
        val body = functionBody(wipe, "fun recordUnlock(")
        val store = body.indexOf("val stamped = storeTimestamp(")
        val arm = body.indexOf("InactivityAlarm.onUnlockRecorded(context, stamped, levelRead)")
        assertTrue("the stamp is committed first, then the alarm armed for it:\n$body", store in 0 until arm)
        assertEquals(
            "onUnlockRecorded is called from recordUnlock only",
            listOf(main + "InactivityWipe.kt"),
            filesMatching(Regex("""InactivityAlarm\s*\.\s*onUnlockRecorded\s*\(""")),
        )
        // The launch check never arms: its body has no alarm call.
        val launch = functionBody(wipe, "private fun checkAndWipeIfNeededInner(")
        assertFalse("the launch check must not arm the alarm", launch.contains("InactivityAlarm."))
    }

    @Test
    fun theOnlyProductionUnlockCall_passesTheTierReader() {
        val calls = filesMatching(Regex("""InactivityWipe\s*\.\s*recordUnlock\s*\("""))
        assertEquals(listOf(SourcePins.RUN_VIEW_MODEL), calls)
        val body = functionBody(viewModel, "private fun recordUnlockBookkeeping(")
        assertTrue(
            "the real-unlock bookkeeping passes the authenticated tier reader:\n$body",
            Regex("""InactivityWipe\.recordUnlock\(getApplication\(\),\s*cryptoProvider\)\s*\{\s*vaultSelector\.protectionLevelForEnforcement\(\)\s*\}""")
                .containsMatchIn(body),
        )
    }

    @Test
    fun aFailedStampCommit_cancels_neverArmsForTheOldStamp() {
        val body = functionBody(alarm, "fun onUnlockRecorded(")
        val cancel = body.indexOf("cancel(context)")
        val guard = body.indexOf("if (!stamped)")
        assertTrue(guard in 0 until cancel)
        assertTrue(body.indexOf("rearm(context, levelRead)") > cancel)
    }

    @Test
    fun rearm_isReachedOnlyFromTheViewModel_andEveryTierWriteIsWrappedByIt() {
        assertEquals(
            listOf(main + "InactivityAlarm.kt", SourcePins.RUN_VIEW_MODEL),
            filesMatching(Regex("""(?<![A-Za-z])rearm\s*\(context|InactivityAlarm\s*\.\s*rearm\s*\(""")),
        )
        val tierWrite = Regex("""\.\s*(setProtectionLevel|finalizeDbKeyAuthBinding)\s*\(""")
        val writers = appSources().filter { tierWrite.containsMatchIn(stripComments(it.readText())) }
        assertTrue("precondition: the tier screens are found", writers.size >= 3)
        for (f in writers) {
            val src = stripComments(f.readText())
            val writes = tierWrite.findAll(src).count()
            val pre = Regex("""rearmInactivityAlarm\(atLeast\s*=""").findAll(src).count()
            val post = Regex("""rearmInactivityAlarm\(\)""").findAll(src).count()
            assertTrue("${f.name}: every tier write needs a re-arm before ($pre) and after ($post) it ($writes writes)",
                pre >= writes && post >= writes)
        }
    }

    @Test
    fun oneAlarmSlot_everyArmSupersedesThePrevious() {
        val getBroadcast = Regex("""PendingIntent\.getBroadcast\(\s*\w+,\s*REQUEST_CODE,\s*(intent|baseIntent\(app\))""")
        assertEquals("both PendingIntents use the one request code", 2, getBroadcast.findAll(alarm).count())
        assertEquals("and there is no third", 2, Regex("""PendingIntent\.getBroadcast\(""").findAll(alarm).count())
        assertTrue(alarm.contains("PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT"))
        assertTrue(alarm.contains("PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_NO_CREATE"))
        assertTrue(
            "the intent identity is fixed (component + action); mode and facts are extras",
            alarm.contains("Intent(context, InactivityAlarmReceiver::class.java).setAction(ACTION)"),
        )
        assertTrue(alarm.contains("AlarmManager.ELAPSED_REALTIME_WAKEUP"))
        assertFalse("never the wall-clock alarm types", Regex("""AlarmManager\.RTC""").containsMatchIn(alarm))
    }

    @Test
    fun everyWipe_cancelsTheAlarm_afterTheCryptoErase() {
        val body = functionBody(wipeRoutine, "fun wipePersistentState(")
        val erase = body.indexOf("WipeEraser.run(store, WipeEraser.KEY_ITEMS)")
        val cancel = body.indexOf("InactivityAlarm.cancel(context)")
        assertTrue("the alarm is cancelled after the key erase:\n", erase in 0 until cancel)
    }

    @Test
    fun theReceiver_wipesOnlyThroughTheDecision_andWipeRoutine() {
        assertEquals(
            "wipeFromAlarm is called from the alarm's deadline path only",
            listOf(main + "InactivityAlarm.kt"),
            filesMatching(Regex("""wipeFromAlarm\s*\(""")).filter { it != main + "InactivityWipe.kt" },
        )
        val deadline = functionBody(alarm, "internal fun onDeadline(")
        val decide = deadline.indexOf("InactivityAlarmPolicy.decide(")
        val wipeBranch = deadline.indexOf("InactivityAlarmPolicy.Decision.Wipe ->")
        val wipeCall = deadline.indexOf("InactivityWipe.wipeFromAlarm(app)")
        assertTrue("decide, then the WIPE branch, then the wipe:\n$deadline", decide in 0 until wipeBranch && wipeBranch < wipeCall)
        assertEquals(1, Regex("""wipeFromAlarm\(""").findAll(alarm).count())
        assertFalse("the alarm file never calls WipeRoutine directly", alarm.contains("WipeRoutine.wipePersistentState"))
        val evaluate = functionBody(alarm, "internal fun onEvaluate(")
        assertFalse("the boot evaluation never wipes", evaluate.contains("wipeFromAlarm") || evaluate.contains("WipeRoutine.wipe"))
        assertTrue(functionBody(wipe, "internal fun wipeFromAlarm(").contains("wipeAllData(context)"))
        assertTrue(functionBody(wipe, "private fun wipeAllData(").contains("WipeRoutine.wipePersistentState(context)"))
        // The boot read never wipes and never writes.
        val read = functionBody(wipe, "internal fun readStampForAlarm(")
        assertFalse(read.contains("wipeAllData") || read.contains("storeTimestamp") || read.contains(".edit()"))
    }

    @Test
    fun theReceiver_isNotExported_andNothingIsDirectBootAware() {
        val manifest = manifestText(File(repoRoot(), "androidApp/src/main/AndroidManifest.xml"))
        val at = manifest.indexOf("android:name=\".InactivityAlarmReceiver\"")
        assertTrue("the receiver must be declared", at >= 0)
        val decl = manifest.substring(at, manifest.indexOf(">", at))
        assertTrue("the receiver must not be exported", decl.contains("android:exported=\"false\""))
        assertTrue(manifest.contains("android.permission.RECEIVE_BOOT_COMPLETED"))
        val all = manifests()
        assertTrue("precondition: the main manifest is scanned", all.any { it.path.endsWith("src/main/AndroidManifest.xml") })
        for (m in all) {
            val t = manifestText(m)
            assertFalse("${m.path}: nothing may be direct-boot aware", t.contains("directBootAware=\"true\""))
            assertFalse("${m.path}: no locked-boot entry point", t.contains("LOCKED_BOOT_COMPLETED"))
        }
    }

    @Test
    fun noExactAlarmPermission_anywhere_andTheExactCallIsApi30Only() {
        for (m in manifests()) {
            val t = manifestText(m)
            assertFalse("${m.path}", t.contains("SCHEDULE_EXACT_ALARM") || t.contains("USE_EXACT_ALARM"))
        }
        assertEquals(1, Regex("""setExactAndAllowWhileIdle\(""").findAll(alarm).count())
        val set = functionBody(alarm, "private fun set(")
        val sBranch = set.indexOf("Build.VERSION.SDK_INT >= Build.VERSION_CODES.S")
        val inexact = set.indexOf("am.setAndAllowWhileIdle(")
        val elseAt = set.indexOf("} else {", inexact)
        val exact = set.indexOf("am.setExactAndAllowWhileIdle(")
        assertTrue("API 31+ inexact, else (API 30) exact:\n$set", sBranch in 0 until inexact && inexact < elseAt && elseAt < exact)
        // No other app source schedules an exact alarm.
        assertEquals(listOf(main + "InactivityAlarm.kt"), filesMatching(Regex("""setExact\w*\(""")))
    }

    @Test
    fun theDebugWindowOverride_isNullInRelease() {
        val release = stripComments(SourcePins.text("androidApp/src/release/java/com/vg/run/TestHooks.kt"))
        assertTrue(Regex("""fun inactivityAlarmWindowOverrideMs\([^)]*\):\s*Long\?\s*=\s*null""").containsMatchIn(release))
        assertTrue(release.contains("fun handleTestInactivityAlarm("))
    }
}
