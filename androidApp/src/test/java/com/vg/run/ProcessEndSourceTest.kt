package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Source pins of the Android process end (ProcessEnd.kt, owner order 2026-12-10):
 *  - ProcessEnd.kt is the ONLY place app code ends its own process;
 *  - the kill is reached only through ProcessEndPolicy's END verdict, in the main
 *    thread message that re-read the visibility inputs;
 *  - its three callers are the end of RunViewModel.onCleared (after
 *    lockSession(stopTor = true), i.e. after Tor was stopped or handed to the
 *    keeper), the keep-alive's end without reuse (after the kept Tor's stop), and
 *    the inactivity-alarm receiver after its work, on every path;
 *  - the DEVICE KEY is never loaded by a process the system starts for anything
 *    else (push, clipboard clear, a library component): the census below is the
 *    allow-list of every place a CryptoProvider is made, each with its reason;
 *  - never on a configuration change: onCleared is the only session caller, and
 *    MainActivity still skips its teardown on a configuration change.
 */
class ProcessEndSourceTest {

    private val main = "androidApp/src/main/java/com/vg/run/"
    private val processEnd: String by lazy { SourcePins.stripped(main + "ProcessEnd.kt") }
    private val viewModel: String by lazy { SourcePins.stripped(SourcePins.RUN_VIEW_MODEL) }

    private val killPatterns = listOf(
        Regex("""\bkillProcess\s*\("""),
        Regex("""\bexitProcess\s*\("""),
        Regex("""\bSystem\s*\.\s*exit\s*\("""),
        Regex("""\bRuntime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*(exit|halt)\s*\("""),
        Regex("""\bsendSignal\s*\("""),
    )

    @Test
    fun processEnd_isTheOnlyKillSite_inEveryAppAndSharedAndroidSourceSet() {
        val roots = listOf(
            "androidApp/src/main", "androidApp/src/google", "androidApp/src/foss", "androidApp/src/debug",
            "androidApp/src/release", "shared/src/androidMain", "shared/src/commonMain",
        ).map { File(repoRoot(), it) }.filter { it.isDirectory }
        assertTrue("precondition: the main source set is scanned", roots.any { it.path.endsWith("androidApp/src/main") })
        val offenders = roots.flatMap { root ->
            root.walkTopDown().filter { it.isFile && it.extension == "kt" }.filter { f ->
                f.name != "ProcessEnd.kt" && stripComments(f.readText()).let { s -> killPatterns.any { it.containsMatchIn(s) } }
            }.map { it.relativeTo(repoRoot()).path }.toList()
        }
        assertEquals("only ProcessEnd.kt may end the process", emptyList<String>(), offenders)
        assertEquals(
            "exactly one kill call in ProcessEnd.kt",
            1, killPatterns.sumOf { it.findAll(processEnd).count() },
        )
    }

    @Test
    fun theKill_followsTheEndVerdict_onFreshInputs_inTheMainThreadStep() {
        val body = functionBody(processEnd, "private fun endIfStillAllowed(")
        val fresh = body.indexOf("val i = inputs(trigger, deadline)")
        val verdict = body.indexOf("ProcessEndPolicy.Verdict.END ->")
        val kill = body.indexOf("android.os.Process.killProcess(android.os.Process.myPid())")
        assertTrue("fresh inputs, then the END branch, then the kill:\n$body", fresh in 0 until verdict && verdict < kill)
        val waitAt = body.indexOf("ProcessEndPolicy.Verdict.WAIT ->")
        assertTrue("WAIT at the final check never kills", waitAt > kill)
        val wait = functionBody(processEnd, "private fun decideInTurn(")
        assertTrue("the final step runs on the main thread", wait.contains("main.postDelayed({"))
        assertTrue(
            "after the platform's cache window",
            wait.contains("}, ProcessEndPolicy.finalReadDelayMs(since))"),
        )
        assertTrue(wait.contains("settled = endIfStillAllowed(trigger, deadline)"))
        assertFalse("the waiting thread never kills", wait.contains("killProcess"))
    }

    @Test
    fun aWaitAtTheFinalStep_goesBackToWaiting_againstTheOriginalDeadline() {
        val seam = functionBody(processEnd, "internal fun afterTeardown(")
        val deadlineAt = seam.indexOf("val deadline = SystemClock.elapsedRealtime() + ProcessEndPolicy.WAIT_MAX_MS")
        assertTrue("the deadline starts at the request", deadlineAt in 0 until seam.indexOf("worker.execute { awaitThenDecide(trigger, deadline, held) }"))
        val wait = functionBody(processEnd, "private fun decideInTurn(trigger: ProcessEndPolicy.Trigger, deadline: Long)")
        assertTrue(Regex("""^val givesUp = ProcessEndPolicy\.givesUpAtDeadline\(trigger\)\s+while \(true\) \{""")
            .containsMatchIn(wait.trim().removePrefix("{").trim()))
        assertFalse("the deadline is never renewed", wait.contains("WAIT_MAX_MS"))
        assertTrue("the final check is never orphaned: no timeout", wait.contains("done.await()\n"))
        assertFalse(processEnd.contains("FINAL_STEP_AWAIT_MS"))
        // Only a WAIT with time left loops (the alarm's request: any WAIT). Whether the time
        // is up is read ONCE, in the final step, from the same inputs that admit the next
        // screen: a second clock read on the waiting thread could give up between the two
        // and leave every later open refused.
        assertTrue(wait.contains("if (settled) return\n"))
        assertFalse("the waiting thread reads no clock of its own after the final step", wait.substringAfter("done.await()").contains("elapsedRealtime"))
        assertTrue("a final step that failed ends the request", wait.contains("var settled = true\n"))
        val final = functionBody(processEnd, "private fun endIfStillAllowed(trigger: ProcessEndPolicy.Trigger, deadline: Long): Boolean")
        assertTrue(final.trimEnd().removeSuffix("}").trimEnd().endsWith(
            "return verdict != ProcessEndPolicy.Verdict.WAIT || (i.waitedOut && ProcessEndPolicy.givesUpAtDeadline(trigger))",
        ))
        assertFalse("pushCallbackEnded requests nothing", functionBody(processEnd, "internal fun pushCallbackEnded()").contains("afterTeardown"))
    }

    @Test
    fun oneWorkerThread_runsEveryDecision_inTurn() {
        assertTrue(processEnd.contains("Executors.newSingleThreadExecutor { r -> Thread(r, \"process-end\").apply { isDaemon = true } }"))
        assertEquals("threads are made in one place", 1, Regex("""Thread\(""").findAll(processEnd).count())
        assertEquals(1, Regex("""worker\.execute""").findAll(processEnd).count())
    }

    @Test
    fun theInputs_coverVisibilityTheKeeperTheTorChildAndTheWipe() {
        val body = functionBody(processEnd, "private fun inputs(trigger: ProcessEndPolicy.Trigger, deadline: Long): ProcessEndPolicy.Inputs")
        assertTrue("precondition: inputs() builds the policy's Inputs", body.contains("ProcessEndPolicy.Inputs("))
        for (needle in listOf(
            "keptTor = TorKeepAliveHolder.isKeeping",
            "anyActivityAlive = liveActivities.get() > 0",
            "importance <= ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND",
            "underInstrumentation = underInstrumentation",
            "wipeInFlight = WipeEraseLatch.wipeInFlight",
            "eraseUnresolved = WipeEraseLatch.unresolved",
            "pushTeardownPending = VendorPush.lateSweepsPending()",
            "keepAliveServicePending = TorKeepAliveService.startPending",
            "torChildAlive = !TorChildLedger.noneAlive()",
            "pushCallbackInFlight = pushCallbacksRunning.get() > 0",
            "importance < ActivityManager.RunningAppProcessInfo.IMPORTANCE_CACHED",
        )) assertTrue("inputs must read `$needle`", body.contains(needle))
        assertTrue("doubt keeps the process", body.contains("systemBringingAppForward = importance == null ||"))
        assertTrue("doubt = the broadcast still runs", body.contains("receiverRunning = importance == null ||"))
        // One system-state read per snapshot, from one place, every read timed.
        assertEquals(1, Regex("""readImportance\(\)""").findAll(body).count())
        assertEquals(1, Regex("""ActivityManager\.getMyMemoryState\(""").findAll(processEnd).count())
        val read = processEnd.substringAfter("private fun readImportance(): Int? = try {")
        assertTrue(Regex("""catch \(_: Exception\) \{\s*null\s*\}""").containsMatchIn(read))
        assertTrue(read.contains("finally {\n        lastImportanceReadAt = SystemClock.elapsedRealtime()"))
    }

    @Test
    fun theSessionSeam_isTheLastStepOfOnCleared_afterTheTorStop() {
        val cleared = functionBody(viewModel, "    override fun onCleared() {")
        val lock = cleared.indexOf("lockSession(stopTor = true)")
        val end = cleared.indexOf("ProcessEnd.afterTeardown(getApplication(), ProcessEndPolicy.Trigger.SESSION_TEARDOWN)")
        assertTrue("onCleared: lockSession(stopTor = true) THEN the process end:\n$cleared", lock >= 0 && end > lock)
        assertEquals("nothing after the seam", "}", cleared.substring(end).substringAfter("SESSION_TEARDOWN)").trim())
        val session = functionBody(viewModel, "    private fun lockSession(stopTor: Boolean) {")
        assertTrue(
            "the Tor child is stopped (or handed over) inside lockSession",
            session.contains("if (!TorKeepAliveHolder.parkOnTeardown(tor, connected)) tor.stop()"),
        )
    }

    @Test
    fun theSeamHasExactlyFourCallers() {
        val callers = File(repoRoot(), "androidApp/src").walkTopDown()
            .filter { it.isFile && it.extension == "kt" && !it.path.contains("/test/") && !it.path.contains("/androidTest") }
            .flatMap { f -> Regex("""ProcessEnd\.afterTeardown\(""").findAll(stripComments(f.readText())).map { f.name } }
            .toList().sorted()
        assertEquals(listOf("MainActivity.kt", "RunViewModel.kt", "TorKeepAliveHolder.kt"), callers)
        // MainActivity's is for the two screens that have no ViewModel whose onCleared would
        // ask: the one that closed itself, and the one that drew only the wipe cover.
        val destroyed = functionBody(SourcePins.stripped(main + "MainActivity.kt"), "    override fun onDestroy() {")
        assertTrue(destroyed.contains("if (closedAsSecondScreen || (showsOnlyWipeCover && !isChangingConfigurations)) {"))
        assertTrue(destroyed.contains("ProcessEnd.afterTeardown(application, ProcessEndPolicy.Trigger.SESSION_TEARDOWN)"))
        // The fourth is ProcessEnd's own afterAlarmWork (an unqualified call).
        val alarm = functionBody(processEnd, "fun afterAlarmWork(context: Context, pending: BroadcastReceiver.PendingResult?)")
        assertTrue(alarm.contains("afterTeardown(app, ProcessEndPolicy.Trigger.ALARM_WORK_DONE, pending)"))
        val call = Regex("""(?<![\w.])afterTeardown\(""")
        val outside = processEnd.replace(alarm, "").replace("internal fun afterTeardown(", "")
        assertEquals("ProcessEnd.kt calls the seam only from afterAlarmWork", 0, call.findAll(outside).count())
        val holder = SourcePins.stripped(main + "TorKeepAliveHolder.kt")
        assertTrue(holder.contains("onEndedWithoutReuse = {"))
        // TorKeepAlive.expire reports the end only AFTER the kept Tor's stop.
        val keepAlive = SourcePins.stripped(main + "TorKeepAlive.kt")
        val expire = functionBody(keepAlive, "fun expire()")
        assertTrue(expire.indexOf("stopTor(tor)") in 0 until expire.indexOf("onEndedWithoutReuse()"))
        // The holder's stopTor is the BLOCKING TorManager.stop() (waits for the child).
        assertTrue(holder.substringAfter("stopTor = { tor ->").substringBefore("}").contains("tor.stop()"))
    }

    @Test
    fun neverOnAConfigurationChange() {
        val activity = SourcePins.stripped(SourcePins.MAIN_ACTIVITY)
        val onStop = functionBody(activity, "override fun onStop()")
        val guard = onStop.indexOf("if (!isChangingConfigurations) {")
        assertTrue("onStop's teardown stays behind the configuration-change guard", guard >= 0 && onStop.indexOf("finishAndRemoveTask()") > guard)
        // MainActivity touches ProcessEnd in exactly two places, both for the screen that
        // closed itself in a single-session process: the guard in onCreate (never on a
        // configuration change: lastNonConfigurationInstance == null) and that one
        // instance's request in onDestroy.
        assertEquals(2, Regex("""ProcessEnd\.""").findAll(activity).count())
        assertTrue(activity.contains("if (lastNonConfigurationInstance == null && ProcessEnd.refusesNewScreen) {"))
        val destroyed = functionBody(activity, "    override fun onDestroy() {")
        assertTrue(
            destroyed.indexOf("if (closedAsSecondScreen || (showsOnlyWipeCover && !isChangingConfigurations)) {") in
                0 until destroyed.indexOf("ProcessEnd.afterTeardown("),
        )
        assertEquals(1, Regex("""closedAsSecondScreen = true""").findAll(activity).count())
        // The cover-only screen is marked where the cover is drawn, and nowhere else.
        val cover = functionBody(activity, "    private fun renderProcessWipeCoverIfArmed(): Boolean {")
        assertTrue(cover.indexOf("if (ProcessWipeCover.armed) {") in 0 until cover.indexOf("showsOnlyWipeCover = true"))
        assertEquals(1, Regex("""showsOnlyWipeCover = true""").findAll(activity).count())
    }

    @Test
    fun theActivityCounter_isInstalledByTheApplication() {
        val app = SourcePins.stripped(main + "RunApplication.kt")
        assertTrue(app.contains("ProcessEnd.install(this)"))
        val install = functionBody(processEnd, "fun install(app: Application)")
        assertTrue(install.contains("liveActivities.incrementAndGet()") && install.contains("liveActivities.decrementAndGet()"))
    }

    @Test
    fun theTorChildLedger_isFedAtTheSpawnAndAroundEveryAttempt() {
        val tor = stripComments(File(repoRoot(), "shared/src/androidMain/kotlin/com/vg/run/TorManager.kt").readText())
        val spawn = functionBody(tor, "private fun spawnTorChild(")
        assertTrue(spawn.indexOf("TorChildLedger.spawned(process)") in 0 until spawn.indexOf("torProcess = process"))
        val attempt = functionBody(tor, "private suspend fun startAttempt(): Int")
        assertTrue(attempt.contains("TorChildLedger.attemptBegan()"))
        assertTrue(attempt.contains("finally {\n            TorChildLedger.attemptEnded()"))
    }

    // ------------------------------------------------ the device-key census (2026-12-10)

    /**
     * EVERY place app code makes a CryptoProvider (the only way to open the device
     * key: CryptoManager is built by CryptoProvider alone). A new site fails here and
     * must be added with its reason; it must never be reachable from a push wake, the
     * clipboard clear or a library component.
     */
    private val cryptoProviderSites = mapOf(
        // The ViewModel exists only inside a UI session (MainActivity).
        "androidApp/src/main/java/com/vg/run/RunViewModel.kt" to 1,
        // UI session: the Debug mode consent read and the orphaned-credential probe.
        "androidApp/src/main/java/com/vg/run/MainActivity.kt" to 2,
        // The launch check (called from MainActivity only) and the boot evaluation's
        // stamp read (called from the inactivity-alarm receiver only, which ends its
        // process afterwards).
        "androidApp/src/main/java/com/vg/run/InactivityWipe.kt" to 2,
        // onUnregistered's level clear with vault = null: no epoch to advance, so no
        // seal and no open ever runs, and the provider is lazy: the key is not loaded.
        "androidApp/src/main/java/com/vg/run/RunPushService.kt" to 1,
        // destroyLocalPushIdentity, the same vault = null clear (wipe / opt-out paths).
        "androidApp/src/main/java/com/vg/run/UnifiedPushSupport.kt" to 1,
    )

    private fun appSources(): List<File> = listOf(
        "androidApp/src/main", "androidApp/src/google", "androidApp/src/foss",
        "androidApp/src/debug", "androidApp/src/release",
    ).map { File(repoRoot(), it) }.filter { it.isDirectory }
        .flatMap { root -> root.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList() }

    @Test
    fun census_everyDeviceKeySite_isOnTheAllowList_withItsReason() {
        val ctor = Regex("""(?<![\w.])CryptoProvider\s*\(""")
        // Keyed by repository path: both flavours have files with the same name.
        val found = appSources().associate { f -> f.relativeTo(repoRoot()).path to ctor.findAll(stripComments(f.readText())).count() }
            .filterValues { it > 0 }
        assertEquals(cryptoProviderSites, found)
        // Constructors only: WipeRoutine calls CryptoManager's companion ERASE, which opens nothing.
        val manager = Regex("""(?<![\w.])(CryptoManager\s*\(|AndroidKeysetManager\b)""")
        assertEquals(
            "nothing in the app builds the keyset itself",
            emptyList<String>(),
            appSources().filter { manager.containsMatchIn(stripComments(it.readText())) }.map { it.relativeTo(repoRoot()).path },
        )
    }

    @Test
    fun theApplication_neverLoadsTheDeviceKey() {
        val app = SourcePins.stripped(main + "RunApplication.kt")
        for (banned in listOf(
            "CryptoProvider", "DebugMode.", "VaultSelector", "InactivityWipe", "AuthBoundKeyStore", "NotificationLevelStore.",
        )) {
            assertFalse("RunApplication.onCreate runs in every process: no `$banned`", app.contains(banned))
        }
        // The Debug mode consent moved to the start of a UI session, once per process.
        val activity = SourcePins.stripped(SourcePins.MAIN_ACTIVITY)
        val onCreate = functionBody(activity, "override fun onCreate(savedInstanceState: Bundle?)")
        val consent = onCreate.indexOf("DebugMode.applyAtStartup(")
        assertTrue("after the wipe-cover check", consent > onCreate.indexOf("if (renderProcessWipeCoverIfArmed()) return"))
        assertTrue("before the inactivity check", consent in 0 until onCreate.indexOf("InactivityWipe.checkAndWipeIfNeeded(this)"))
        assertTrue(onCreate.contains("if (debugConsentApplied.compareAndSet(false, true)) {"))
    }

    @Test
    fun thePushPathsClear_withoutAVault_soNoSealOrOpenRuns() {
        val clear = Regex("""NotificationLevelStore\.clearLevel\(levelStore, CryptoProvider\(\w+\), vault = null\)""")
        for (file in listOf(main + "RunPushService.kt", main + "UnifiedPushSupport.kt")) {
            val lines = SourcePins.stripped(file).lines().filter { it.contains("CryptoProvider(") }
            assertTrue(file, lines.isNotEmpty() && lines.all { clear.containsMatchIn(it) })
        }
        val level = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/NotificationLevel.kt").readText())
        assertTrue(
            "no vault, no epoch",
            Regex("""val db = this \?: return object : NotifConsentMarker \{\s*override fun epoch\(\): Long\? = null""")
                .containsMatchIn(level),
        )
        assertTrue("no epoch, no seal", functionBody(level, "private fun invalidateSealedProofs(").contains("if (marker.epoch() == null) return"))
        // The two device-key reads of InactivityWipe have one caller each.
        fun callers(name: String) = appSources()
            .filter { Regex("""InactivityWipe\.$name\(""").containsMatchIn(stripComments(it.readText())) }.map { it.name }
        assertEquals(listOf("MainActivity.kt"), callers("checkAndWipeIfNeeded"))
        assertEquals(listOf("InactivityAlarm.kt"), callers("readStampForAlarm"))
    }

    @Test
    fun theReceiversAndServicesOtherThanTheAlarm_openNoKey() {
        for (path in listOf(
            "androidApp/src/google/kotlin/com/vg/run/RunFcmService.kt",
            "androidApp/src/google/kotlin/com/vg/run/VendorPush.kt",
            "androidApp/src/foss/kotlin/com/vg/run/VendorPush.kt",
            main + "SensitiveClipboard.kt",
            main + "TorKeepAliveService.kt",
        )) {
            val src = SourcePins.stripped(path)
            for (banned in listOf("CryptoProvider", "DebugMode.", "VaultSelector", "InactivityWipe.", "provenLevel")) {
                assertFalse("$path must not use `$banned`", src.contains(banned))
            }
        }
        // The manifests declare exactly these receivers and services.
        val declared = listOf("androidApp/src/main/AndroidManifest.xml", "androidApp/src/google/AndroidManifest.xml")
            .flatMap { m ->
                Regex("""<(receiver|service)\s[^>]*?android:name="\.(\w+)"""", RegexOption.DOT_MATCHES_ALL)
                    .findAll(File(repoRoot(), m).readText()).map { it.groupValues[2] }.toList()
            }.sorted()
        assertEquals(
            listOf("ClipboardClearReceiver", "InactivityAlarmReceiver", "RunFcmService", "RunPushService", "TorKeepAliveService"),
            declared,
        )
    }

    // ------------------------------------------------ the alarm receiver ends its process

    @Test
    fun theAlarmReceiver_requestsTheEnd_onEveryPath() {
        val alarm = SourcePins.stripped(main + "InactivityAlarm.kt")
        val onReceive = functionBody(alarm, "override fun onReceive(context: Context, intent: Intent)")
        val head = onReceive.trim().removePrefix("{").trim()
        assertTrue(
            "flag, goAsync, then one try",
            head.startsWith("ProcessEnd.alarmWorkBegan()\n        val pending = goAsync()\n        try {"),
        )
        val fin = onReceive.indexOf("} finally {")
        assertTrue(fin > 0 && onReceive.indexOf("ProcessEnd.afterAlarmWork(context, pending)") > fin)
        for (path in listOf(
            "Intent.ACTION_BOOT_COMPLETED -> InactivityAlarm.onEvaluate(context)",
            "InactivityAlarm.MODE_DEADLINE -> InactivityAlarm.onDeadline(context, intent)",
            "InactivityAlarm.MODE_EVALUATE -> InactivityAlarm.onEvaluate(context)",
        )) assertTrue("`$path` inside the try", onReceive.indexOf(path) in 0 until fin)
        assertFalse("no early return", Regex("""\breturn\b""").containsMatchIn(onReceive))
        assertEquals("goAsync only in the alarm receiver's head", 1, Regex("""goAsync\(""").findAll(alarm).count())
        // Every outcome (evaluate, retry, ignore, re-arm, wipe) is decided inside
        // onDeadline / onEvaluate, both reached only from inside that try.
        val deadline = functionBody(alarm, "internal fun onDeadline(context: Context, intent: Intent)")
        assertTrue(deadline.contains("InactivityWipe.wipeFromAlarm(app)") && deadline.contains("schedule(app, decision.arm)"))
        assertTrue(deadline.contains("InactivityAlarmPolicy.Decision.Ignore ->"))
        assertTrue(functionBody(alarm, "internal fun onEvaluate(context: Context)").contains("scheduleEvaluateRetry(app)"))
        // The broadcast's finish may be deferred behind QueuedWork: the alarm trigger (and
        // every trigger while the alarm broadcast is open) waits for the system to stop
        // reporting a running receiver.
        val policy = SourcePins.stripped(main + "ProcessEndPolicy.kt")
        assertTrue(policy.contains("(i.receiverRunning && receiverCounts(i)) -> Verdict.WAIT"))
        assertTrue(policy.contains("if (i.trigger == Trigger.ALARM_WORK_DONE) !i.waitedOut else i.alarmBroadcastOpen"))
        assertEquals(1, Regex("""\.receiverRunning\b""").findAll(policy).count())
    }

    @Test
    fun theAlarmRequest_neverGivesUp_andAnotherComponentPostponesItOnlyUntilTheDeadline() {
        // Phone (Pixel, 2026-12-10): a push wake after a force-stop delivered BOOT_COMPLETED
        // into the push process; the receiver read the stamp (device key) and the end landed
        // 19 s later, when the push's 20 s binding went. One more push and the old 20 s
        // give-up would have left the key in a cached process.
        val wait = functionBody(processEnd, "private fun decideInTurn(trigger: ProcessEndPolicy.Trigger, deadline: Long)")
        assertTrue(wait.contains("val givesUp = ProcessEndPolicy.givesUpAtDeadline(trigger)"))
        assertTrue(
            "the wait ends on a verdict; on the deadline only for a request that gives up",
            wait.contains("if (ProcessEndPolicy.decide(i) != ProcessEndPolicy.Verdict.WAIT || (givesUp && i.waitedOut)) break"),
        )
        assertTrue(wait.contains("Thread.sleep(ProcessEndPolicy.pollMs(i.waitedOut))"))
        assertTrue(processEnd.contains("waitedOut = SystemClock.elapsedRealtime() >= deadline,"))
        // The held broadcast itself stays bounded by the deadline.
        val run = functionBody(processEnd, "private fun awaitThenDecide(")
        assertTrue(run.contains("ProcessEndPolicy.Verdict.WAIT && SystemClock.elapsedRealtime() < deadline"))
    }

    @Test
    fun theAlarmBroadcast_isHeldOpenWhileBoundedWorkRuns_thenFinished_onEveryPath() {
        val run = functionBody(processEnd, "private fun awaitThenDecide(")
        val hold = run.indexOf("inputs(trigger, deadline).copy(receiverRunning = false)")
        val finish = run.indexOf("val finishedAt = held.finishOnce()", hold)
        val decideAt = run.indexOf("decideInTurn(trigger, decideBy)")
        assertTrue("hold, finish, then decide:\n$run", hold in 0 until finish && finish < decideAt)
        val fin = run.indexOf("} finally {")
        assertTrue("finished and the flag cleared on every path", fin > decideAt &&
            run.indexOf("held.finishOnce()", fin) > fin &&
            run.indexOf("alarmBroadcast.set(false)", fin) > fin)
        // EXACTLY ONE finish per held broadcast: a second one, deferred behind QueuedWork,
        // throws on the queued-work thread and crashes the app (seen on a phone at launch).
        // Both paths go through the compare-and-set guard; the raw finish appears once here.
        val guard = processEnd.substringAfter("private class HeldBroadcast(").substringBefore("\n    }\n")
        assertTrue(Regex("""@Synchronized\s+fun finishOnce\(\): Long \{\s+if \(finishedAt < 0\) \{\s+finishedAt = SystemClock\.elapsedRealtime\(\)\s+finishQuietly\(pending\)\s+\}\s+return finishedAt""").containsMatchIn(guard))
        assertEquals(1, Regex("""finishQuietly\(""").findAll(guard).count())
        assertEquals("the raw finish only inside the once-guard:\n$run", 0, Regex("""finishQuietly\(""").findAll(run).count())
        // The broadcast is never open past the bound, even with the worker busy with an
        // earlier request; and the wait for ANOTHER component counts from the finish (the
        // hold may have used the whole bound, and the finish can defer behind QueuedWork).
        val seamBody = functionBody(processEnd, "internal fun afterTeardown(")
        assertTrue(seamBody.contains("if (pending != null) main.postDelayed({ held.finishOnce() }, ProcessEndPolicy.WAIT_MAX_MS)"))
        assertTrue(
            "from the one finish, whoever made it (this thread or the timer)",
            run.contains("val finishedAt = held.finishOnce()"),
        )
        val renewed = run.indexOf("decideBy = finishedAt + ProcessEndPolicy.WAIT_MAX_MS")
        assertTrue("counted from the finish:\n$run", renewed > finish && renewed < run.indexOf("decideInTurn(trigger, decideBy)"))
        val seam = functionBody(processEnd, "internal fun afterTeardown(")
        assertTrue("no worker: finished anyway", seam.substringAfter("catch (_: Throwable) {").contains("held.finishOnce()"))
        val after = functionBody(processEnd, "fun afterAlarmWork(context: Context, pending: BroadcastReceiver.PendingResult?)")
        assertTrue("no Application: finished anyway", after.contains("finishQuietly(pending)"))
        assertTrue(processEnd.contains("alarmBroadcastOpen = alarmBroadcast.get()"))
        assertTrue(functionBody(processEnd, "fun alarmWorkBegan()").contains("alarmBroadcast.set(true)"))
    }

    // ------------------------------------------------ the push in-flight guard

    @Test
    fun everyPushCallback_isWhollyInsidePushCallback_andNothingElseIsWrapped() {
        val push = SourcePins.stripped(main + "RunPushService.kt")
        for (sig in listOf(
            "override fun onNewEndpoint(endpoint: PushEndpoint, instance: String)",
            "override fun onMessage(message: PushMessage, instance: String)",
            "override fun onUnregistered(instance: String)",
            "override fun onRegistrationFailed(reason: FailedReason, instance: String)",
            "override fun onTempUnavailable(instance: String)",
        )) {
            val body = functionBody(push, sig).trim().removePrefix("{").removeSuffix("}").trim()
            assertTrue("$sig: whole body inside pushCallback", body.startsWith("ProcessEnd.pushCallback {") && body.endsWith("}"))
        }
        val fcm = SourcePins.stripped(SourcePins.RUN_FCM_SERVICE)
        val handle = functionBody(fcm, "override fun handleIntent(intent: Intent)").trim().removePrefix("{").removeSuffix("}").trim()
        assertTrue(handle.startsWith("ProcessEnd.pushCallback {") && handle.contains("super.handleIntent(intent)"))
        val wrapped = appSources()
            .filter { it.name != "ProcessEnd.kt" && stripComments(it.readText()).contains("ProcessEnd.pushCallback") }
            .map { it.name }.sorted()
        assertEquals(listOf("RunFcmService.kt", "RunPushService.kt"), wrapped)
        assertFalse("a counter, no end request", functionBody(processEnd, "internal fun pushCallbackEnded()").contains("afterTeardown"))
        val wrap = functionBody(processEnd, "internal inline fun <T> pushCallback(block: () -> T): T")
        assertTrue(wrap.indexOf("pushCallbackBegan()") in 0 until wrap.indexOf("return block()"))
        assertTrue(wrap.indexOf("} finally {") in 0 until wrap.indexOf("pushCallbackEnded()"))
    }

    // ------------------------------------------------ one session per process

    /**
     * The flag is set on the main thread BEFORE a credential check starts, in each of
     * the three screens that check one before a vault is open: nothing of a session can
     * be in this process's memory while the flag is still false, whether or not the
     * screen lives to see the check's answer.
     */
    @Test
    fun aCredentialCheck_isNotedBeforeItStarts_inEveryPreUnlockSink() {
        val sinks = mapOf(
            "PinEntryScreen.kt" to "viewModel.vaultSelector.unlock(credential)",
            "PinSetupScreen.kt" to "viewModel.vaultSelector.setRealCredential(credential, level.usesPassphrase, baseLevel)",
            "RecoveryEntryScreen.kt" to "viewModel.vaultSelector.recoverWithCode(submittedCode, submittedCredential)",
        )
        for ((file, check) in sinks) {
            val src = SourcePins.stripped(main + file)
            val note = src.indexOf("ProcessEnd.noteCredentialCheck()")
            assertEquals("$file: noted once", 1, src.split("ProcessEnd.noteCredentialCheck()").size - 1)
            assertTrue("$file: before the check", note in 0 until src.indexOf(check))
            // Nothing suspends between the start of that path and the note.
            val pathStart = listOf("LaunchedEffect(pendingCredential) {", "suspend fun provisionAndFinish(credential: String) {", "scope.launch {")
                .map { src.lastIndexOf(it, note) }.max()
            assertTrue("$file: the path's start is found", pathStart >= 0)
            assertFalse("$file: nothing suspends before the note", src.substring(pathStart, note).contains("withContext("))
        }
        // No other file checks a credential against a vault that is not open yet.
        val opens = Regex("""vaultSelector\.(unlock|recoverWithCode|setRealCredential)\(""")
        assertEquals(sinks.keys, appSources().filter { opens.containsMatchIn(it.readText()) }.map { it.name }.toSet())
        assertFalse("the flag is never cleared", processEnd.contains("credentialChecked = false\n    }"))
        val inputs = functionBody(processEnd, "private fun inputs(trigger: ProcessEndPolicy.Trigger, deadline: Long): ProcessEndPolicy.Inputs")
        assertTrue(inputs.contains("credentialChecked = credentialChecked,"))
        // The one exception is a Tor kept for a return; no tier is read at the refusal.
        assertTrue(processEnd.contains("get() = credentialChecked && !endOutOfReach && !underInstrumentation && !TorKeepAliveHolder.isKeeping"))
        // An app whose process cannot end must not close on every open: the refusal stops
        // once an end has proved out of reach, decided where the verdict is acted on.
        val final = functionBody(processEnd, "private fun endIfStillAllowed(")
        assertTrue(final.contains("if (ProcessEndPolicy.endOutOfReach(i, trigger, verdict)) endOutOfReach = true"))
        assertEquals(1, Regex("endOutOfReach = true").findAll(processEnd).count())
        // That admission is for the return that needs it, not for the life of the process:
        // the next credential check takes it back, so the session it opens ends its process
        // like any other. Nothing else clears it.
        val note = functionBody(processEnd, "fun noteCredentialCheck()")
        assertTrue(note.indexOf("credentialChecked = true") in 0 until note.indexOf("endOutOfReach = false"))
        assertEquals(2, Regex("endOutOfReach = false").findAll(processEnd).count())
    }

    @Test
    fun aNewScreenWhereACredentialWasChecked_closesBeforeItShowsAnything() {
        val activity = SourcePins.stripped(main + "MainActivity.kt")
        val created = functionBody(activity, "    override fun onCreate(savedInstanceState: Bundle?) {")
        val guard = created.indexOf("if (lastNonConfigurationInstance == null && ProcessEnd.refusesNewScreen) {")
        assertTrue("the guard is there, and a configuration change is not a new screen", guard >= 0)
        assertTrue("first thing after super.onCreate", created.indexOf("super.onCreate(savedInstanceState)") in 0 until guard)
        for (later in listOf("setContent {", "assertKdfBuildIntegrity(", "viewModel")) {
            val at = created.indexOf(later)
            assertTrue("$later comes after the guard", at < 0 || at > guard)
        }
        val body = created.substring(guard).substringBefore("\n        }")
        assertTrue(
            "an erase still owed is retried here: this screen never reaches onResume, where that retry lives",
            body.indexOf("if (WipeEraseLatch.unresolved) WipeRoutine.retryPendingErase(applicationContext) {}") in 0 until body.indexOf("finishAndRemoveTask()"),
        )
        assertTrue(body.contains("closedAsSecondScreen = true"))
        assertTrue(body.contains("finishAndRemoveTask()"))
        assertTrue(body.trimEnd().endsWith("return"))
    }
}
