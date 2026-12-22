package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class LockMemorySweepTest {
    @Test
    fun `a lock asks for one collection per planned moment, each after its wait`() {
        val events = CopyOnWriteArrayList<String>()
        val done = CountDownLatch(LockMemorySweep.SWEEP_AT_MS.size)
        LockMemorySweep.afterLock(sleep = { events += "wait $it" }, collect = { events += "collect"; done.countDown() })
        assertTrue(done.await(5, TimeUnit.SECONDS))
        assertEquals(listOf("wait 1000", "collect", "wait 4000", "collect"), events.toList())
    }

    @Test
    fun `the lock returns at once, the collections run on another thread`() {
        val release = CountDownLatch(1)
        val collected = CountDownLatch(1)
        val caller = Thread.currentThread()
        var collector: Thread? = null
        // A bounded wait: were afterLock ever to run on the caller, this test fails, it does not hang.
        LockMemorySweep.afterLock(sleep = { release.await(5, TimeUnit.SECONDS) },
            collect = { collector = Thread.currentThread(); collected.countDown() })
        assertEquals("afterLock came back before anything was collected", 1L, collected.count)
        release.countDown()
        assertTrue(collected.await(5, TimeUnit.SECONDS))
        assertTrue("the collections must not run on the locking thread", collector != null && collector !== caller)
    }

    @Test
    fun `a newer lock replaces an older plan`() {
        val first = CountDownLatch(1)
        val oldCollected = CopyOnWriteArrayList<String>()
        val newDone = CountDownLatch(LockMemorySweep.SWEEP_AT_MS.size)
        val old = LockMemorySweep.afterLock(sleep = { first.await(5, TimeUnit.SECONDS) }, collect = { oldCollected += "old" })
        LockMemorySweep.afterLock(sleep = { }, collect = { newDone.countDown() })
        assertTrue(newDone.await(5, TimeUnit.SECONDS))
        first.countDown()
        old.join(5_000)
        assertTrue("the replaced worker has ended", !old.isAlive)
        assertEquals(emptyList<String>(), oldCollected.toList())
    }

    @Test
    fun `a vault open replaces the lock's plan and keeps collecting until the next lock`() {
        val gate = CountDownLatch(1)
        val lockCollected = CopyOnWriteArrayList<String>()
        val waited = CountDownLatch(1)
        val old = LockMemorySweep.afterLock(sleep = { waited.countDown(); gate.await(5, TimeUnit.SECONDS) }, collect = { lockCollected += "x" })
        assertTrue(waited.await(5, TimeUnit.SECONDS))
        // The open vault's plan: its two collections, then one per interval for as long as the vault is open.
        val waits = CopyOnWriteArrayList<Long>()
        val collected = AtomicInteger()
        val fifth = CountDownLatch(1)
        val hold = CountDownLatch(1)
        val open = LockMemorySweep.afterUnlock(
            sleep = { waits += it; if (waits.size > 5) hold.await(5, TimeUnit.SECONDS) },
            collect = { if (collected.incrementAndGet() == 5) fifth.countDown() })
        assertTrue("it keeps collecting past the two planned moments", fifth.await(5, TimeUnit.SECONDS))
        assertEquals(listOf(1_000L, 4_000L, 15_000L, 15_000L, 15_000L), waits.toList().take(5))
        gate.countDown()
        old.join(5_000)
        assertTrue("the replaced worker has ended", !old.isAlive)
        assertEquals("the lock's remaining collections do not run", emptyList<String>(), lockCollected.toList())
        // The next lock ends the repeating collections: two for the lock, then nothing more.
        val lockDone = CountDownLatch(LockMemorySweep.SWEEP_AT_MS.size)
        val locked = LockMemorySweep.afterLock(sleep = { }, collect = { lockDone.countDown() })
        hold.countDown()
        open.join(5_000)
        assertTrue("the open vault's worker ends with the lock", !open.isAlive)
        assertEquals(5, collected.get())
        assertTrue(lockDone.await(5, TimeUnit.SECONDS))
        locked.join(5_000)
        assertTrue("a locked process is left alone after its two collections", !locked.isAlive)
        val src = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunViewModel.kt")
        val opened = src.substringAfter("fun onVaultOpened(openedVault: VaultDatabase) {")
        assertTrue("onVaultOpened must start with the unlock's plan", opened.trimStart().startsWith("LockMemorySweep.afterUnlock()"))
    }

    @Test
    fun `screen exits in quick succession do not put off the open vault's repeating collection`() {
        val waits = CopyOnWriteArrayList<Long>()
        val collected = AtomicInteger()
        val fourth = CountDownLatch(1)
        val step = java.util.concurrent.Semaphore(0)
        val open = LockMemorySweep.afterUnlock(
            sleep = { waits += it; step.tryAcquire(5, TimeUnit.SECONDS) },
            collect = { if (collected.incrementAndGet() == 4) fourth.countDown() })
        // Between every step of the open vault's plan a screen exit replaces the previous screen exit,
        // each before its own first collection: none of them ever collects.
        val exits = ArrayList<Thread>()
        val exitCollected = AtomicInteger()
        val park = CountDownLatch(1)
        repeat(4) {
            exits += LockMemorySweep.afterConversationLeft(sleep = { park.await(5, TimeUnit.SECONDS) }, collect = { exitCollected.incrementAndGet() })
            exits += LockMemorySweep.afterCredentialReleased(sleep = { park.await(5, TimeUnit.SECONDS) }, collect = { exitCollected.incrementAndGet() })
            step.release()
        }
        assertTrue("the repeating collection ran all the same", fourth.await(5, TimeUnit.SECONDS))
        assertEquals(listOf(1_000L, 4_000L, 15_000L, 15_000L), waits.toList().take(4))
        LockMemorySweep.afterLock(sleep = { }, collect = { }).join(5_000)
        step.release(4); park.countDown()
        open.join(5_000); exits.forEach { it.join(5_000) }
        assertTrue(!open.isAlive && exits.none { it.isAlive })
        // Only the LAST screen exit was still current when the gate opened: it alone collects.
        assertEquals(LockMemorySweep.SWEEP_AT_MS.size, exitCollected.get())
    }

    @Test
    fun `a wipe ends the repeating collection at once and asks for its collections after the teardown`() {
        val wipe = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunViewModel.kt")
            .substringAfter("fun performEmergencyWipe(deniable: Boolean = true) {").substringBefore("\n    }\n")
        val call = "LockMemorySweep.afterLock()"
        assertEquals("once at entry, once after the teardown", 2, Regex(Regex.escape(call)).findAll(wipe).count())
        // Both as plain statements of the function itself: inside a branch a successful wipe would skip one.
        assertEquals(2, wipe.lines().count { it.trimEnd() == "        $call" })
        assertTrue("first: before anything is erased", wipe.indexOf(call) < wipe.indexOf("ProcessWipeCover.arm()"))
        val last = wipe.lastIndexOf(call)
        for (released in listOf("WipeRoutine.wipePersistentState(app)", "messageManager?.scrubInMemory()", "clearInMemoryIdentifierMaps()", "torManager = null", "MessageManager.endProcessReceiveSession()")) {
            assertTrue("second: after the last $released", wipe.lastIndexOf(released) in 0 until last)
        }
    }

    @Test
    fun `both lock paths ask for the sweep`() {
        val src = File("src/main/java/com/vg/run/RunViewModel.kt").readText()
        val body = src.substringAfter("private fun lockSession(stopTor: Boolean) {").substringBefore("\n    }\n")
        assertTrue("lockSession must ask for the collections", body.contains("\n        LockMemorySweep.afterLock()\n"))
        assertTrue("after the receive state's last end, which releases references too",
            body.lastIndexOf("MessageManager.endProcessReceiveSession()") in 0 until body.indexOf("\n        LockMemorySweep.afterLock()\n"))
        assertEquals("lockSession's two callers (re-check lock, teardown)", 2, Regex("""^\s+lockSession\(stopTor = (true|false)\)""", RegexOption.MULTILINE).findAll(src).count())
    }

    @Test
    fun `every screen where a credential is typed asks for the collections when it leaves`() {
        val dir = File("src/main/java/com/vg/run")
        // name of the file to the composable that OWNS the typed credential state
        val owners = mapOf(
            "PinEntryScreen" to "fun PinEntryScreen(", "PinSetupScreen" to "fun PinSetupScreen(",
            "ChangePinScreen" to "fun ChangeCredentialScreen(", "RecoveryEntryScreen" to "fun RecoveryEntryScreen(",
            "MoveToNewDeviceScreen" to "private fun MoveCredentialPage(",
            "ProtectionLevelSettingsScreen" to "fun ProtectionLevelSettingsScreen(",
        )
        // Comments stripped throughout: a commented-out call must fail these.
        val src = { name: String -> SourcePins.stripped("androidApp/src/main/java/com/vg/run/$name.kt") }
        for ((name, owner) in owners.toList() + ("MoveToNewDeviceScreen" to "private fun MoveReadyPage(")) {
            val text = src(name)
            assertTrue("$name.kt: $owner not found", text.contains("\n$owner"))
            val body = text.substringAfter("\n$owner").substringBefore("\n}\n")
            val call = if (name == "ProtectionLevelSettingsScreen") "SweepWhenCredentialScreenLeaves(held = { secretHeld.get() })" else "SweepWhenCredentialScreenLeaves()"
            // at the screen body's own indentation: inside a conditional it would not run on every exit
            assertTrue("$owner must call $call", body.lines().any { it.trimEnd() == "    $call" })
        }
        val hook = src("LockMemorySweep").substringAfter("internal fun SweepWhenCredentialScreenLeaves(")
        assertTrue(hook.contains("onDispose { if (held()) LockMemorySweep.afterCredentialReleased() }"))
        // The level screen only sweeps when it held a secret, and says so when the credential arrives.
        assertTrue(src("ProtectionLevelSettingsScreen").contains("onCredentialSet = { cred -> secretHeld.set(true); stashedCredential = cred }"))
        // The move check can outlive its page: its job asks again when it ends.
        val moveJob = src("MoveToNewDeviceScreen").substringAfter("viewModel.verifyMoveExportAuth(credential)").substringBefore("LaunchedEffect(enteredPin)")
        assertTrue(Regex("\\}\\.invokeOnCompletion \\{\\s*LockMemorySweep\\.afterCredentialReleased\\(\\)").containsMatchIn(moveJob))
        // The protection-level job keeps the new credential past its screen: it asks again when it ends.
        val level = src("ProtectionLevelSettingsScreen")
        val job = level.substringAfter("vs.enableDbKeyAuthBindingWithRecovery(credential)").substringBefore("onCancel = {")
        assertTrue(Regex("\\}\\.invokeOnCompletion \\{\\s*LockMemorySweep\\.afterCredentialReleased\\(\\)").containsMatchIn(job))
    }

    @Test
    fun `a conversation that leaves the screen asks for the collections, vault open or not`() {
        val dir = File("src/main/java/com/vg/run")
        for ((name, owner) in mapOf("ConversationScreen" to "fun ConversationScreen(", "GroupConversationScreen" to "fun GroupConversationScreen(")) {
            val text = SourcePins.stripped("androidApp/src/main/java/com/vg/run/$name.kt")
            assertTrue("$name.kt: $owner not found", text.contains("\n$owner"))
            val body = text.substringAfter("\n$owner").substringBefore("\n}\n")
            assertTrue("$owner must call SweepWhenConversationLeaves()", Regex("(?m)^    SweepWhenConversationLeaves\\(\\)").containsMatchIn(body))
            // The messages must live in the screen's own state, or leaving it frees nothing.
            assertTrue("$owner must keep its messages in remember state", body.contains("val messages = remember { mutableStateListOf<"))
        }
        val hook = SourcePins.stripped("androidApp/src/main/java/com/vg/run/LockMemorySweep.kt").substringAfter("internal fun SweepWhenConversationLeaves() {")
        assertTrue(hook.contains("onDispose { LockMemorySweep.afterConversationLeft() }"))
    }
}
