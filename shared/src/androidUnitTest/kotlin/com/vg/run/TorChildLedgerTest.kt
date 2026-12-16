package com.vg.run

import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.InputStream
import java.io.OutputStream

/**
 * TorChildLedger (TorProcess.kt): the process end may only proceed when no start
 * attempt is running and every spawned Tor child has exited.
 */
class TorChildLedgerTest {

    private class FakeProcess(var alive: Boolean) : Process() {
        override fun getOutputStream(): OutputStream = OutputStream.nullOutputStream()
        override fun getInputStream(): InputStream = InputStream.nullInputStream()
        override fun getErrorStream(): InputStream = InputStream.nullInputStream()
        override fun waitFor(): Int = 0
        override fun exitValue(): Int = if (alive) throw IllegalThreadStateException() else 0
        override fun destroy() { alive = false }
        override fun isAlive(): Boolean = alive
    }

    @Before fun reset() = TorChildLedger.resetForTest()
    @After fun resetAfter() = TorChildLedger.resetForTest()

    @Test
    fun nothingSpawned_noneAlive() {
        assertTrue(TorChildLedger.noneAlive())
    }

    @Test
    fun anAttemptInFlight_countsAsAMaybeChild_evenBeforeAProcessExists() {
        TorChildLedger.attemptBegan()
        assertFalse("the spawn window: no Process published yet", TorChildLedger.noneAlive())
        TorChildLedger.attemptEnded()
        assertTrue(TorChildLedger.noneAlive())
    }

    @Test
    fun aLiveChild_blocks_untilItHasExited() {
        val p = FakeProcess(alive = true)
        TorChildLedger.attemptBegan()
        TorChildLedger.spawned(p)
        TorChildLedger.attemptEnded()
        assertFalse("a running Tor child", TorChildLedger.noneAlive())
        p.destroy()
        assertTrue(TorChildLedger.noneAlive())
    }

    @Test
    fun everyChildCounts_notOnlyTheLatest() {
        val first = FakeProcess(alive = true)
        val second = FakeProcess(alive = true)
        TorChildLedger.spawned(first)
        TorChildLedger.spawned(second)
        second.destroy()
        assertFalse("an older child still running blocks the end", TorChildLedger.noneAlive())
        first.destroy()
        assertTrue(TorChildLedger.noneAlive())
    }
}
