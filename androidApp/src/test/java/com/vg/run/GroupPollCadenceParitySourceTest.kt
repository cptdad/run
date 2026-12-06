package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * An open GROUP conversation fetches on the same randomised cadence on both platforms:
 * 3-8 s between cycles (owner 2026-12-06; Android used to wait 4-18 s while iOS waited
 * 3-8 s, so the same chat felt slower on Android). SOURCE-LEVEL, comments stripped: the
 * two screens are separate code, so nothing else holds the two numbers together.
 */
class GroupPollCadenceParitySourceTest {

    private val android = SourcePins.stripped("androidApp/src/main/java/com/vg/run/GroupConversationScreen.kt")
    private val ios = SourcePins.stripped("iosApp/iosApp/GroupViews.swift")

    private fun androidMs(name: String): Long {
        val m = Regex("""private const val $name = ([0-9_]+)L""").find(android)
        assertTrue("$name is declared in GroupConversationScreen.kt", m != null)
        return m!!.groupValues[1].replace("_", "").toLong()
    }

    @Test
    fun theGroupConversationPollWindow_isTheSameOnBothPlatforms() {
        val min = androidMs("POLL_MIN_MS")
        val max = androidMs("POLL_MAX_MS")
        assertTrue(
            "Android waits a random time in [POLL_MIN_MS, POLL_MAX_MS)",
            android.contains("delay(POLL_MIN_MS + secureRandomInt((POLL_MAX_MS - POLL_MIN_MS).toInt()).toLong())"),
        )
        val m = Regex("""Task\.sleep\(nanoseconds: UInt64\(Double\.random\(in: ([0-9.]+)\.\.\.([0-9.]+)\) \* 1_000_000_000\)\)""").find(ios)
        assertTrue("the iOS group poll sleeps a random number of seconds", m != null)
        assertEquals("lower bound, ms", (m!!.groupValues[1].toDouble() * 1000).toLong(), min)
        assertEquals("upper bound, ms", (m.groupValues[2].toDouble() * 1000).toLong(), max)
        assertEquals(3_000L, min)
        assertEquals(8_000L, max)
    }
}
