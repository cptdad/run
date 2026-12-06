package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.math.abs

/** The Lucia crown's candle flames: their arithmetic, and that painter, Android and iOS agree on where the wicks are. */
class LuciaCandlesTest {
    private fun repoRoot(): File {
        var dir: File? = File("").absoluteFile
        while (dir != null && !File(dir, "settings.gradle.kts").exists()) dir = dir.parentFile
        return dir ?: error("repository root not found")
    }

    private fun numbers(text: String): List<Float> = Regex("""\d+(?:\.\d+)?""").findAll(text).map { it.value.toFloat() }.toList()

    @Test
    fun `painter, Android and iOS put the seven flames at the same places`() {
        val painter = File(repoRoot(), "scripts/art/lucia-layer.py").readText()
        val literal = Regex("""(?s)WICKS_FOR_THE_APPS = \((.*?)\)\n""").find(painter)?.groupValues?.get(1)
            ?: error("WICKS_FOR_THE_APPS not found in the painter")
        val android = LuciaCandles.WICKS.toList()
        assertEquals(21, android.size)
        assertEquals("painter", android, numbers(literal))
        val swift = File(repoRoot(), "iosApp/iosApp/RunestoneEffects.swift").readText().substringAfter("enum LuciaCandles")
        val swiftWicks = Regex("""(?s)static let wicks: \[Double] = \[(.*?)]""").find(swift)?.groupValues?.get(1)
            ?: error("LuciaCandles.wicks not found in the Swift file")
        assertEquals("iOS", android, numbers(swiftWicks))
        fun swiftNumber(name: String): Float =
            (Regex("""static let $name: Double = ([0-9.]+)""").find(swift) ?: error("LuciaCandles.$name not found in the Swift file"))
                .groupValues[1].toFloat()
        assertEquals(LuciaCandles.HEIGHT, swiftNumber("height"), 0f)
        assertEquals(LuciaCandles.WIDTH, swiftNumber("width"), 0f)
        assertEquals(LuciaCandles.LIGHT, swiftNumber("light"), 0f)
        assertEquals(LuciaCandles.APART.toFloat(), swiftNumber("apart"), 0f)
    }

    @Test
    fun `every flame flutters within its limits, on its own beat`() {
        val frame = 1.0 / 30
        var t = 0.0
        while (t < 60.0) {
            val stretch = LuciaCandles.stretch(t)
            assertTrue("stretch $stretch at $t s", stretch in 0.8f..1.2f)
            assertTrue("stretch jumps at $t s", abs(LuciaCandles.stretch(t + frame) - stretch) < 0.08f)
            t += frame
        }
        // no two candles read the same moment
        val times = (0 until LuciaCandles.WICKS.size / 3).map { LuciaCandles.time(10.0, it) }
        assertEquals(times.size, times.toSet().size)
        assertEquals(10.0, LuciaCandles.time(10.0, 0), 0.0)
    }

    @Test
    fun `the crown is inside the picture on the narrowest phones and above the stone`() {
        // 9:22 is narrower than any phone in use; every flame with its light must be on screen
        val w = 900f
        val h = 2200f
        val s = RunestonePicture.scale(w, h)
        val wicks = LuciaCandles.WICKS
        for (i in 0 until wicks.size / 3) {
            val x = RunestonePicture.x(wicks[3 * i], w, h)
            val y = RunestonePicture.y(wicks[3 * i + 1], w, h)
            assertTrue(x - LuciaCandles.LIGHT * s > 0f && x + LuciaCandles.LIGHT * s < w)
            assertTrue(y - (LuciaCandles.HEIGHT * 1.2f + LuciaCandles.LIGHT) * s > 0f)
            assertTrue("a size between 0.5 and 1", wicks[3 * i + 2] in 0.5f..1f)
        }
    }
}
