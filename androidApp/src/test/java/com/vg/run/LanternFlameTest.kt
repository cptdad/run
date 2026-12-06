package com.vg.run

import java.io.File
import kotlin.math.abs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The lantern light's arithmetic, and that painter, Android and iOS agree on where the candle is. */
class LanternFlameTest {
    @Test
    fun `the light flickers within its limits and moves a little per frame`() {
        val frame = 1.0 / 30
        var t = 0.0
        var leans = 0f
        while (t < 120.0) {
            val lean = LanternFlame.lean(t)
            val flicker = LanternFlame.flicker(t)
            val glow = LanternFlame.glow(t)
            assertTrue("lean $lean at $t s", lean in -1f..1f)
            assertTrue("flicker $flicker at $t s", flicker in 0f..1f)
            assertTrue("glow $glow at $t s", glow in 0.68f..1f)
            assertTrue("lean jumps at $t s", abs(LanternFlame.lean(t + frame) - lean) < 0.25f)
            assertTrue("flicker jumps at $t s", abs(LanternFlame.flicker(t + frame) - flicker) < 0.16f)
            assertTrue("glow jumps at $t s", abs(LanternFlame.glow(t + frame) - glow) < 0.05f)
            leans = maxOf(leans, abs(lean))
            t += frame
        }
        assertTrue("the flame hardly leans ($leans)", leans > 0.7f)
    }

    @Test
    fun `a picture point is found on a screen that crops the picture round its middle`() {
        // an area with the picture's own shape: nothing is cropped
        assertEquals(2f, RunestonePicture.scale(1248f, 2508f), 0f)
        assertEquals(300f, RunestonePicture.x(150f, 1248f, 2508f), 0.001f)
        assertEquals(2274f, RunestonePicture.y(1137f, 1248f, 2508f), 0.001f)
        // a taller phone: the picture fills the height, its sides are cropped evenly
        val s = RunestonePicture.scale(1080f, 2400f)
        assertEquals(2400f / 1254f, s, 0.0001f)
        assertEquals(540f, RunestonePicture.x(312f, 1080f, 2400f), 0.001f)
        assertEquals(0f, RunestonePicture.y(0f, 1080f, 2400f), 0.001f)
        assertEquals(540f + (150f - 312f) * s, RunestonePicture.x(150f, 1080f, 2400f), 0.001f)
        // a wider area: the picture fills the width, top and bottom are cropped evenly
        assertEquals(2f, RunestonePicture.scale(1248f, 2000f), 0f)
        assertEquals(1000f, RunestonePicture.y(627f, 1248f, 2000f), 0.001f)
    }

    @Test
    fun `the lantern is inside the picture on the narrowest phones`() {
        // 9:22 is narrower than any phone in use; the whole lantern (71 picture pixels to each side) must show
        val w = 900f
        val h = 2200f
        val s = RunestonePicture.scale(w, h)
        assertTrue(RunestonePicture.x(LanternFlame.X, w, h) - 71f * s > 0f)
        assertTrue(RunestonePicture.y(LanternFlame.Y, w, h) < h)
    }

    @Test
    fun `painter, Android and iOS put the flame at the same place`() {
        val painter = File(repoRoot(), "scripts/art/winter-theme.py").readText()
        val m = Regex("""FLAME_X, FLAME_Y = (\d+), (\d+)""").find(painter) ?: error("FLAME_X, FLAME_Y not found in the painter")
        assertEquals(LanternFlame.X, m.groupValues[1].toFloat(), 0f)
        assertEquals(LanternFlame.Y, m.groupValues[2].toFloat(), 0f)
        val swift = File(repoRoot(), "iosApp/iosApp/RunestoneEffects.swift").readText().substringAfter("enum LanternFlame")
        fun swiftNumber(name: String): Float =
            (Regex("""static let $name: Double = ([0-9.]+)""").find(swift) ?: error("LanternFlame.$name not found in the Swift file"))
                .groupValues[1].toFloat()
        assertEquals(LanternFlame.X, swiftNumber("x"), 0f)
        assertEquals(LanternFlame.Y, swiftNumber("y"), 0f)
        assertEquals(LanternFlame.RISE, swiftNumber("rise"), 0f)
        assertEquals(LanternFlame.WANDER, swiftNumber("wander"), 0f)
        assertEquals(LanternFlame.STRENGTH, swiftNumber("strength"), 0f)
        assertEquals(LanternFlame.STRENGTH_MID, swiftNumber("strengthMid"), 0f)
        assertEquals(LanternFlame.LIGHT, swiftNumber("light"), 0f)
    }
}
