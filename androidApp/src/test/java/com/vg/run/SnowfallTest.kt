package com.vg.run

import kotlin.math.abs
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The snowfall's arithmetic: flakes stay in the picture, fall downwards, move smoothly. */
class SnowfallTest {
    private val times = listOf(0.0, 0.4, 7.0, 61.3, 600.0, 3600.0, 86_400.0)

    @Test
    fun `every flake stays in or just outside the picture at any time`() {
        for (t in times) for (i in 0 until Snowfall.FLAKES) {
            val x = Snowfall.x(i, t)
            val y = Snowfall.y(i, t)
            assertTrue("flake $i x=$x at $t s", x > -0.06f && x < 1.06f)
            assertTrue("flake $i y=$y at $t s", y >= -0.031f && y <= 1.031f)
        }
    }

    @Test
    fun `the same time gives the same picture`() {
        for (i in 0 until Snowfall.FLAKES) {
            assertEquals(Snowfall.x(i, 12.5), Snowfall.x(i, 12.5), 0f)
            assertEquals(Snowfall.y(i, 12.5), Snowfall.y(i, 12.5), 0f)
        }
    }

    @Test
    fun `a flake falls downwards and moves a little per frame`() {
        val frame = 1.0 / 30
        for (t in listOf(0.0, 33.0, 900.0)) for (i in 0 until Snowfall.FLAKES) {
            val dy = Snowfall.y(i, t + frame) - Snowfall.y(i, t)
            val dx = Snowfall.x(i, t + frame) - Snowfall.x(i, t)
            // dy is negative only on the frame where the flake wraps from the bottom to the top
            if (dy > -0.5f) assertTrue("flake $i moved dy=$dy in one frame at $t s", dy > 0f && dy < 0.004f)
            if (abs(dx) < 0.5f) assertTrue("flake $i moved dx=$dx in one frame at $t s", abs(dx) < 0.002f)
        }
    }

    @Test
    fun `near flakes are larger and clearer than far ones and all are small and see-through`() {
        for (i in 0 until Snowfall.FLAKES) {
            assertTrue("flake $i radius ${Snowfall.radius(i)}", Snowfall.radius(i) in 0.7f..2.4f)
            assertTrue("flake $i alpha ${Snowfall.alpha(i)}", Snowfall.alpha(i) in 0.30f..0.80f)
        }
        val byRadius = (0 until Snowfall.FLAKES).sortedBy { Snowfall.radius(it) }
        assertTrue(Snowfall.alpha(byRadius.first()) < Snowfall.alpha(byRadius.last()))
    }

    @Test
    fun `the flakes are spread over the whole picture`() {
        val cells = HashSet<Int>()
        for (i in 0 until Snowfall.FLAKES) {
            val cx = (Snowfall.x(i, 0.0).coerceIn(0f, 0.999f) * 4).toInt()
            val cy = (Snowfall.y(i, 0.0).coerceIn(0f, 0.999f) * 4).toInt()
            cells += cy * 4 + cx
        }
        assertTrue("flakes cover only ${cells.size} of 16 cells", cells.size >= 15)
    }
}
