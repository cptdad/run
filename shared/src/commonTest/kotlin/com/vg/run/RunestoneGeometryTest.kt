package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class RunestoneGeometryTest {
    private val eps = 0.01f

    @Test
    fun aspectFillOnATallPhoneIsHeightDriven() {
        // 402 × 874 pt (art aspect 0.498 > screen 0.46): the art fills the height exactly
        assertEquals(874f * 0.68f, RunestoneGeometry.stoneBottomY(402f, 874f), eps)
    }

    @Test
    fun aspectFillOnAWideViewportCentresTheOverflow() {
        val w = 1000f; val h = 1000f
        val drawnH = w * 1254f / 624f
        val expected = drawnH * 0.68f - (drawnH - h) / 2f
        assertEquals(expected, RunestoneGeometry.stoneBottomY(w, h), eps)
        assertTrue(expected < h)
    }

    @Test
    fun ringBottomIsBelowTheStoneFoot() {
        // The forcefield base (78.5 %) ends under the stone's foot (68 %), so
        // a caption anchored to it clears the ring on every art tier.
        assertEquals(874f * 0.785f, RunestoneGeometry.ringBottomY(402f, 874f), eps)
        assertTrue(RunestoneGeometry.ringBottomY(402f, 874f) > RunestoneGeometry.stoneBottomY(402f, 874f))
        // Wide window (landscape): the centred offset applies on both platforms.
        val w = 900f; val h = 400f
        val drawnH = w * 1254f / 624f
        assertEquals(drawnH * 0.785f - (drawnH - h) / 2f, RunestoneGeometry.ringBottomY(w, h), eps)
        assertTrue(RunestoneGeometry.ringBottomY(w, h) > RunestoneGeometry.stoneBottomY(w, h))
    }

    @Test
    fun captionStartsAFixedGapBelowTheRing() {
        // "Connecting to…" well below the blue ring.
        assertEquals(
            RunestoneGeometry.ringBottomY(402f, 874f) + RunestoneGeometry.BELOW_RING_GAP,
            RunestoneGeometry.captionTopY(402f, 874f), eps,
        )
        assertEquals(RunestoneGeometry.BELOW_RING_GAP, RunestoneGeometry.belowRingGap(), eps)
        assertTrue(RunestoneGeometry.captionTopY(402f, 874f) < 874f)
    }
}
