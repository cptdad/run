package com.vg.run

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.mutableDoubleStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.delay
import kotlin.math.PI
import kotlin.math.floor
import kotlin.math.max
import kotlin.math.sin

/**
 * Where each snowflake is at a given time. Pure arithmetic on the flake's number and the
 * time, so there is no state to keep and the same time always gives the same picture.
 * iOS draws the same snowfall from the same numbers (iosApp/iosApp/RunestoneEffects.swift):
 * change both together.
 *
 * x and y are fractions of the picture, a little outside 0..1 so a flake is off the edge
 * before it wraps round. A flake's depth (0 far .. 1 near) sets its size, opacity and speed:
 * near flakes are larger, clearer and faster. One crossing of the screen takes 12 to 33 s.
 */
internal object Snowfall {
    const val FLAKES = 110

    /** A fixed pseudo-random number 0..1 for flake [i], stream [k]. */
    private fun rnd(i: Int, k: Int): Double {
        val v = sin(i * 12.9898 + k * 78.233) * 43758.5453
        return v - floor(v)
    }

    private val depth = DoubleArray(FLAKES) { rnd(it, 0) }
    private val x0 = DoubleArray(FLAKES) { rnd(it, 1) }
    private val y0 = DoubleArray(FLAKES) { rnd(it, 2) }
    private val phase = DoubleArray(FLAKES) { rnd(it, 3) * 2 * PI }
    private val sway = DoubleArray(FLAKES) { 0.006 + 0.014 * rnd(it, 4) }
    private val swayRate = DoubleArray(FLAKES) { 0.35 + 0.5 * rnd(it, 5) }

    fun x(i: Int, seconds: Double): Float {
        val drift = 0.004 + 0.008 * depth[i]                    // a light wind from the left
        val across = x0[i] + drift * seconds
        return ((across - floor(across)) * 1.06 - 0.03 + sway[i] * sin(phase[i] + swayRate[i] * seconds)).toFloat()
    }

    fun y(i: Int, seconds: Double): Float {
        val fallen = y0[i] + (0.030 + 0.050 * depth[i]) * seconds
        return ((fallen - floor(fallen)) * 1.06 - 0.03).toFloat()
    }

    /** Radius in dp. */
    fun radius(i: Int): Float = (0.7 + 1.7 * depth[i] * depth[i]).toFloat()

    fun alpha(i: Int): Float = (0.30 + 0.5 * depth[i]).toFloat()
}

/**
 * Where a point of the background picture is on the screen. The pictures are 624 x 1254 and
 * every screen shows them filling its whole area, cropped round the middle
 * (ContentScale.Crop, Alignment.Center), so a point of the picture is found from the size of
 * that area alone. Points are given in picture pixels, as scripts/art/winter-theme.py paints them.
 */
internal object RunestonePicture {
    const val WIDTH = 624f
    const val HEIGHT = 1254f

    /** Screen pixels per picture pixel in an area [w] x [h]. */
    fun scale(w: Float, h: Float): Float = max(w / WIDTH, h / HEIGHT)

    fun x(px: Float, w: Float, h: Float): Float = w / 2 + (px - WIDTH / 2) * scale(w, h)

    fun y(py: Float, w: Float, h: Float): Float = h / 2 + (py - HEIGHT / 2) * scale(w, h)
}

/**
 * The candle in the snow lantern (the `lantern` layer): how its light flickers. The lantern is
 * a CLOSED dome of snowballs, so no flame is seen, only its light between the balls and on the
 * snow round it. The picture has that light painted still; the app lays a little more of it on
 * top, which grows, fades and wanders a little. Pure arithmetic on the time, like the snowfall,
 * and the same numbers on iOS (iosApp/iosApp/RunestoneEffects.swift): change both together.
 *
 * [X], [Y] is the foot of the flame in picture pixels. The painter puts the candle there
 * (FLAME_X, FLAME_Y in scripts/art/winter-theme.py); LanternFlameTest holds the three together.
 */
internal object LanternFlame {
    const val X = 150f
    const val Y = 1137f
    /** In picture pixels: how far above the flame's foot the middle of the light is, how far it wanders sideways, how far it reaches. */
    const val RISE = 24f
    const val WANDER = 3f
    const val LIGHT = 80f
    /** How much of the light colour is laid on at the middle when the flame is at its brightest, and at 0.45 of the reach. */
    const val STRENGTH = 0.26f
    const val STRENGTH_MID = 0.09f

    /** How far the flame leans sideways, -1..1. */
    fun lean(seconds: Double): Float =
        (0.50 * sin(3.1 * seconds) + 0.30 * sin(7.3 * seconds + 2.0) + 0.20 * sin(12.9 * seconds + 4.0)).toFloat()

    /** How strongly it shines, 0.68..1. */
    fun glow(seconds: Double): Float =
        (0.84 + 0.08 * sin(4.3 * seconds + 0.2) + 0.05 * sin(10.9 * seconds + 2.2) + 0.03 * sin(17.3 * seconds + 1.0)).toFloat()

    /** The flicker: [glow] spread over 0..1 (0 = the picture's own painted light only). */
    fun flicker(seconds: Double): Float = ((glow(seconds) - 0.68f) / 0.32f).coerceIn(0f, 1f)
}

/**
 * The candles of the Lucia crown (the `lucia` layer): where each flame stands and how it
 * flutters. The picture has the candles with a bright spot at each wick; the flames are drawn
 * here, each on its own beat. The same numbers on iOS (iosApp/iosApp/RunestoneEffects.swift)
 * and in the painter (WICKS_FOR_THE_APPS in scripts/art/lucia-layer.py): LuciaCandlesTest
 * holds the three together.
 */
internal object LuciaCandles {
    /** For each candle: x and y of the flame's foot in picture pixels, then its size against the nearest candle. */
    val WICKS = floatArrayOf(
        339.2f, 210.6f, 0.87f, 274.9f, 208.0f, 0.87f, 225.5f, 239.7f, 0.95f, 388.3f, 236.9f, 0.95f,
        255.8f, 242.5f, 0.99f, 358.0f, 246.4f, 0.99f, 307.3f, 247.0f, 1.0f,
    )
    /** In picture pixels, for the nearest candle: the flame at rest, and how far its light reaches. */
    const val HEIGHT = 12f
    const val WIDTH = 5.4f
    const val LIGHT = 26f
    /** Seconds between one candle's beat and the next one's, so no two flutter alike. */
    const val APART = 1.9

    /** The time candle number [candle] reads its flutter at. */
    fun time(seconds: Double, candle: Int): Double = seconds + APART * candle

    /** A flame's height as a share of [HEIGHT], 0.8..1.2. */
    fun stretch(seconds: Double): Float =
        (1.0 + 0.10 * sin(5.7 * seconds + 0.5) + 0.06 * sin(11.3 * seconds + 1.1) + 0.04 * sin(19.1 * seconds + 3.0)).toFloat()
}

private val FLAKE_COLOUR = Color(0xFFDDE6FA)   // snow under a night sky: white with a little blue
private val FLAME_LIGHT = Color(0xFFFFA040)
private val FLAME_OUTER = Color(0xFFFF7A1A)
private val FLAME_BODY = Color(0xFFFFB84D)
private val FLAME_CORE = Color(0xFFFFF3C4)
private const val FRAME_NANOS = 1_000_000_000L / 30
private const val FRAME_SLACK_NANOS = 1_000_000L

/**
 * What the active picture theme has the app draw between the background picture and the
 * screen's content: gently falling snow (`RunestoneChoice.snowfall`), the flicker of the
 * candle in the snow lantern (`RunestoneChoice.flame`) and the flames of the Lucia crown
 * (`RunestoneChoice.candles`), all from [RunestoneThemeStore]. Draws nothing unless the theme
 * asks for it, and nothing at all in plain mode.
 *
 * Redrawn 30 times a second while the screen is shown; the time is read only while
 * drawing, so a frame never recomposes anything. With animations switched off in the
 * system settings ("Remove animations") everything stands still; the setting is looked at
 * once a second while the screen is shown.
 */
@Composable
internal fun RunestoneEffects(modifier: Modifier = Modifier) {
    // Plain mode (PlainModeStore): no snow, no candle light, no crown flames.
    if (!runestoneShown()) return
    val choice = RunestoneThemeStore.choice.collectAsState().value
    val snowfall = choice.snowfall
    val flame = choice.flame
    val candles = choice.candles
    if (!snowfall && !flame && !candles) return
    val path = remember { Path() }
    val context = LocalContext.current
    val seconds = remember { mutableDoubleStateOf(0.0) }
    LaunchedEffect(Unit) {
        var moving = animationsEnabled(context)
        var start = -1L
        var next = 0L
        var looked = 0L
        while (true) {
            if (!moving) {
                // Animations are off in the system settings: everything stands still. Looked at
                // again once a second, so switching them back on needs no restart of the screen.
                seconds.doubleValue = 0.0
                start = -1L
                delay(1_000)
                moving = animationsEnabled(context)
                continue
            }
            withFrameNanos { now ->
                if (start < 0) { start = now; next = now; looked = now }
                // Fixed deadlines (not "a frame's time since the last one"), so a 60 Hz screen
                // gives every second callback, 30 a second, and not every third.
                if (now >= next - FRAME_SLACK_NANOS) {
                    seconds.doubleValue = (now - start) / 1e9
                    next += FRAME_NANOS
                    if (next <= now) next = now + FRAME_NANOS      // after a stall: no catching up
                }
                if (now - looked >= 1_000_000_000L) { looked = now; moving = animationsEnabled(context) }
            }
        }
    }
    Canvas(modifier = modifier.fillMaxSize()) {
        val t = seconds.doubleValue
        if (flame) drawLanternLight(t)            // first: the snow falls in front of the lantern
        if (candles) drawLuciaFlames(t, path)
        if (snowfall) {
            val dp = density
            for (i in 0 until Snowfall.FLAKES) {
                drawCircle(
                    color = FLAKE_COLOUR,
                    radius = Snowfall.radius(i) * dp,
                    center = Offset(Snowfall.x(i, t) * size.width, Snowfall.y(i, t) * size.height),
                    alpha = Snowfall.alpha(i),
                )
            }
        }
    }
}

/** The candle's flickering light over the lantern and the snow next to it, where the picture has the candle. */
private fun DrawScope.drawLanternLight(seconds: Double) {
    val s = RunestonePicture.scale(size.width, size.height)
    val k = LanternFlame.flicker(seconds)
    val centre = Offset(
        RunestonePicture.x(LanternFlame.X, size.width, size.height) + LanternFlame.lean(seconds) * LanternFlame.WANDER * s,
        RunestonePicture.y(LanternFlame.Y, size.width, size.height) - LanternFlame.RISE * s,
    )
    val reach = LanternFlame.LIGHT * s
    drawCircle(
        brush = Brush.radialGradient(
            0f to FLAME_LIGHT.copy(alpha = LanternFlame.STRENGTH * k),
            0.45f to FLAME_LIGHT.copy(alpha = LanternFlame.STRENGTH_MID * k),
            1f to FLAME_LIGHT.copy(alpha = 0f),
            center = centre, radius = reach,
        ),
        radius = reach, center = centre,
    )
}

/** The flames of the Lucia crown's candles, each with the light it throws round itself. */
private fun DrawScope.drawLuciaFlames(seconds: Double, path: Path) {
    val s = RunestonePicture.scale(size.width, size.height)
    val wicks = LuciaCandles.WICKS
    for (i in 0 until wicks.size / 3) {
        val t = LuciaCandles.time(seconds, i)
        val k = wicks[3 * i + 2] * s
        val bx = RunestonePicture.x(wicks[3 * i], size.width, size.height)
        val by = RunestonePicture.y(wicks[3 * i + 1], size.width, size.height)
        val glow = LanternFlame.glow(t)
        val h = LuciaCandles.HEIGHT * k * LuciaCandles.stretch(t)
        val w = LuciaCandles.WIDTH * k
        val tip = LanternFlame.lean(t) * 0.22f * h
        val centre = Offset(bx, by - 0.45f * h)
        val reach = LuciaCandles.LIGHT * k
        drawCircle(
            brush = Brush.radialGradient(
                0f to FLAME_LIGHT.copy(alpha = 0.30f * glow),
                0.4f to FLAME_LIGHT.copy(alpha = 0.10f * glow),
                1f to FLAME_LIGHT.copy(alpha = 0f),
                center = centre, radius = reach,
            ),
            radius = reach, center = centre,
        )
        teardrop(path, bx, by + 0.04f * h, w * 1.45f, h * 1.14f, tip * 1.1f)
        drawPath(path, FLAME_OUTER, alpha = 0.50f * glow)
        teardrop(path, bx, by, w, h, tip)
        drawPath(path, FLAME_BODY, alpha = 0.95f)
        teardrop(path, bx, by - 0.05f * h, w * 0.5f, h * 0.55f, tip * 0.45f)
        drawPath(path, FLAME_CORE)
    }
}

/** A flame's outline: round at the foot ([bx], [by]), pointed at the tip, which leans [tip] sideways. */
private fun teardrop(path: Path, bx: Float, by: Float, w: Float, h: Float, tip: Float) {
    path.reset()
    path.moveTo(bx, by)
    path.cubicTo(bx - 0.75f * w, by, bx - 0.55f * w + 0.35f * tip, by - 0.55f * h, bx + tip, by - h)
    path.cubicTo(bx + 0.55f * w + 0.35f * tip, by - 0.55f * h, bx + 0.75f * w, by, bx, by)
    path.close()
}
