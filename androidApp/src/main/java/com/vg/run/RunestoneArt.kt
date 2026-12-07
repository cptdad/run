package com.vg.run

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas
import android.util.LruCache
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.remember
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.painter.BitmapPainter
import androidx.compose.ui.graphics.painter.ColorPainter
import androidx.compose.ui.graphics.painter.Painter
import androidx.compose.ui.platform.LocalContext

// Per-protection-level runestone art. Each connection state (dim / bright /
// bright_and_lit) comes in three tiers: plain (Casual), blue base ring
// (Private), full blue forcefield (Maximum) — the forcefield tiers replaced
// the old Ægishjálmr-projection max-level variants. The functions return the
// tile name (RunestoneThemes.TILES); runestonePainter turns it into the picture
// of the theme being shown.
object RunestoneArt {
    fun dim(level: ProtectionLevel): String = when (level) {
        ProtectionLevel.CASUAL -> "runestone_dim"
        ProtectionLevel.PRIVATE -> "runestone_dim_ring"
        ProtectionLevel.MAXIMUM -> "runestone_dim_forcefield"
    }

    fun bright(level: ProtectionLevel): String = when (level) {
        ProtectionLevel.CASUAL -> "runestone_bright"
        ProtectionLevel.PRIVATE -> "runestone_bright_ring"
        ProtectionLevel.MAXIMUM -> "runestone_bright_forcefield"
    }

    fun brightAndLit(level: ProtectionLevel): String = when (level) {
        ProtectionLevel.CASUAL -> "runestone_bright_and_lit"
        ProtectionLevel.PRIVATE -> "runestone_bright_and_lit_ring"
        ProtectionLevel.MAXIMUM -> "runestone_bright_and_lit_forcefield"
    }
}

/**
 * The runestone pictures of a theme: the look's file from the app's assets with each of the
 * choice's picture layers drawn over it (same size, plain source-over). A look file that is
 * missing or cannot be decoded falls back to the default look; a missing layer file is skipped.
 */
object RunestonePictures {
    private const val ROOT = "runestone/"
    private val cache = LruCache<String, ImageBitmap>(6)

    fun bitmap(context: Context, choice: RunestoneChoice, tile: String): ImageBitmap {
        val key = "${choice.pictureKey}/$tile"
        synchronized(cache) { cache.get(key) }?.let { return it }
        val assets = context.applicationContext
        val base = decode(assets, RunestoneThemes.lookPath(choice.look, tile))
            ?: decode(assets, RunestoneThemes.lookPath(RunestoneThemes.DEFAULT_LOOK, tile))
            ?: Bitmap.createBitmap(1, 1, Bitmap.Config.ARGB_8888)
        val canvas = Canvas(base)
        for (layer in choice.pictureLayers) {
            decode(assets, RunestoneThemes.layerPath(layer, choice.look, tile))?.let { canvas.drawBitmap(it, 0f, 0f, null) }
        }
        val image = base.asImageBitmap()
        synchronized(cache) { cache.put(key, image) }
        return image
    }

    private fun decode(context: Context, path: String): Bitmap? = try {
        val options = BitmapFactory.Options().apply {
            inScaled = false
            inPreferredConfig = Bitmap.Config.ARGB_8888
            inMutable = true
        }
        context.assets.open(ROOT + path).use { BitmapFactory.decodeStream(it, null, options) }
    } catch (_: Exception) {
        null
    }
}

/** False in plain mode (PlainModeStore): no runestone picture is decoded or drawn; follows the switch. */
@Composable
fun runestoneShown(): Boolean = !PlainModeStore.enabled.collectAsState().value

/**
 * The runestone picture [tile] of the theme being shown; follows a theme change. EVERY screen
 * draws a runestone through this: in plain mode it is an empty painter and nothing is decoded.
 * (A call site that sizes itself by the picture, not a fixed frame, checks [runestoneShown].)
 */
@Composable
fun runestonePainter(tile: String): Painter {
    val context = LocalContext.current
    val choice = RunestoneThemeStore.choice.collectAsState().value
    if (!runestoneShown()) return remember { ColorPainter(Color.Transparent) }
    return remember(choice.pictureKey, tile) { BitmapPainter(RunestonePictures.bitmap(context, choice, tile)) }
}
