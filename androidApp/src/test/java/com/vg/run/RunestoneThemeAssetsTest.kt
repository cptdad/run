package com.vg.run

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

// Pins the runestone picture tree both apps carry to the packed tree it is copied from, and the
// lists of looks and layers that live in five places (RunestoneThemes.kt, the pack script, the
// sync script, the publish script, the two apps' folders).
//
// The platform copies are committed, produced by scripts/sync-runestone-assets.sh from
// assets/runestone/packed. Fix a red on a copy by running `./scripts/sync-runestone-assets.sh`.
class RunestoneThemeAssetsTest {

    private val root = repoRoot()
    private val packed = File(root, "assets/runestone/packed")
    private val tileFiles = RunestoneThemes.TILES.map { "$it.webp" }.sorted()
    private val pictureLayers = RunestoneThemes.LAYERS.filter { RunestoneThemes.layerLooks(it).isNotEmpty() }
    private val drawnLayers = RunestoneThemes.LAYERS.filter { RunestoneThemes.layerLooks(it).isEmpty() }

    private fun files(dir: File): Map<String, File> =
        dir.walkTopDown().filter { it.isFile && !it.name.startsWith(".") }
            .associateBy { it.relativeTo(dir).invariantSeparatorsPath }

    private fun dirs(dir: File): List<String> =
        dir.listFiles().orEmpty().filter { it.isDirectory }.map { it.name }.sorted()

    private fun assertCopy(copy: File) {
        assertTrue("${copy.path} missing: run scripts/sync-runestone-assets.sh", copy.isDirectory)
        val source = files(File(packed, "look")).mapKeys { "look/${it.key}" } +
            files(File(packed, "layer")).mapKeys { "layer/${it.key}" }
        val actual = files(copy)
        assertEquals(
            "${copy.path} must hold exactly the packed files plus THEME: run scripts/sync-runestone-assets.sh",
            (source.keys + "THEME").sorted(), actual.keys.sorted(),
        )
        source.forEach { (rel, f) ->
            assertArrayEquals("${copy.path}/$rel differs from packed/$rel", f.readBytes(), actual.getValue(rel).readBytes())
        }
    }

    @Test
    fun androidAssetsHoldExactlyThePackedFiles() {
        assertCopy(File(root, "androidApp/src/main/assets/runestone"))
    }

    @Test
    fun iosBundleFolderHoldsExactlyThePackedFiles() {
        assertCopy(File(root, "iosApp/iosApp/Runestone"))
    }

    @Test
    fun theBuiltInThemeFilesAreEqual() {
        val android = File(root, "androidApp/src/main/assets/runestone/THEME").readBytes()
        val ios = File(root, "iosApp/iosApp/Runestone/THEME").readBytes()
        assertArrayEquals("the two THEME files differ", android, ios)
        assertEquals("THEME must match assets/runestone/THEME", File(root, "assets/runestone/THEME").readText(), String(android))
    }

    @Test
    fun theLooksAreExactlyTheKnownLooks_withTheNineTiles() {
        val looks = File(packed, "look")
        assertEquals(RunestoneThemes.LOOKS.sorted(), dirs(looks))
        for (look in RunestoneThemes.LOOKS) {
            assertEquals("look $look", tileFiles, File(looks, look).list().orEmpty().filter { !it.startsWith(".") }.sorted())
        }
    }

    @Test
    fun theLayersAreExactlyTheLayersWithPictures_eachOnItsLooks() {
        val layers = File(packed, "layer")
        assertEquals(pictureLayers.sorted(), dirs(layers))
        for (layer in pictureLayers) {
            assertEquals("layer $layer", RunestoneThemes.layerLooks(layer).sorted(), dirs(File(layers, layer)))
            for (look in RunestoneThemes.layerLooks(layer)) {
                assertEquals("layer $layer on $look", tileFiles,
                    File(layers, "$layer/$look").list().orEmpty().filter { !it.startsWith(".") }.sorted())
            }
        }
    }

    @Test
    fun paths_followTheTree() {
        assertEquals("look/winter/runestone_dim.webp", RunestoneThemes.lookPath("winter", "runestone_dim"))
        assertEquals("layer/lantern/deep-winter/runestone_dim.webp", RunestoneThemes.layerPath("lantern", "deep-winter", "runestone_dim"))
        for (look in RunestoneThemes.LOOKS) for (tile in RunestoneThemes.TILES) {
            assertTrue(File(packed, RunestoneThemes.lookPath(look, tile)).isFile)
        }
    }

    @Test
    fun theScriptsNameTheSameLooksAndLayers() {
        val publish = File(root, "scripts/notice/publish-theme.mjs").readText()
        val looks = Regex("""const LOOKS = \[([^\]]*)]""").find(publish)?.groupValues?.get(1) ?: error("LOOKS not found in publish-theme.mjs")
        assertEquals(RunestoneThemes.LOOKS, quoted(looks))
        val layerLooks = Regex("""const LAYER_LOOKS = \{([^}]*)}""").find(publish)?.groupValues?.get(1) ?: error("LAYER_LOOKS not found in publish-theme.mjs")
        assertEquals(RunestoneThemes.LAYERS, Regex("""(\w+)\s*:""").findAll(layerLooks).map { it.groupValues[1] }.toList())
        for (layer in RunestoneThemes.LAYERS) {
            val entry = Regex("""\b$layer\s*:\s*(null|\[[^\]]*])""").find(layerLooks)?.groupValues?.get(1) ?: error("no entry for $layer")
            val expected = RunestoneThemes.layerLooks(layer)
            assertEquals("publish-theme.mjs $layer", expected, if (entry == "null") emptyList() else quoted(entry))
        }

        val pack = File(root, "scripts/art/pack-themes.py").readText()
        val packLooks = Regex("""(?s)\nLOOKS = \{(.*?)\n}""").find(pack)?.groupValues?.get(1) ?: error("LOOKS not found in pack-themes.py")
        assertEquals(RunestoneThemes.LOOKS, Regex("""^\s*"([\w-]+)":""", RegexOption.MULTILINE).findAll(packLooks).map { it.groupValues[1] }.toList())
        val packLayers = Regex("""(?s)\nLAYERS = \{(.*?)\n}""").find(pack)?.groupValues?.get(1) ?: error("LAYERS not found in pack-themes.py")
        assertEquals(pictureLayers, Regex("""^\s*"([\w-]+)":""", RegexOption.MULTILINE).findAll(packLayers).map { it.groupValues[1] }.toList())

        val sync = File(root, "scripts/sync-runestone-assets.sh").readText()
        val drawn = Regex("""(?m)^DRAWN_LAYERS="([^"]*)"""").find(sync)?.groupValues?.get(1) ?: error("DRAWN_LAYERS not found in sync-runestone-assets.sh")
        assertEquals(drawnLayers, drawn.split(' ').filter { it.isNotEmpty() })
    }

    private fun quoted(list: String): List<String> = Regex("""['"]([\w-]+)['"]""").findAll(list).map { it.groupValues[1] }.toList()

    @Test
    fun iosRunestoneFolderIsAResourceFolderReference() {
        val pbx = File(root, "iosApp/iosApp.xcodeproj/project.pbxproj").readText()
        assertTrue(
            "Runestone must be a folder reference (lastKnownFileType = folder)",
            Regex("""isa = PBXFileReference; lastKnownFileType = folder; path = Runestone;""").containsMatchIn(pbx),
        )
        assertTrue("Runestone must be in the Resources build phase", pbx.contains("/* Runestone in Resources */,"))
    }

    @Test
    fun noSourceReachesForTheDeletedBuildTimeThemeResources() {
        val banned = listOf("R.drawable.runestone_", "R.bool.runestone_", "runestone_effect", "Image(\"runestone_")
        val offenders = mutableListOf<String>()
        for (dir in listOf("androidApp/src/main", "iosApp/iosApp")) {
            File(root, dir).walkTopDown()
                .filter { it.isFile && it.extension in setOf("kt", "swift", "xml", "json", "plist") }
                .filterNot { it.relativeTo(root).invariantSeparatorsPath.startsWith("androidApp/src/main/assets/") }
                .forEach { f ->
                    val text = f.readText()
                    banned.filter { text.contains(it) }.forEach { offenders += "${f.relativeTo(root).path}: $it" }
                }
        }
        assertFalse("deleted runestone resources are still referenced: $offenders", offenders.isNotEmpty())
    }
}
