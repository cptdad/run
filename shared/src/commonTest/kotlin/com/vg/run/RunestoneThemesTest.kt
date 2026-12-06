package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Which runestone theme is shown: the relay's signed theme, else the built-in one. The signed
 * samples were made by the real tool (`node scripts/notice/publish-theme.mjs --look deep-winter
 * --layers snowfall,lantern --days 365 --dev`) and, for the documents the tool refuses to write,
 * with the same public dev key.
 */
class RunestoneThemesTest {
    private val ends = 1828049818L
    private val now = ends - 1000
    private val devKeys = RelayNotice.trustedKeys(debugBuild = true)
    private val prodKeys = RelayNotice.trustedKeys(debugBuild = false)
    private val winter = RunestoneThemes.builtIn("winter\n")

    private fun body(doc: String, sig: String) = """{"v":1,"doc":"$doc","sig":"$sig"}"""
    private val christmasDoc = "eyJ0aGVtZSI6IjEiLCJlbmRzIjoiMTgyODA0OTgxOCIsImxvb2siOiJkZWVwLXdpbnRlciIsImxheWVycyI6InNub3dmYWxsLGxhbnRlcm4ifQ"
    private val christmasSig = "5-TorXXe123lBEvxpSTe6_FcRa19EtBIzUDe2unlz57wEVjk4RCXS9H501vXuGrQHln8D-85_t8CE2fJSr6bBw"
    private val christmas = body(christmasDoc, christmasSig)
    private val unknownLook = body("eyJ0aGVtZSI6IjEiLCJlbmRzIjoiMTgyODA0OTgxOCIsImxvb2siOiJhdXJvcmEifQ", "orD5lG6G0g7EMIbtB5-_TLb_alKVtjogJo19E18LWyZvGV9AoeldKVAMTe58Prmq4Y56-Izc7ocqIXGy110eCQ")
    private val unknownLayer = body("eyJ0aGVtZSI6IjEiLCJlbmRzIjoiMTgyODA0OTgxOCIsImxvb2siOiJ3aW50ZXIiLCJsYXllcnMiOiJzbm93ZmFsbCxzcGFya2xlIn0", "71VuwpM7iY49eve27xeyI27TrLmPfbph7gKX-RtBPdFdG6eXJc6ho0H6eS_9dV_SGznyzzJ9I6ECpVTYplUdBA")
    private val laterFormat = body("eyJ0aGVtZSI6IjIiLCJlbmRzIjoiMTgyODA0OTgxOCIsImxvb2siOiJ3aW50ZXIifQ", "yJdqxC31cvmssFE6GB6Lzc6XB9DOeGHz3mx-XN0S7Pb4tV5MY9ZtQvr3_FCjF2abzZeDDj5cuzRkXkLFkBx-Bw")
    private val extraField = body("eyJ0aGVtZSI6IjEiLCJlbmRzIjoiMTgyODA0OTgxOCIsImxvb2siOiJ3aW50ZXIiLCJmcm9tIjoiMi4wLjkifQ", "hSUIpF0iG0Qh501NjpMpn7bnLKe6d_Yx2yTHJ7j4Z7rxqhH_wovaaik9CENRLTS6YVfX5SOT0BqF7Fd_MSCnAw")
    private val noLayers = body("eyJ0aGVtZSI6IjEiLCJlbmRzIjoiMTgyODA0OTgxOCIsImxvb2siOiJkZWZhdWx0In0", "k3F8cjlPmMlM4MvypDq0o44zlbs3GpQCEHOyLbRoApRZfz13wONabUjspjmG9WYtLr2Jnw0c6FTG50pbM7UrDg")
    // A real signed NOTICE (RelayNoticeTest's sample), served where a theme is expected.
    private val aNotice = body(
        "eyJub3RpY2UiOiI1IiwidW50aWwiOiIxODI3ODExNjIwIiwiZW4iOiJSw7puIGlzIGJlaW5nIG1vdmVkIHRvIG5ldyBzZXJ2ZXJzIG9uIEZyaWRheS5cbk1lc3NhZ2VzIG1heSBiZSBzbG93IGZvciBhbiBob3VyLiIsInN2IjoiUsO6biBmbHl0dGFzIHRpbGwgbnlhIHNlcnZyYXIgcMOlIGZyZWRhZy5cbk1lZGRlbGFuZGVuIGthbiBnw6UgbMOlbmdzYW10IGkgZW4gdGltbWUuIn0",
        "PDA0bRkK09COILUptZYTlV6VRX__S04_eTpKIDxVLXi4NykK2McF2aOf4twXYFRK2msPy99NmXrzVPpYKeNsAw",
    )

    /** False where this test binary has no Ed25519 verifier (plain Kotlin/Native runs, see RelayNoticeTest). */
    private fun verifierUp(): Boolean = try {
        ed25519Verify(devKeys[0], GroupV2Wire.decodeBase64UrlStrict(christmasDoc, christmasDoc.length * 3 / 4)!!, GroupV2Wire.decodeBase64UrlStrict(christmasSig, 64)!!)
    } catch (_: Exception) { false }

    // ---- the built-in theme and the choice

    @Test
    fun theBuiltInThemeIsALookThenItsLayers_andAnythingUnreadableIsTheDefaultLook() {
        assertEquals("winter", winter.look)
        assertTrue(winter.layers.isEmpty())
        val full = RunestoneThemes.builtIn("deep-winter snowfall\nlantern\n")
        assertEquals("deep-winter", full.look)
        assertEquals(listOf("snowfall", "lantern"), full.layers)
        for (bad in listOf(null, "", "  \n", "aurora", "Winter", "deep_winter snowfall")) {
            val c = RunestoneThemes.builtIn(bad)
            assertEquals(RunestoneThemes.DEFAULT_LOOK, c.look, "'$bad'")
            assertTrue(c.layers.isEmpty(), "'$bad'")
        }
    }

    @Test
    fun aLayerWithPictures_isShownOnlyOnALookItIsPaintedFor() {
        val onDeep = RunestoneThemes.choice("deep-winter", listOf("snowfall", "lantern"))!!
        assertEquals(listOf("lantern"), onDeep.pictureLayers)
        assertTrue(onDeep.snowfall)
        assertTrue(onDeep.flame)
        assertEquals("deep-winter+lantern", onDeep.pictureKey)
        // The lantern is painted on deep-winter snow: on another look neither it nor its flame is shown.
        val onWinter = RunestoneThemes.choice("winter", listOf("lantern", "snowfall"))!!
        assertTrue(onWinter.pictureLayers.isEmpty())
        assertFalse(onWinter.flame)
        assertTrue(onWinter.snowfall, "falling snow is drawn only: it fits every look")
        assertEquals("winter", onWinter.pictureKey)
        // Layers with pictures are shown together, in the order they are named.
        val both = RunestoneThemes.choice("deep-winter", listOf("presents", "snowfall", "lantern"))!!
        assertEquals(listOf("presents", "lantern"), both.pictureLayers)
        assertEquals("deep-winter+presents+lantern", both.pictureKey)
        val presentsOnly = RunestoneThemes.choice("deep-winter", listOf("presents"))!!
        assertFalse(presentsOnly.flame, "the flicker belongs to the lantern")
        assertFalse(presentsOnly.candles)
    }

    @Test
    fun theLuciaCrown_isShownOnLuciaDayOnly_howeverLongTheThemeHolds() {
        val now = 1_800_000_000L
        val kept = RunestoneThemes.stored(now + 86_400 * 60, RunestoneThemes.choice("deep-winter", listOf("snowfall", "lucia", "presents"))!!)
        val onTheDay = RunestoneThemes.current(kept, winter, now, monthDay = 1213)
        assertEquals(listOf("snowfall", "lucia", "presents"), onTheDay.layers)
        assertTrue(onTheDay.candles)
        assertEquals("deep-winter+lucia+presents", onTheDay.pictureKey)
        for (other in listOf(1212, 1214, 1224, 113, 0)) {
            val shown = RunestoneThemes.current(kept, winter, now, monthDay = other)
            assertEquals(listOf("snowfall", "presents"), shown.layers, "on $other")
            assertFalse(shown.candles)
            assertEquals("deep-winter", shown.look)
        }
        // A debug build shows it on every day, so it can be looked at beforehand.
        assertTrue(RunestoneThemes.current(kept, winter, now, monthDay = 1101, dayBound = false).candles)
        // The same rule for the theme the app was built with.
        val builtIn = RunestoneThemes.builtIn("deep-winter lucia")
        assertTrue(RunestoneThemes.current(null, builtIn, now, monthDay = 1213).candles)
        assertFalse(RunestoneThemes.current(null, builtIn, now, monthDay = 1215).candles)
        // The crown is painted on deep-winter: on another look it is not shown, also on the day.
        val onWinter = RunestoneThemes.stored(now + 86_400, RunestoneThemes.choice("winter", listOf("lucia"))!!)
        assertFalse(RunestoneThemes.current(onWinter, winter, now, monthDay = 1213).candles)
        assertNull(RunestoneThemes.choice("aurora", emptyList()))
        assertEquals(listOf("snowfall"), RunestoneThemes.choice("default", listOf("snowfall", "sparkle", "snowfall"))!!.layers)
    }

    @Test
    fun everyLayerWithPictures_namesLooksTheAppHas_andThePathsAreTheOnesTheAppsCarry() {
        for (layer in RunestoneThemes.LAYERS) for (look in RunestoneThemes.layerLooks(layer)) assertTrue(look in RunestoneThemes.LOOKS, "$layer/$look")
        assertEquals(9, RunestoneThemes.TILES.size)
        assertEquals(9, RunestoneThemes.TILES.toSet().size)
        assertEquals("look/deep-winter/runestone_dim.webp", RunestoneThemes.lookPath("deep-winter", "runestone_dim"))
        assertEquals("layer/lantern/deep-winter/runestone_dim.webp", RunestoneThemes.layerPath("lantern", "deep-winter", "runestone_dim"))
    }

    // ---- what is shown: the kept relay theme while it holds, else the built-in one

    @Test
    fun theKeptRelayThemeIsShownUntilItsEndDate_thenTheBuiltInOne() {
        val kept = RunestoneThemes.stored(ends, RunestoneThemes.choice("deep-winter", listOf("snowfall", "lantern"))!!)
        assertEquals("$ends|deep-winter|snowfall,lantern", kept)
        val shown = RunestoneThemes.current(kept, winter, now)
        assertEquals("deep-winter", shown.look)
        assertEquals(listOf("snowfall", "lantern"), shown.layers)
        assertEquals(winter, RunestoneThemes.current(kept, winter, ends), "at the end date")
        assertEquals(winter, RunestoneThemes.current(kept, winter, ends + 1))
        assertEquals(winter, RunestoneThemes.current(null, winter, now))
        // A look without layers keeps an empty layer list.
        val plain = RunestoneThemes.current("$ends|default|", winter, now)
        assertEquals("default", plain.look)
        assertTrue(plain.layers.isEmpty())
    }

    @Test
    fun aKeptLineThisAppCannotRead_orWhoseLookItDoesNotHave_showsTheBuiltInTheme() {
        for (bad in listOf("", "x", "$ends|aurora|", "$ends|winter", "soon|winter|", "$ends|winter|snowfall|more", "-5|winter|", "9".repeat(30) + "|winter|", "$ends|winter|" + "a,".repeat(300))) {
            assertEquals(winter, RunestoneThemes.current(bad, winter, now), "'${bad.take(30)}'")
        }
        // A layer this app does not know is left out; the rest is shown.
        assertEquals(listOf("snowfall"), RunestoneThemes.current("$ends|winter|sparkle,snowfall", winter, now).layers)
    }

    // ---- the relay's answer

    @Test
    fun aThemeSignedByTheTool_isTaken() {
        if (!verifierUp()) return
        val a = RelayTheme.read(christmas, now, devKeys)
        assertTrue(a.changed)
        assertEquals("$ends|deep-winter|snowfall,lantern", a.stored)
        val plain = RelayTheme.read(noLayers, now, devKeys)
        assertTrue(plain.changed)
        assertEquals("$ends|default|", plain.stored)
        // A layer a later version added: left out here, the rest taken.
        assertEquals("$ends|winter|snowfall", RelayTheme.read(unknownLayer, now, devKeys).stored)
    }

    @Test
    fun aSignedThemeThisAppCannotShow_bringsTheBuiltInThemeBack() {
        if (!verifierUp()) return
        for ((name, b) in listOf("unknown look" to unknownLook, "later format" to laterFormat, "unknown field" to extraField, "a notice" to aNotice)) {
            val a = RelayTheme.read(b, now, devKeys)
            assertTrue(a.changed, name)
            assertNull(a.stored, name)
        }
        val late = RelayTheme.read(christmas, ends, devKeys)
        assertTrue(late.changed, "past its end date")
        assertNull(late.stored)
    }

    @Test
    fun anythingThatDoesNotVerify_changesNothing() {
        val tampered = body(christmasDoc.dropLast(2) + "fX", christmasSig)
        val bad = listOf(
            "", "not json", """{"v":2,"doc":"$christmasDoc","sig":"$christmasSig"}""", """{"v":1,"doc":"$christmasDoc"}""",
            """{"v":1,"doc":"$christmasDoc","sig":"AAAA"}""", tampered, body(christmasDoc, christmasSig.reversed()),
            """{"v":1,"doc":"${"A".repeat(RelayTheme.MAX_BODY_CHARS)}","sig":"$christmasSig"}""",
        )
        for (b in bad) assertFalse(RelayTheme.read(b, now, devKeys).changed, b.take(40))
        // The dev key signs nothing a release build believes.
        assertFalse(RelayTheme.read(christmas, now, prodKeys).changed)
        assertFalse(RelayTheme.read(christmas, now, emptyList()).changed)
    }

    @Test
    fun theHeader_noHeaderSeenChangesNothing_dashForgets() {
        RelayTheme.clearNoted()
        try {
            assertNull(RelayTheme.noted())
            assertFalse(RelayTheme.answer(RelayTheme.noted(), devKeys, now).changed)
            val a = RelayTheme.answer("-", devKeys, now)
            assertTrue(a.changed)
            assertNull(a.stored)
        } finally { RelayTheme.clearNoted() }
    }

    @Test
    fun theHeader_aSignedThemeIsTaken_aBadSignatureChangesNothing_aLookWeLackForgets() {
        val taken = RelayTheme.answer(christmas, devKeys, now)
        if (verifierUp()) {
            assertTrue(taken.changed)
            assertEquals("$ends|deep-winter|snowfall,lantern", taken.stored)
            val lacking = RelayTheme.answer(unknownLook, devKeys, now)
            assertTrue(lacking.changed)
            assertNull(lacking.stored)
        }
        assertFalse(RelayTheme.answer(body(christmasDoc, christmasSig.reversed()), devKeys, now).changed)
        assertFalse(RelayTheme.answer(christmas, prodKeys, now).changed)
        assertFalse(RelayTheme.answer("garbage", devKeys, now).changed)
    }

    @Test
    fun note_keepsTheLatestValue_andAMapWithoutTheKeyLeavesItAlone() {
        RelayTheme.clearNoted()
        try {
            RelayTheme.note(emptyMap())
            assertNull(RelayTheme.noted())
            RelayTheme.note(mapOf(RELAY_THEME_HEADER_KEY to "-"))
            assertEquals("-", RelayTheme.noted())
            RelayTheme.note(mapOf(APP_VERSION_HEADER_KEY to "1.2.3"))
            assertEquals("-", RelayTheme.noted())
            RelayTheme.note(mapOf(RELAY_THEME_HEADER_KEY to christmas))
            assertEquals(christmas, RelayTheme.noted())
            RelayTheme.note(emptyMap())
            assertEquals(christmas, RelayTheme.noted())
        } finally { RelayTheme.clearNoted() }
    }

    @Test
    fun theHeaderCapIsTheEnvelopeCap() {
        assertEquals(MAX_RELAY_THEME_HEADER_CHARS, RelayTheme.MAX_BODY_CHARS)
    }
}
