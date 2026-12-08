package com.vg.run

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Plain mode (2026-12-07): one Boolean in plain app storage that swaps Metamorphous for the
 * system font and stops every runestone picture and picture effect, on both platforms. These
 * pins hold the two platforms together: no runestone draw path bypasses the switch, the effects
 * check it, a wipe forgets it, and the face is named in exactly one place per platform.
 * Comments are stripped first so prose cannot satisfy a check.
 *
 * SOURCE-LEVEL: the stores and the screens need a real Android / iOS runtime this JVM tier does
 * not have (no Robolectric, no SwiftUI); the visual result is checked by build and on a device.
 */
class PlainModeWiringParitySourceTest {

    private val androidStore = SourcePins.stripped("androidApp/src/main/java/com/vg/run/PlainModeStore.kt")
    private val iosEffects = SourcePins.stripped("iosApp/iosApp/RunestoneEffects.swift")
    private val iosStore = iosEffects.substringAfter("final class PlainModeStore").substringBefore("enum Snowfall")
    private val androidArt = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunestoneArt.kt")
    private val iosPictures = SourcePins.stripped("iosApp/iosApp/RunestoneLitMarker.swift")
    private val androidType = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ui/theme/Type.kt")
    private val iosComponents = SourcePins.stripped("iosApp/iosApp/UIComponents.swift")

    private fun sources(dir: String, ext: String): List<File> =
        File(repoRoot(), dir).walkTopDown().filter { it.isFile && it.extension == ext }.toList().also {
            assertTrue("no $ext sources under $dir: this guard must never silently scan nothing", it.isNotEmpty())
        }

    private fun iosBody(src: String, marker: String): String = src.substringAfter(marker).substringBefore("\n    }\n")

    @Test
    fun bothKeepTheSwitchInPlainStorage_defaultOff_neverLogged() {
        assertTrue(androidStore.contains("const val PREFS_NAME = \"plain_mode\""))
        assertTrue(androidStore.contains("private const val KEY_ON = \"on\""))
        assertTrue(androidStore.contains("getBoolean(KEY_ON, false)"))
        assertTrue(androidStore.contains("private val _enabled = MutableStateFlow(false)"))
        assertTrue(iosStore.contains("private static let storageKey = \"plain_mode_on\""))
        assertTrue(iosStore.contains("UserDefaults.standard.bool(forKey: Self.storageKey)"))
        assertEquals("plain_mode_on", IosKeyForPin.PLAIN_MODE)
        for (src in listOf(androidStore, iosStore)) {
            assertFalse(src.contains("platformLog"))
            assertFalse(src.contains("Log."))
            assertFalse(src.contains("print("))
            assertFalse("never vault state", src.contains("vault") || src.contains("KeyValueStore"))
        }
        // The relay theme is untouched by the switch: the store has no theme code.
        assertFalse(androidStore.contains("RunestoneThemeStore"))
        // Loaded before anything draws.
        val create = SourcePins.stripped(SourcePins.MAIN_ACTIVITY).substringAfter("override fun onCreate(")
        assertTrue(create.indexOf("PlainModeStore.load(this)") in 0 until create.indexOf("setContent {"))
    }

    @Test
    fun noRunestonePictureIsDecodedOrDrawnInPlainMode_onBothPlatforms() {
        // Android: every picture goes through runestonePainter, which answers an empty painter
        // before it touches the decoder.
        val painter = androidArt.substringAfter("fun runestonePainter(")
        assertTrue(painter.indexOf("if (!runestoneShown()) return") in 0 until painter.indexOf("RunestonePictures.bitmap("))
        assertTrue(androidArt.contains("fun runestoneShown(): Boolean = !PlainModeStore.enabled.collectAsState().value"))
        for (f in sources("androidApp/src/main/java", "kt")) {
            val text = SourcePins.stripped(f.relativeTo(repoRoot()).path)
            if (f.name != "RunestoneArt.kt") {
                assertFalse("${f.name} decodes a runestone picture around runestonePainter", text.contains("RunestonePictures.bitmap("))
            }
            assertFalse("${f.name} loads a runestone picture by resource", Regex("""R\.drawable\.runestone""").containsMatchIn(text))
        }
        // iOS: every picture goes through RunestonePictures.image, which answers an empty image
        // before the cache or the decoder.
        val image = iosPictures.substringAfter("static func image(")
        assertTrue(image.indexOf("if PlainModeStore.shared.enabled { return UIImage() }") in 0 until image.indexOf("cache.object("))
        for (f in sources("iosApp/iosApp", "swift")) {
            val text = SourcePins.stripped(f.relativeTo(repoRoot()).path)
            assertFalse("${f.name} loads a runestone picture around RunestonePictures.image", text.contains("UIImage(named: \"runestone"))
            if (f.name != "RunestoneLitMarker.swift") {
                assertFalse("${f.name} decodes a runestone picture itself", text.contains("Runestone/\" +"))
            }
        }
    }

    @Test
    fun everyScreenThatDrawsAPicture_followsTheSwitch_onBothPlatforms() {
        // A view that draws through RunestonePictures.image must observe the store so a flip
        // re-draws it (Android recomposes from the StateFlow read inside runestonePainter).
        for (f in sources("iosApp/iosApp", "swift")) {
            val text = SourcePins.stripped(f.relativeTo(repoRoot()).path)
            if (f.name == "RunestoneLitMarker.swift" || !text.contains("RunestonePictures.image(")) continue
            assertTrue("${f.name} draws a runestone but does not observe PlainModeStore",
                text.contains("@ObservedObject private var plain = PlainModeStore.shared"))
        }
        // The frames that only held a picture are not left empty.
        val about = SourcePins.stripped("androidApp/src/main/java/com/vg/run/AboutModal.kt")
        assertEquals(2, Regex("""runestoneShown\(\)""").findAll(about).count())
        assertTrue(SourcePins.stripped("androidApp/src/main/java/com/vg/run/ProtectionLevelScreen.kt")
            .contains("if (runestoneShown()) {\n                LevelRunestone(pos = pos)"))
        val iosList = SourcePins.stripped("iosApp/iosApp/ContactListView.swift")
        assertTrue(iosList.contains("if plain.enabled && page.kind != AboutPageKind.text {"))
        assertTrue(SourcePins.stripped("iosApp/iosApp/ProtectionLevelView.swift").contains("if !plain.enabled {"))
    }

    @Test
    fun bothEffectsDrawNothingInPlainMode() {
        val android = SourcePins.stripped("androidApp/src/main/java/com/vg/run/RunestoneEffects.kt")
        val fn = android.substringAfter("internal fun RunestoneEffects(")
        assertTrue(fn.indexOf("if (!runestoneShown()) return") in 0 until fn.indexOf("RunestoneThemeStore.choice.collectAsState()"))
        val ios = iosEffects.substringAfter("struct RunestoneEffects: View")
        assertTrue(ios.contains("@ObservedObject private var plain = PlainModeStore.shared"))
        assertTrue(ios.contains("if !plain.enabled && (theme.choice.snowfall || theme.choice.flame || theme.choice.candles) {"))
    }

    @Test
    fun bothForgetTheSwitch_inTheWipePath() {
        val wipe = SourcePins.stripped(SourcePins.WIPE_ROUTINE)
        assertTrue(wipe.contains("PlainModeStore.PREFS_NAME,"))
        assertTrue(wipe.contains("PlainModeStore.forget()"))
        // In memory only: the wipe has deleted the file, and a prefs write would put an empty one back.
        val forget = androidStore.substringAfter("fun forget()").substringBefore("private fun prefs(")
        assertTrue(forget.contains("_enabled.value = false"))
        assertFalse(forget.contains("prefs(") || forget.contains("edit()") || forget.contains("commit()"))
        assertTrue(iosBody(iosStore, "func forget()").contains("UserDefaults.standard.removeObject(forKey: Self.storageKey)"))
        val state = SourcePins.stripped("iosApp/iosApp/AppState.swift")
        assertTrue(state.substringAfter("private func clearWipeResidue()").contains("PlainModeStore.shared.forget()"))
    }

    @Test
    fun theFaceIsNamedInOnePlacePerPlatform() {
        // Android: MetamorphousFamily is private to Type.kt and only runeFamily reads it.
        for (f in sources("androidApp/src/main/java", "kt")) {
            val text = SourcePins.stripped(f.relativeTo(repoRoot()).path)
            if (f.name != "Type.kt") assertFalse("${f.name} names MetamorphousFamily", text.contains("MetamorphousFamily"))
            assertFalse("${f.name} reads the font resource", f.name != "Type.kt" && text.contains("R.font.metamorphous"))
        }
        assertTrue(androidType.contains("private val MetamorphousFamily"))
        assertEquals(2, Regex("""MetamorphousFamily""").findAll(androidType).count())
        assertTrue(androidType.contains("fun runeFamily(plain: Boolean): FontFamily = if (plain) FontFamily.Default else MetamorphousFamily"))
        val theme = SourcePins.stripped("androidApp/src/main/java/com/vg/run/ui/theme/Theme.kt")
        assertTrue(theme.contains("PlainModeStore.enabled.collectAsState().value"))
        assertTrue(theme.contains("typography = remember(plain) { runTypography(plain) }"))
        // iOS: the name is one constant in RuneFace; nothing else builds a Metamorphous font.
        var literals = 0
        for (f in sources("iosApp/iosApp", "swift")) {
            val text = SourcePins.stripped(f.relativeTo(repoRoot()).path)
            literals += Regex("\"Metamorphous\"").findAll(text).count()
            assertFalse("${f.name} builds a Metamorphous font itself", f.name != "UIComponents.swift" && text.contains("Metamorphous\""))
        }
        assertEquals(1, literals)
        assertTrue(iosComponents.contains("private static let name = \"Metamorphous\""))
        assertTrue(iosComponents.contains("if PlainModeStore.shared.enabled { return UIFont.systemFont(ofSize: size) }"))
        // The rune* statics are computed, so a flip is not stuck on the first read.
        assertFalse(Regex("""static let rune(LargeTitle|Title|Title2|Title3|Headline|Body|Callout|Subheadline|Footnote|Caption|Caption2)\b""")
            .containsMatchIn(iosComponents))
        // The app-wide default face follows the switch.
        val app = SourcePins.stripped("iosApp/iosApp/RunApp.swift")
        assertTrue(app.contains("@ObservedObject private var plainMode = PlainModeStore.shared"))
    }

    @Test
    fun theSwitchRowIsInTheSettingsOnBothPlatforms_nextToLanguage() {
        val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
        val language = list.indexOf("testTag(\"menu_language\")")
        val row = list.indexOf("testTag(\"settings_plain_mode\")")
        assertTrue(language in 0 until row)
        assertTrue(row < list.indexOf("testTag(\"menu_about\")"))
        assertTrue(list.contains("PlainModeStore.set(context, !plainMode)"))
        val ios = SourcePins.stripped("iosApp/iosApp/ContactListView.swift")
        val iLanguage = ios.indexOf("\"menu_language\") { pick(.language) }")
        val iRow = ios.indexOf("                    plainModeRow\n")
        assertTrue(iLanguage in 0 until iRow)
        assertTrue(iRow < ios.indexOf("\"menu_about\") { pick(.about) }"))
        assertTrue(ios.contains(".accessibilityIdentifier(\"settings_plain_mode\")"))
        assertTrue(ios.contains("set: { PlainModeStore.shared.set($0) }"))
    }

    @Test
    fun bothChats_sayRelayNotReachable_onlyInPlainMode_withTheExistingString() {
        for ((path, reach) in listOf(
            SourcePins.CONVERSATION_SCREEN to "isRelayReachable",
            SourcePins.GROUP_CONVERSATION_SCREEN to "isRelayReachable",
        )) {
            val text = SourcePins.stripped(path)
            val at = text.indexOf("if (!runestoneShown() && !$reach) {")
            assertTrue("$path needs the plain-mode relay line", at >= 0)
            assertTrue(text.substring(at, at + 200).contains("stringResource(R.string.connect_relay_phase)"))
            assertTrue(text.substring(at).contains("testTag(\"plain_mode_relay_line\")"))
        }
        for (path in listOf("iosApp/iosApp/ConversationView.swift", "iosApp/iosApp/GroupViews.swift")) {
            val text = SourcePins.stripped(path)
            val line = text.substringAfter("private var plainRelayLine: some View {")
            assertTrue(line.contains("if plain.enabled && !appState.isRelayReachable {"))
            assertTrue(line.substringBefore("}\n    }").contains("Text(L10n.connectRelayPhase)"))
            assertTrue(text.contains("                plainRelayLine\n") || text.contains("            plainRelayLine\n"))
        }
    }

    @Test
    fun theStartDestinationIsDecidedOncePerComposition() {
        // Failure this holds: the RunTheme content recomposes for unrelated reasons (plain mode flips
        // the typography; the lock countdown ticks). After a FRESH set-up in the same process
        // isConfigured() has turned true, so an unremembered expression went SETUP -> PIN, NavHost
        // rebuilt its graph with the new startDestination and threw the unlocked session to the PIN
        // screen the moment the user tapped the Plain mode row.
        val main = SourcePins.stripped(SourcePins.MAIN_ACTIVITY)
        val at = main.indexOf("val startDestination = remember {")
        assertTrue("startDestination must be remembered", at >= 0)
        val block = main.substring(at, main.indexOf("RunNavHost(", at))
        assertTrue(block.contains("viewModel.vaultSelector.isConfigured() || viewModel.vaultSelector.vaultFileExists()"))
        assertTrue(block.contains("Routes.PIN") && block.contains("Routes.SETUP"))
        assertFalse("no unremembered startDestination", Regex("""val startDestination = if""").containsMatchIn(main))
    }

    @Test
    fun theAndroidRowCarriesSwitchSemantics_andTheIosRowTogglesOnTheWholeRow() {
        val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
        val row = list.substring(list.indexOf("testTag(\"settings_plain_mode\")"))
            .substringBefore("DropdownMenuItem(")
        assertTrue(row.contains("role = Role.Switch"))
        assertTrue(row.contains("toggleableState = ToggleableState(plainMode)"))
        val ios = SourcePins.stripped("iosApp/iosApp/ContactListView.swift")
        val iosRow = ios.substringAfter("private var plainModeRow: some View {").substringBefore("private func settingsRow(")
        assertTrue(iosRow.contains("Toggle(isOn:"))
        assertTrue(iosRow.contains(".frame(maxWidth: .infinity, alignment: .leading)"))
        assertTrue(iosRow.contains(".contentShape(Rectangle())"))
        assertTrue(iosRow.contains(".onTapGesture { PlainModeStore.shared.set(!plain.enabled) }"))
        assertTrue(iosRow.contains("Image(systemName: \"textformat\")"))
        // Rows already on screen redraw at once: every row / banner struct observes the store.
        for (n in listOf("RelayConnectingCaption", "ContactRow", "GroupInviteListRow", "ReferralOfferListRow",
            "PendingAnswerRowBody", "GroupListRow", "RepairBanner", "OlderPairingBannerRow", "EditMnemonicView")) {
            assertTrue("$n must observe PlainModeStore",
                ios.substringAfter("private struct $n: View {\n").startsWith("    @ObservedObject private var plain = PlainModeStore.shared"))
        }
    }

    @Test
    fun theConnectionTextIsCentred_inPlainMode_onBothPlatforms() {
        // Android: the pre-connect / empty column drops the stone-foot spacers and centres its group.
        val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
        val col = list.substringAfter("val plainCentred = !runestoneShown()").substringBefore("// Contacts-present case")
        assertTrue(col.contains("verticalArrangement = if (plainCentred) Arrangement.Center else Arrangement.Top"))
        assertTrue(col.contains("if (!plainCentred) Spacer(\n                        Modifier.height(\n                            (stoneBottom"))
        assertTrue(col.contains("if (plainCentred) RunestoneGeometry.BELOW_RING_GAP.dp"))
        assertTrue(col.contains("if (!plainCentred) Spacer(Modifier.weight(1f))"))
        // The ids stay.
        for (tag in listOf("empty_add_contact_button", "tor_progress_caption", "relay_reconnect_button", "tor_stalled_hint")) {
            assertTrue(tag, col.contains("testTag(\"$tag\")"))
        }
        // iOS: a flexible spacer replaces the fixed one above, the ring gap is dropped, the trailing spacer stays.
        val ios = SourcePins.stripped("iosApp/iosApp/ContactListView.swift").substringAfter("private var emptyState: some View {")
            .substringBefore("// MARK: - Relay trouble banner")
        assertTrue(ios.contains("if plain.enabled { Spacer() } else { Spacer().frame(height: Self.belowStoneSpacer) }"))
        assertTrue(ios.contains("plain.enabled ? 0 : Self.belowRingSpacer(buttonShown: listRevealed)"))
        assertTrue(ios.contains("            Spacer()\n        }\n        .frame(maxWidth: .infinity, maxHeight: .infinity)"))
        // No other screen places text with the stone geometry.
        for (f in sources("androidApp/src/main/java", "kt") + sources("iosApp/iosApp", "swift")) {
            if (f.name == "ContactListScreen.kt" || f.name == "ContactListView.swift") continue
            assertFalse("${f.name} uses the stone geometry", SourcePins.stripped(f.relativeTo(repoRoot()).path).contains("RunestoneGeometry"))
        }
    }

    @Test
    fun theAndroidPlainModeRow_isAOneLineLabel_theIosRowKeepsItsDescription() {
        val list = SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN)
        assertFalse(list.contains("settings_plain_mode_description"))
        assertTrue(list.contains("text = { Text(stringResource(R.string.settings_plain_mode), color = RunWhite) },"))
        assertTrue(SourcePins.stripped("iosApp/iosApp/ContactListView.swift").contains("L10n.settingsPlainModeDescription"))
    }

    @Test
    fun theHowRunWorksCarousel_leavesOutTheTwoRunestonePages_inPlainMode_onBothPlatforms() {
        val common = SourcePins.stripped("shared/src/commonMain/kotlin/com/vg/run/AboutContent.kt")
        assertTrue(common.contains("fun pagesFor(plainMode: Boolean): List<AboutPage>"))
        val about = SourcePins.stripped("androidApp/src/main/java/com/vg/run/AboutModal.kt")
        assertTrue(about.contains("AboutContent.pagesFor(plain)"))
        assertTrue(about.contains("rememberPagerState(pageCount = { pages.size })"))
        assertTrue(about.contains("pages.getOrNull(index) ?: return@HorizontalPager"))
        assertTrue(about.contains("pages.indices.forEach"))
        assertFalse("no direct read of the full list", Regex("""AboutContent\.pages\b""").containsMatchIn(about))
        val ios = SourcePins.stripped("iosApp/iosApp/ContactListView.swift")
        val view = ios.substringAfter("struct AboutView: View {").substringBefore("struct AboutInfoView")
        assertTrue(view.contains("AboutContent.shared.pagesFor(plainMode: plain.enabled)"))
        assertTrue(view.contains(".onChange(of: plain.enabled) { _ in selection = min(selection, pages.count - 1) }"))
        assertFalse(view.contains("AboutContent.shared.pages\n"))
    }

    /** The shared key, read through the real constant so a rename in commonMain fails here too. */
    private object IosKeyForPin {
        val PLAIN_MODE: String = IosUserDefaultsKeys.PLAIN_MODE
    }
}
