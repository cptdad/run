package com.vg.run

import java.io.File
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The iPhone app keeps its content out of a manual screenshot and a screen recording
 * (owner order for 3.0, the iPhone sibling of FLAG_SECURE in the Android release build):
 * every app window's layer is moved under the content layer of a secure text field
 * (`iosApp/iosApp/ScreenshotProtection.swift`). These pins hold:
 *
 *  - a release build always wants the block and has no way to turn it off;
 *  - a debug build leaves it off unless launched with `--test-screenshot-block`
 *    (the e2e suites take and compare screenshots), and `--disable-capture-protection`
 *    still turns every capture defence off, debug only;
 *  - ONE Bool (`blocksScreenshots`) says whether the block is in place, and both the
 *    local "screenshot saved to Photos" warning and the notice to the contact are
 *    skipped while it is true (the picture then holds none of the app's content);
 *  - the fallback: a field or window of an unexpected shape turns the block off and
 *    leaves the detection as before;
 *  - public API only (no key-value writes, no selector or class-name strings).
 *
 * Comments are stripped first so prose cannot satisfy a check.
 *
 * SOURCE-LEVEL: whether iOS really leaves the window out of a screenshot needs a
 * physical iPhone (the simulator's capture path is not the phone's); this JVM tier
 * only holds the wiring together.
 */
class IosScreenshotBlockSourceTest {

    private val ios = "iosApp/iosApp/"
    private val protection = SourcePins.stripped(ios + "ScreenshotProtection.swift")
    private val appState = stripComments(iosAppStateSources())
    private val flat = protection.replace(Regex("\\s+"), " ")

    /** True if [at] sits inside the active branch of an `#if DEBUG` block. */
    private fun insideDebugBranch(src: String, at: Int): Boolean {
        val ifDebug = src.lastIndexOf("#if DEBUG", at)
        return ifDebug >= 0 &&
            ifDebug > src.lastIndexOf("#endif", at) &&
            ifDebug > src.lastIndexOf("#else", at)
    }

    @Test
    fun release_alwaysWantsTheBlock_withNoWayToTurnItOff() {
        val read = protection.indexOf(
            "let buildWantsBlock = ProcessInfo.processInfo.arguments.contains(\"--test-screenshot-block\")",
        )
        assertTrue("the debug switch is read where the build decides", read >= 0)
        val elseAt = protection.indexOf("#else", read)
        val endAt = protection.indexOf("#endif", read)
        assertTrue(elseAt in read until endAt)
        assertEquals(
            "the release branch is a constant true",
            "let buildWantsBlock = true",
            protection.substring(elseAt + "#else".length, endAt).trim(),
        )
        // The one place the decision is made, once, from the build and the field's shape.
        assertEquals(
            listOf("blockWanted = false", "blockWanted = buildWantsBlock && Self.secureFieldHasExpectedShape()"),
            Regex("""\bblockWanted = [^\n]*""").findAll(protection).map { it.value.trim() }.toList(),
        )
        // Nothing stored that a later launch could read to switch it off.
        for (forbidden in listOf("UserDefaults", "KeyValueStore", "@AppStorage")) {
            assertFalse("ScreenshotProtection must not read a stored switch (`$forbidden`)", protection.contains(forbidden))
        }
    }

    @Test
    fun debug_isOffByDefault_andBothTestSwitchesAreDebugOnly() {
        for (arg in listOf("\"--test-screenshot-block\"", "\"--disable-capture-protection\"")) {
            val at = protection.indexOf(arg)
            assertTrue("$arg is read", at >= 0)
            assertTrue("$arg is read inside #if DEBUG", insideDebugBranch(protection, at))
            assertEquals("$arg is read once", 1, protection.split(arg).size - 1)
        }
        // The hatch returns before the block is decided, so it turns the block off too.
        assertTrue(
            protection.indexOf("\"--disable-capture-protection\"") < protection.indexOf("blockWanted = buildWantsBlock"),
        )
        // Neither switch is read anywhere else in the iPhone app.
        val elsewhere = File(repoRoot(), ios).walkTopDown()
            .filter { it.isFile && it.extension == "swift" && it.name != "ScreenshotProtection.swift" }
            .filter { stripComments(it.readText()).contains("--test-screenshot-block") }
            .map { it.name }.toList()
        assertEquals(emptyList<String>(), elsewhere)
    }

    @Test
    fun oneBool_isLive_andFalseWhenNotWantedOrFailed() {
        val bool = functionBody(protection, "var blocksScreenshots: Bool", "ScreenshotProtection")
            .replace(Regex("\\s+"), " ")
        assertTrue(bool.contains("guard blockWanted, !blockFailed else { return false }"))
        assertTrue(bool.contains("return windows.allSatisfy { isBlockIntact(on: \$0) }"))
        // Every way the install can go wrong ends the block for the process.
        val notInPlace = functionBody(protection, "private func blockNotInPlace(", "ScreenshotProtection")
        assertTrue(notInPlace.contains("blockFailed = true"))
        // The install never runs for a build that does not want it.
        val apply = functionBody(protection, "private func applyBlock(to window: UIWindow)", "ScreenshotProtection")
            .replace(Regex("\\s+"), " ")
        assertTrue(apply.contains("guard blockWanted, !blockFailed,"))
        // Every newly visible window, and the first one, get it.
        assertTrue(flat.contains("forName: UIWindow.didBecomeVisibleNotification"))
        assertTrue(flat.contains("self?.applyBlock(to: window)"))
    }

    @Test
    fun theWarningAndTheNotice_areSkippedWhileTheBlockIsInPlace() {
        assertTrue(
            "the local warning waits on the one Bool",
            flat.contains(
                "forName: UIApplication.userDidTakeScreenshotNotification, object: nil, queue: .main " +
                    ") { [weak self] _ in guard let self, !self.blocksScreenshots else { return } self.showScreenshotWarning() }",
            ),
        )
        assertEquals("the warning has one caller", 1, protection.split("showScreenshotWarning()").size - 2)

        val taken = functionBody(appState, "private func screenshotTaken()", "AppState").replace(Regex("\\s+"), " ")
        assertTrue(
            "the notice to the contact waits on the same Bool, first",
            taken.startsWith("{ guard !ScreenshotProtection.shared.blocksScreenshots else { return } guard isUnlocked,"),
        )
        // The notice has no other way out: one screenshot observer in the AppState sources,
        // and it calls screenshotTaken.
        assertEquals(1, appState.split("UIApplication.userDidTakeScreenshotNotification").size - 1)
        assertTrue(appState.replace(Regex("\\s+"), " ").contains("MainActor.assumeIsolated { self?.screenshotTaken() }"))
        // No other iPhone source reacts to a screenshot.
        val observers = File(repoRoot(), ios).walkTopDown()
            .filter { it.isFile && it.extension == "swift" }
            .filter { stripComments(it.readText()).contains("userDidTakeScreenshotNotification") }
            .map { it.name }.sorted().toList()
        assertEquals(listOf("AppState.swift", "ScreenshotProtection.swift"), observers)
    }

    @Test
    fun publicApiOnly() {
        for (forbidden in listOf(
            "setValue(", "value(forKey", "NSSelectorFromString", "NSClassFromString", "#selector",
            ".perform(", "String(describing: type(of", "\"_UI", "dlsym", "unsafeBitCast",
        )) {
            assertFalse("ScreenshotProtection must use public API only (`$forbidden`)", protection.contains(forbidden))
        }
        // The shape check is structural: the first subview of a secure field, nothing named.
        val shape = functionBody(protection, "private static func contentLayer(of field: UITextField)", "ScreenshotProtection")
        assertTrue(shape.contains("field.subviews.first"))
    }

    @Test
    fun theOwnKeysAreCoveredToo_failSoft_andCountInTheOneBool() {
        val keys = SourcePins.stripped(ios + "OwnKeysInput.swift")
        val flatKeys = keys.replace(Regex("\\s+"), " ")
        // The keys' hosting view is a real SUBVIEW of the content view of a secure text field
        // that is a subview of the input view: the view tree and the layer tree agree, so
        // UIKit re-adding the shared input view needs no repair. Nothing is moved at layer level.
        assertTrue(flatKeys.contains("if let canvas = ScreenshotProtection.shared.secureCanvas(for: keysField) {"))
        assertTrue(flatKeys.contains("addSubview(keysField) canvas.addSubview(host.view) self.canvas = canvas } else { addSubview(host.view) }"))
        assertTrue(flatKeys.contains("ScreenshotProtection.shared.registerOwnKeys(container: self, field: keysField, content: host.view)"))
        assertEquals("the keys are placed once, when built", 1, keys.split("secureCanvas(for:").size - 1)
        for (forbidden in listOf("addSublayer", "insertSublayer", "removeFromSuperlayer", "coverOwnKeys")) {
            assertFalse("no layer re-parenting for the keys (`$forbidden`)", keys.contains(forbidden) || protection.contains("func $forbidden"))
        }
        // No constraint ties the hosted view to the input view (UIKit threw "outside the
        // subtree" when it re-added the input view): frames, and the input view's own
        // intrinsic height.
        assertFalse(keys.contains("NSLayoutConstraint"))
        assertFalse(keys.contains("Anchor.constraint"))
        assertFalse(keys.contains("sizingOptions"))
        assertTrue(keys.contains("host.view.translatesAutoresizingMaskIntoConstraints = true"))
        assertTrue(keys.contains("override var intrinsicContentSize: CGSize"))
        val layout = functionBody(keys, "override func layoutSubviews()", "OwnKeysInputView").replace(Regex("\\s+"), " ")
        assertTrue("field, content view and keys are framed on every layout", layout.contains("keysField.frame = rect") &&
            layout.contains("canvas.frame = rect") && layout.contains("view.frame = rect"))
        // The carrier field is only a container: never focused, no text or clear button, its
        // subtree stays reachable for VoiceOver (the field itself is not an element).
        val field = functionBody(keys, "private final class KeysSecureField: UITextField", "KeysSecureField")
        assertTrue(field.contains("override var canBecomeFirstResponder: Bool { false }"))
        assertTrue(field.contains("isAccessibilityElement = false"))
        assertTrue(field.contains("accessibilityElementsHidden = false"))
        assertTrue(field.contains("clearButtonMode = .never"))
        // The mechanism: same secure field and shape check; fail soft = nil, keys shown normally.
        val canvas = functionBody(protection, "func secureCanvas(for field: UITextField)", "ScreenshotProtection")
            .replace(Regex("\\s+"), " ")
        assertTrue(canvas.contains("guard blockWanted, !blockFailed else { return nil }"))
        assertTrue(canvas.contains("field.isSecureTextEntry = true"))
        assertTrue(canvas.contains("Self.contentLayer(of: field) != nil"))
        assertTrue(canvas.contains("return nil"))
        assertFalse("a keys failure never turns the window block off", canvas.contains("blockFailed = true"))
        // Keys on screen and not inside a secure field: the one Bool is false (warning and notice stay).
        val intact = functionBody(protection, "private func isOwnKeysBlockIntact()", "ScreenshotProtection")
            .replace(Regex("\\s+"), " ")
        assertTrue(intact.contains("field.superview === container") && intact.contains("content.superview === canvas"))
        val bool = functionBody(protection, "var blocksScreenshots: Bool", "ScreenshotProtection")
            .replace(Regex("\\s+"), " ")
        assertTrue(bool.contains("keys.window != nil, !isOwnKeysBlockIntact() { return false }"))
        assertFalse(keys.contains("UIRemoteKeyboard"))
    }

    @Test
    fun theBlockStartsWithTheApp() {
        val runApp = SourcePins.stripped(ios + "RunApp.swift")
        val init = functionBody(runApp, "    init() {", "RunApp")
        assertTrue(init.contains("ScreenshotProtection.shared.enable()"))
        assertTrue(
            "after the bridges (the fallback writes to the shared log buffer)",
            init.indexOf("AppState.registerBridges()") in 0 until init.indexOf("ScreenshotProtection.shared.enable()"),
        )
    }
}
