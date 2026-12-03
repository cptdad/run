package com.vg.run

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Compose publishes a `KeyboardType.Password` text field to the system Autofill
 * service as a saveable password (its plaintext is the autofill value in a save
 * request). The vault passphrase, the recovery code and the MAXIMUM composers all
 * use that keyboard type, so every window of the app must opt out of Autofill:
 * a password manager must never hold the vault credential.
 *
 * SOURCE-LEVEL (the opt-out is a property of live windows this JVM tier cannot
 * build): the Activity window opts out in `MainActivity.onCreate` before any
 * content is set, and every separate-window surface (Dialog, Popup, DropdownMenu,
 * ModalBottomSheet, AlertDialog, ...) opts out at its content root, either through
 * `keepUnlockedOnInteraction()` (which calls the helper) or by calling
 * `ExcludeWindowFromAutofill()` directly (the lock countdown must not reset the
 * idle clock). Every production source dir of the app is scanned. Comment-stripped,
 * so prose cannot satisfy the guard.
 */
class AutofillOptOutSourceTest {

    // Every composable that opens its own window. Names are matched as bare calls
    // (`ExposedDropdownMenu(` is its own entry; `AlertDialog(` never matches `Dialog(`).
    // A call with only its trailing lambda (`Popup { ... }`) is a call too.
    private val windowCall = Regex(
        "(?<![A-Za-z0-9_.])(Dialog|Popup|AlertDialog|BasicAlertDialog|DropdownMenu|ExposedDropdownMenu|" +
            "ModalBottomSheet|DatePickerDialog|TimePickerDialog)\\s*([({])",
    )

    private val optOut = "importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS"

    private fun main(name: String): String =
        stripComments(File(repoRoot(), "androidApp/src/main/java/com/vg/run/$name").readText())

    @Test
    fun activityWindow_optsOutBeforeAnyContent() {
        val src = main("MainActivity.kt")
        val onCreate = braceBody(src, src.indexOf('{', src.indexOf("override fun onCreate(")))
        val at = onCreate.indexOf("window.decorView.$optOut")
        val contentAt = onCreate.indexOf("setContent {")
        assertTrue("MainActivity.onCreate must set window.decorView.$optOut", at >= 0)
        assertTrue("the opt-out must come before setContent", contentAt > at)
    }

    @Test
    fun everyDialogWindow_optsOutThroughTheSharedRootModifier() {
        val src = main("DialogInteraction.kt")
        val funnelAt = src.indexOf("fun Modifier.keepUnlockedOnInteraction()")
        val funnel = braceBody(src, src.indexOf('{', funnelAt))
        assertTrue(
            "keepUnlockedOnInteraction() must call ExcludeWindowFromAutofill()",
            funnel.contains("ExcludeWindowFromAutofill()"),
        )
        val helperAt = src.indexOf("fun ExcludeWindowFromAutofill()")
        assertTrue("ExcludeWindowFromAutofill must exist", helperAt >= 0)
        assertTrue(
            "ExcludeWindowFromAutofill must set the window root's $optOut",
            braceBody(src, src.indexOf('{', helperAt)).contains("view.rootView.$optOut"),
        )
    }

    @Test
    fun everySeparateWindowSurface_optsOutAtItsContentRoot() {
        val offenders = mutableListOf<String>()
        var seen = 0
        productionKotlin().forEach { f ->
            val src = stripComments(f.readText())
            for (m in windowCall.findAll(src)) {
                val before = src.substring(maxOf(0, m.range.first - 4), m.range.first)
                if (before.endsWith("fun ")) continue
                seen++
                val line = src.substring(0, m.range.first).count { it == '\n' } + 1
                val lambdaOpen = if (m.groupValues[2] == "{") m.range.last else {
                    val argsClose = matchingParen(src, m.range.last)
                    val open = src.indexOf('{', argsClose)
                    if (open < 0 || src.substring(argsClose + 1, open).isNotBlank()) {
                        offenders += "${f.name}:$line (no trailing content lambda)"
                        continue
                    }
                    open
                }
                val body = braceBody(src, lambdaOpen, includeBraces = false)
                if (!body.contains("keepUnlockedOnInteraction()") && !body.contains("ExcludeWindowFromAutofill()")) {
                    offenders += "${f.name}:$line ${m.groupValues[1]}"
                }
            }
        }
        // 8 Dialog windows (incl. LockCountdownOverlay) + the settings DropdownMenu.
        assertTrue("the scan must see the app's separate windows (saw $seen)", seen >= 9)
        assertTrue(
            "every separate-window surface must call keepUnlockedOnInteraction() or " +
                "ExcludeWindowFromAutofill() in its content lambda. Missing: $offenders",
            offenders.isEmpty(),
        )
    }

    @Test
    fun helperIsReachableFromTheCountdownAndTheMenu() {
        // The two surfaces the Dialog/Popup idle-clock sweep cannot cover.
        assertTrue(
            "LockCountdownOverlay must opt its window out",
            functionBody(main("MainActivity.kt"), "fun LockCountdownOverlay(")
                .contains("ExcludeWindowFromAutofill()"),
        )
        val menu = main("ContactListScreen.kt")
        val at = menu.indexOf("DropdownMenu(")
        assertTrue("ContactListScreen must host the settings DropdownMenu", at >= 0)
        assertTrue(
            "the settings DropdownMenu must opt its popup out",
            braceBody(menu, menu.indexOf('{', matchingParen(menu, at + "DropdownMenu".length)), false)
                .contains("ExcludeWindowFromAutofill()"),
        )
    }

    @Test
    fun noFieldOptsBackIn() {
        // A per-field autofill hint or content type would be a deliberate request to
        // be filled; nothing in the app may ask for that.
        val optIn = Regex("""\b(ContentType\.|autofillHints|IMPORTANT_FOR_AUTOFILL_YES|AutofillManager)""")
        val files = productionKotlin()
        assertTrue("the scan must see production sources", files.size > 50)
        val offenders = files
            .filter { optIn.containsMatchIn(stripComments(it.readText())) }
            .map { it.path.substringAfter("androidApp/src/") }
        assertTrue("no source may opt a field back into Autofill: $offenders", offenders.isEmpty())
    }

    /**
     * Every .kt file of every PRODUCTION source set under androidApp/src (main, google,
     * foss, debug, release, and any flavour/build-type dir added later, in either
     * `java` or `kotlin`); the test and instrumented-test sets are excluded.
     */
    private fun productionKotlin(): List<File> {
        val srcRoot = File(repoRoot(), "androidApp/src")
        val sets = srcRoot.listFiles { f -> f.isDirectory }.orEmpty()
            .filter { !it.name.startsWith("test") && !it.name.startsWith("androidTest") }
        assertTrue("androidApp/src/main must be among the scanned sets", sets.any { it.name == "main" })
        return sets.flatMap { set ->
            set.walkTopDown().filter { it.isFile && it.extension == "kt" }.toList()
        }
    }

    private fun matchingParen(src: String, open: Int): Int {
        var depth = 0
        var i = open
        while (i < src.length) {
            when (src[i]) {
                '"' -> { // skip a string literal so a paren inside it cannot unbalance the scan
                    i++
                    while (i < src.length && src[i] != '"') { if (src[i] == '\\') i++; i++ }
                }
                '(' -> depth++
                ')' -> { depth--; if (depth == 0) return i }
            }
            i++
        }
        throw AssertionError("unbalanced parentheses from $open")
    }
}
