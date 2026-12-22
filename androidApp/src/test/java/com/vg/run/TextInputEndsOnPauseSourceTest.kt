package com.vg.run

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The focused text field must lose focus when the app is PAUSED. Otherwise the system's
 * keyboard manager (one object per process) keeps that field's input connection after the
 * Activity is destroyed, and through it the whole destroyed screen with the texts it
 * showed stays reachable for as long as the process lives. Proven on a phone with heap
 * dumps (2026-12-17): held with a conversation open at teardown, gone with this in place;
 * doing it at stop instead changed nothing. This pins the wiring; the proof is the
 * device measurement (e2e-tests/tests/adhoc/forensic-residue.cross.spec.ts).
 */
class TextInputEndsOnPauseSourceTest {
    private val src = File("src/main/java/com/vg/run/MainActivity.kt").readText()

    @Test
    fun `onPause ends the text input, before any early return, and never on a configuration change`() {
        val onPause = src.substringAfter("override fun onPause() {").substringBefore("\n    }\n")
        val call = onPause.indexOf("if (!isChangingConfigurations) endTextInputOnPause()")
        assertTrue("onPause must end the text input unless the configuration is changing", call >= 0)
        assertTrue("it must run before onPause can return early", !onPause.substring(0, call).contains("return"))
    }

    @Test
    fun `ending the text input clears the focus of the focused view`() {
        val body = src.substringAfter("private fun endTextInputOnPause() {").substringBefore("\n    }\n")
        assertTrue(body.contains("currentFocus?.clearFocus()"))
    }

    @Test
    fun `every dialog gives up the keyboard on pause too, since a dialog is its own window`() {
        val dialog = File("src/main/java/com/vg/run/RuneDialog.kt").readText()
        val body = dialog.substringAfter("fun RuneDialog(").substringAfter("    Dialog(")
        assertTrue("RuneDialog's content must start with EndTextInputOnPause()",
            body.substringAfter(") {").trimStart().lines().first { !it.trimStart().startsWith("//") }.trim() == "EndTextInputOnPause()")
        val effect = File("src/main/java/com/vg/run/EndTextInputOnPause.kt").readText()
        assertTrue(effect.contains("Lifecycle.Event.ON_PAUSE") && effect.contains("focusManager.clearFocus(force = true)"))
        assertTrue(effect.contains("isChangingConfigurations != true"))
        // Every raw Dialog( outside RuneDialog must call it itself, field or no field today.
        File("src/main/java/com/vg/run").walkTopDown().filter { it.extension == "kt" && it.name != "RuneDialog.kt" }.forEach { f ->
            val text = f.readText()
            // Any call of the platform Dialog, whatever its argument layout; not RuneDialog( or a fun named …Dialog(.
            val dialogs = text.lines().filter { !it.trimStart().startsWith("//") && !it.trimStart().startsWith("*") }
                .sumOf { Regex("(?<![A-Za-z0-9_.])Dialog\\(").findAll(it).count() }
            val calls = Regex("(?m)^\\s+EndTextInputOnPause\\(\\)").findAll(text).count()
            assertTrue("${f.name}: $dialogs raw Dialog( but $calls EndTextInputOnPause()", calls == dialogs)
        }
    }

    @Test
    fun `it is not done at stop, where it was measured to be too late`() {
        val onStop = src.substringAfter("override fun onStop() {").substringBefore("\n    }\n")
        assertTrue(!onStop.contains("clearFocus") && !onStop.contains("endTextInputOnPause"))
    }
}
