package com.vg.run

import android.content.Context
import android.os.Handler
import android.os.Looper
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.AndroidClipboard
import androidx.compose.ui.platform.ClipEntry
import androidx.compose.ui.platform.Clipboard
import androidx.compose.ui.platform.LocalClipboard
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import kotlinx.coroutines.CompletableDeferred

/**
 * Copy and Cut in a message composer ask first (owner order 2026-12-16): the system
 * clipboard is outside Rún, so a draft placed there is out of reach of the lock and
 * the wipe. Nothing is written to the clipboard before the user says Continue.
 *
 * The hook is the field's [Clipboard], not its menu: the long-press menu, a keyboard's
 * Ctrl+C / Ctrl+X, the keyboard app's own copy key and the accessibility actions all
 * end in `setClipEntry`.
 *
 * [content] gets the `onValueChange` to hand to the text field. It must be used:
 * Compose's Cut removes the text from the field BEFORE it reaches the clipboard, so
 * a "Cancel" has to put it back, and this is how the removed text is known.
 *
 * iOS twin: `ComposerTextField` + `draftCopyWarning` (UIComponents.swift).
 */
@Composable
internal fun DraftCopyWarning(
    text: String,
    onTextChange: (String) -> Unit,
    content: @Composable (onValueChange: (String) -> Unit) -> Unit,
) {
    val context = LocalContext.current
    val platform = LocalClipboard.current
    val currentText by rememberUpdatedState(text)
    val setText by rememberUpdatedState(onTextChange)
    val gate = remember {
        val main = Handler(Looper.getMainLooper())
        DraftCopyGate(runLater = { main.post(it) })
    }
    val guarded = remember(platform, context) { WarnedClipboard(platform, context, gate) }

    CompositionLocalProvider(LocalClipboard provides guarded) {
        content { new ->
            gate.textChanged(before = currentText, after = new)
            setText(new)
        }
    }

    gate.pending?.let { request ->
        val cancel = {
            // Only while the field still holds what the Cut left: never over newer text.
            request.cut?.let { if (currentText == it.after) setText(it.before) }
            request.answer(false)
        }
        RuneDialog(
            onDismissRequest = cancel,
            title = stringResource(R.string.conversation_copy_warning_title),
            message = stringResource(R.string.conversation_copy_warning_body),
            testTag = "draft_copy_warning",
            actions = listOf(
                runeSecondary(stringResource(R.string.common_cancel), testTag = "draft_copy_cancel", onClick = cancel),
                RuneDialogAction(
                    label = stringResource(R.string.common_continue),
                    testTag = "draft_copy_continue",
                    onClick = { request.answer(true) },
                ),
            ),
        )
    }
}

/** The question on screen, and what a Cut took out of the field. Main thread only. */
internal class DraftCopyGate(private val runLater: (() -> Unit) -> Unit) {

    class Cut(val before: String, val after: String)

    class Request(val cut: Cut?) {
        private val result = CompletableDeferred<Boolean>()
        fun answer(copy: Boolean) { result.complete(copy) }
        suspend fun await(): Boolean = result.await()
    }

    var pending by mutableStateOf<Request?>(null)
        private set

    // The latest change, known only until the main thread's current step is over. A Cut
    // changes the text and writes the clipboard in ONE step, so a change still known when
    // the clipboard is asked for is that Cut; a Copy changes nothing. An earlier edit has
    // been forgotten by then, so cancelling a Copy never brings deleted text back.
    private var change: Cut? = null

    fun textChanged(before: String, after: String) {
        val c = Cut(before, after)
        change = c
        runLater { if (change === c) change = null }
    }

    /** Suspends until the user answers; true = write the clipboard. */
    suspend fun ask(): Boolean {
        val request = Request(change)
        change = null
        pending?.answer(false)
        pending = request
        try {
            return request.await()
        } finally {
            if (pending === request) pending = null
        }
    }
}

// Compose's selection toolbar reads the clipboard's native manager (hasText / paste state)
// and accepts only an [AndroidClipboard] for that: a plain `Clipboard` wrapper crashed the
// app on a long-press (IllegalArgumentException, seen 2026-12-23). So the wrapper IS an
// AndroidClipboard; every read still goes to the platform's, only the write is gated.
private class WarnedClipboard(
    platformClipboard: Clipboard,
    private val context: Context,
    private val gate: DraftCopyGate,
) : AndroidClipboard by (platformClipboard as AndroidClipboard) {
    override suspend fun setClipEntry(clipEntry: ClipEntry?) {
        val text = clipEntry?.clipData?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
        if (text.isNullOrEmpty() || !gate.ask()) return
        // Flagged sensitive. No timed clear: its alarm carries a hash of the text, and a
        // short message can be guessed from a hash (SensitiveClipboard.fingerprint).
        SensitiveClipboard.copy(context, "message", text, clearAfterMs = null)
    }
}
