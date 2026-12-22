package com.vg.run

import android.text.InputType
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.union
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.composed
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.vg.run.ui.theme.RunBlack
import kotlinx.coroutines.awaitCancellation

// ---------------------------------------------------------------------------
// On the Maximum level EVERY text field is typed on the app's OWN keys (owner
// decisions 2026-12-19: the passphrase first, then messages, then every other
// field: contact notes, group names, the bug report, the recovery code, ...).
//
// Why: what is typed on the phone's keyboard stays in the keyboard's process after
// Rún's own process has ended, and the app cannot clear another process. Measured
// on a rooted image with the platform keyboard: the whole draft and the last word
// of a sent message were readable there after the lock.
//
// How, in one place: a text field asks the platform for an input session. Under
// [OwnKeysScope] that request is HELD on the strict level and never reaches the
// platform, so the phone's keyboard is not shown and is handed no character. The
// scope opens the field's own input connection itself, inside this process, and
// the keys the app draws type through it. The fields stay ordinary text fields
// (caret, selection, paste, a hardware keyboard and the test driver's set-text
// work as before) and need no change of their own: a field added later is covered.
//
// The activity has one scope around the whole app ([OwnKeysWindowPanel] draws the
// keys at the bottom of its window, [typingPadding] makes room for them). A dialog
// is its own window and has its own scope with the keys inside the card
// ([OwnKeysInCard], in RuneDialog).
//
// The one way out is [PhoneKeyboard]: "Use the phone's keyboard" for the CURRENT
// passphrase (the lock, change, move and recovery screens; PassphraseKeys.kt), offered
// until the app's keys are proven on this phone, and bound to that one field's request.
//
// Other levels keep the phone's keyboard. iPhone twin: OwnKeysInput.swift.
// ---------------------------------------------------------------------------

/** True on the level whose text fields are typed on the app's keys. Read when a field asks for input. */
internal val LocalOwnKeysStrict = staticCompositionLocalOf<() -> Boolean> { { false } }

/** The scope a text field here belongs to; null outside every scope (previews, tests). */
internal val LocalOwnKeysSession = staticCompositionLocalOf<OwnKeysSession?> { null }

/**
 * One window's held input session: the input connection of the text field that has the
 * focus, opened by the app itself. The app's keys type through it.
 */
@Stable
internal class OwnKeysSession {
    private var connection by mutableStateOf<InputConnection?>(null)
    private var action = EditorInfo.IME_ACTION_DONE

    /** A field is being typed in on the app's keys: the keys are shown. */
    val active: Boolean get() = connection != null

    /** The field takes line breaks: the key right of the space bar types one. */
    var multiLine by mutableStateOf(false)
        private set

    /** The field takes a number: the keys open on the digits. */
    var numeric by mutableStateOf(false)
        private set

    /** Height of the keys at the bottom of the window, for [typingPadding]. */
    var panelHeightPx by mutableIntStateOf(0)

    /** Holds [request] for as long as the field keeps its session; never hands it on. */
    suspend fun hold(request: PlatformTextInputMethodRequest): Nothing {
        val info = EditorInfo()
        val opened = request.createInputConnection(info)
        multiLine = info.inputType and InputType.TYPE_TEXT_FLAG_MULTI_LINE != 0
        numeric = info.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_NUMBER
        action = info.imeOptions and EditorInfo.IME_MASK_ACTION
        connection = opened
        try {
            awaitCancellation()
        } finally {
            if (connection === opened) connection = null
            opened.closeConnection()
        }
    }

    fun type(key: String) {
        connection?.commitText(key, 1)
    }

    fun delete() = deleteBack(64, OwnKeysEditing::deleteBackward)

    // The whole text before the caret: a word may be longer than any fixed window.
    fun deleteWord() = deleteBack(Int.MAX_VALUE / 2, OwnKeysEditing::deleteWordBackward)

    /** The field's own action (Done, Send, ...), as the Return key of a keyboard would. */
    fun act() {
        connection?.performEditorAction(action)
    }

    /** A selection goes as a whole; else as much before the caret as the shared rule says. */
    private fun deleteBack(window: Int, rule: (String, Int, Int) -> OwnKeysEditing.Edit) {
        val ic = connection ?: return
        if (!ic.getSelectedText(0).isNullOrEmpty()) {
            ic.commitText("", 1)
            return
        }
        val before = ic.getTextBeforeCursor(window, 0)?.toString().orEmpty()
        val gone = before.length - rule(before, before.length, before.length).text.length
        if (gone > 0) ic.deleteSurroundingText(gone, 0)
    }
}

/**
 * Text fields under this are typed on the app's keys on the strict level: their input
 * session is held here and never reaches the phone's keyboard. On other levels, and for the
 * request of a field under [PhoneKeyboard], the request goes on unchanged.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
internal fun OwnKeysScope(content: @Composable () -> Unit) {
    val session = remember { OwnKeysSession() }
    val strict = LocalOwnKeysStrict.current
    CompositionLocalProvider(LocalOwnKeysSession provides session) {
        InterceptPlatformTextInput(
            interceptor = { request, next ->
                if (request !is PhoneKeyboardRequest && strict()) session.hold(request)
                else next.startInputMethod(request)
            },
            content = content,
        )
    }
}

/** The request of a field the user chose the phone's keyboard for: no scope holds it. */
private class PhoneKeyboardRequest(private val field: PlatformTextInputMethodRequest) : PlatformTextInputMethodRequest {
    override fun createInputConnection(outAttributes: EditorInfo): InputConnection = field.createInputConnection(outAttributes)
}

/**
 * The way out, for the passphrase field alone: with [allowed], the requests of the fields
 * directly under this (and of no other field on the screen) go to the phone's keyboard.
 * No other wrapper may sit between this and [OwnKeysScope]: it would hide the mark.
 */
@OptIn(ExperimentalComposeUiApi::class)
@Composable
internal fun PhoneKeyboard(allowed: Boolean, content: @Composable () -> Unit) {
    val allow by rememberUpdatedState(allowed)
    InterceptPlatformTextInput(
        interceptor = { request, next -> next.startInputMethod(if (allow) PhoneKeyboardRequest(request) else request) },
        content = content,
    )
}

/** The keys for [session], typing into the field that has the focus. */
@Composable
private fun OwnKeysFor(session: OwnKeysSession, width: Dp? = null) {
    val focus = LocalFocusManager.current
    // A new panel per kind of field, so a number field opens on the digits.
    key(session.numeric) {
        OwnKeys(
            groups = ComposerKeyboard.groups,
            onKey = session::type,
            onDelete = session::delete,
            onDeleteHeld = session::deleteWord,
            onDone = {
                if (session.multiLine) {
                    session.type(ComposerKeyboard.NEW_LINE)
                } else {
                    session.act()
                    focus.clearFocus()
                }
            },
            doneDescription = stringResource(
                if (session.multiLine) R.string.conversation_key_new_line else R.string.common_done,
            ),
            width = width,
            startGroupId = if (session.numeric) "signs" else null,
        )
    }
}

/**
 * The app's keys at the bottom of the activity's window, shown while one of its text fields
 * is typed in. Back puts them away.
 *
 * Placed as a SIBLING after the screens, in the same window: it is drawn over them and adds
 * no layout node around them (each root child is measured with the window's own
 * constraints), and the screens make room with [typingPadding]. Not a popup: a popup is
 * another window, which the screen reader's and the tests' view of the screen leaves out.
 */
@Composable
internal fun OwnKeysWindowPanel() {
    val session = LocalOwnKeysSession.current ?: return
    if (!session.active) return
    val focus = LocalFocusManager.current
    BackHandler { focus.clearFocus() }
    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.BottomCenter) {
        Box(
            // Darker than the keys, so each key shows as a key (the keys are the surface colour).
            modifier = Modifier
                .fillMaxWidth()
                .background(RunBlack)
                // A touch between two keys stops here, it is not meant for the screen behind.
                .pointerInput(Unit) { detectTapGestures { } }
                .semantics { testTagsAsResourceId = BuildConfig.DEBUG }
                .onSizeChanged { session.panelHeightPx = it.height }
                .navigationBarsPadding()
                .padding(vertical = 6.dp),
            contentAlignment = Alignment.Center,
        ) {
            OwnKeysFor(session)
        }
    }
}

/** The app's keys inside a dialog's card, shown while a text field of the dialog is typed in. */
@Composable
internal fun OwnKeysInCard() {
    val session = LocalOwnKeysSession.current ?: return
    if (!session.active) return
    // No phone keyboard takes the first Back here: it puts the keys away, the next one
    // closes the dialog (and does not throw away what was typed by surprise).
    val focus = LocalFocusManager.current
    BackHandler { focus.clearFocus() }
    BoxWithConstraints(
        modifier = Modifier.fillMaxWidth().background(RunBlack).padding(vertical = 6.dp),
        contentAlignment = Alignment.Center,
    ) {
        // A little inside the card, so its round border does not cut the outer keys.
        OwnKeysFor(session, width = maxWidth - 16.dp)
    }
}

/**
 * Room for whatever the user types on: the phone's keyboard (as `imePadding`) or the app's
 * keys at the bottom of the window. Every screen with a text field uses this, not `imePadding`.
 */
internal fun Modifier.typingPadding(): Modifier = composed {
    val session = LocalOwnKeysSession.current
    val ownKeys = if (session != null && session.active) session.panelHeightPx else 0
    windowInsetsPadding(WindowInsets.ime.union(WindowInsets(bottom = ownKeys)))
}
