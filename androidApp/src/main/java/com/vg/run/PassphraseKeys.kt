package com.vg.run

import android.content.Context
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredWidth
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.editableText
import androidx.compose.ui.semantics.password
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.setText
import androidx.compose.ui.semantics.testTag
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vg.run.ui.theme.RunError
import com.vg.run.ui.theme.RunGrey
import com.vg.run.ui.theme.RunSurface
import com.vg.run.ui.theme.RunWhite

// ---------------------------------------------------------------------------
// The app's OWN keyboard for the passphrase (owner decision 2026-12-19).
//
// Text typed on the phone's keyboard stays in the keyboard's process after
// Rún's process has ended (measured: passphrase words readable there after the
// lock). So the passphrase is typed on keys the app draws itself: no input
// method is started for it and no character leaves the process. The keys and
// the reasoning: PassphraseKeyboard (shared). iPhone twin:
// PassphraseKeyboardView.swift.
// ---------------------------------------------------------------------------

/**
 * Whether this install's passphrase is known to be typeable on the app's keyboard.
 *
 * A vault whose passphrase was chosen with the phone's keyboard may hold a character the
 * app's keyboard has no key for. Until one accepted passphrase has shown otherwise, the
 * screens that ask for the CURRENT passphrase offer a way to the phone's keyboard, so nobody
 * is locked out. Once proven, that way is gone and the app's keyboard is the only one.
 *
 * It does not stay offered for ever (owner decision 2026-12-22): on the strict level a
 * session opened with a passphrase that does NOT fit the keys is held to a forced change of
 * passphrase right after the unlock (shared `PassphraseChangeGate`; MainActivity, route
 * "passphrase_forced"). The new passphrase is typed on the app's keys, which proves them.
 * That decision takes its fact from the passphrase in hand at the unlock, kept in RAM
 * ([RunViewModel.sessionPassphraseLacksKeys]), never from this flag: the write below can
 * fail, and the flag then reads "not proven" for a passphrase that fits. A failed write
 * costs a link that is still shown, never a forced change.
 *
 * One Boolean in plain app storage: the lock screen reads it before anything is unlocked.
 * It says only "a typed passphrase fitted the app's keys", nothing about the passphrase.
 * A wipe removes it (WipeRoutine.PREFS_FILES). Never logged.
 * iPhone sibling: OwnKeyboardStore in PassphraseKeyboardView.swift.
 */
object OwnKeyboardStore {
    /** Prefs file name; listed in WipeRoutine.PREFS_FILES. */
    const val PREFS_NAME = "passphrase_keyboard"
    private const val KEY_PROVEN = "proven"

    /** True once an accepted passphrase fitted the app's keys. */
    fun proven(context: Context): Boolean =
        try { prefs(context).getBoolean(KEY_PROVEN, false) } catch (_: Exception) { false }

    /**
     * Call when [passphrase] has just been ACCEPTED as this vault's passphrase (an unlock, a
     * finished set-up, a finished change). Keeps the truth about it, in both directions.
     * Writes with commit() (never apply(): PrefsApplySourceGuardTest): call off the main thread.
     */
    fun noteAccepted(context: Context, passphrase: String) {
        val fits = PassphraseKeyboard.canType(passphrase)
        try {
            val p = prefs(context)
            if (p.getBoolean(KEY_PROVEN, false) != fits) p.edit().putBoolean(KEY_PROVEN, fits).commit()
        } catch (_: Exception) {
            // Not kept: the screens go on offering the phone's keyboard, which locks nobody out.
        }
    }

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
}

/**
 * The passphrase field of the app's own keyboard: a row of dots, one per typed character.
 * It is NOT a text field: nothing here can start an input method, show the phone's keyboard,
 * be pasted into or be filled in by a password manager. The characters come from
 * [PassphraseKeys] only.
 *
 * What a screen reader gets is the number of characters, never the characters. Debug builds
 * also take a programmatic "set text" (the device suites' setValue), exactly as the text
 * field this replaces did; release builds do not.
 */
@Composable
internal fun OwnKeyboardPassphraseField(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    fieldTag: String,
    enabled: Boolean,
    isError: Boolean,
) {
    val shape = OutlinedTextFieldDefaults.shape
    val dots = "\u2022".repeat(value.length)
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 56.dp)
            .clip(shape)
            .background(RunSurface.copy(alpha = 0.4f))
            .border(1.dp, if (isError) RunError else RunGrey, shape)
            .clearAndSetSemantics {
                testTag = fieldTag
                contentDescription = placeholder
                password()
                editableText = AnnotatedString(dots)
                if (BuildConfig.DEBUG) {
                    setText { text ->
                        if (enabled && text.length <= CredentialPolicy.MAX_PASSPHRASE_LENGTH) {
                            onValueChange(text.text)
                            true
                        } else {
                            false
                        }
                    }
                }
            }
            .padding(horizontal = 16.dp),
        contentAlignment = Alignment.CenterStart,
    ) {
        if (value.isEmpty()) {
            Text(placeholder, color = RunGrey, style = MaterialTheme.typography.bodyLarge, maxLines = 1)
        } else {
            // A long passphrase keeps its END in view: the newest dot is the one that matters.
            Text(
                dots,
                color = RunWhite,
                style = MaterialTheme.typography.bodyLarge,
                maxLines = 1,
                softWrap = false,
                overflow = TextOverflow.StartEllipsis,
            )
        }
    }
}

private val KeyHeight = 46.dp
private val KeyHeightLow = 34.dp
private val KeyGap = 4.dp
private val SideKeyMin = 44.dp
internal val KeyboardMaxWidth = 480.dp

// A keyboard must be read at a glance: the platform's plain face, never the rune face (whose
// "u" and "d" are drawn like other letters), and solid keys on a dark plate whatever picture
// the screen has behind it.
private val KeyFace = FontFamily.Default
private val KeyFill = RunSurface.copy(alpha = 0.9f)
private val QuietLabel = RunWhite.copy(alpha = 0.6f)
private val Plate = Color.Black.copy(alpha = 0.6f)

/**
 * The passphrase as of the last key press, between two compositions. Plain, not snapshot
 * state: nothing is drawn from it.
 */
internal class PassphraseKeysLatest(var text: String) {
    /** The text with [key] added, or null when the passphrase is at its longest. */
    fun typed(key: String): String? {
        if (text.length + key.length > CredentialPolicy.MAX_PASSPHRASE_LENGTH) return null
        text += key
        return text
    }

    fun deleted(): String {
        text = OwnKeysEditing.deleteBackward(text, text.length, text.length).text
        return text
    }

    fun cleared(): String {
        text = ""
        return text
    }
}

/**
 * The keys, typing a passphrase. Stateless about it: [value] in, [onValueChange] out, so every
 * screen keeps its own text exactly as it did with the phone's keyboard.
 *
 * A press builds on the text as of the LAST press, not as of the last composition: two
 * presses handled before one recomposition (fast typing with two thumbs) must both land,
 * or a correct passphrase behind the dots is counted as a wrong one. Every composition
 * takes the screen's [value] back as the truth, so the caller must take every change it
 * is handed ([PassphraseKeysLatestTest] holds the callers to that).
 *
 * @param onDone shown as a key when given: the screen's own "continue"
 */
@Composable
fun PassphraseKeys(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onDone: (() -> Unit)? = null,
) {
    val latest = remember { PassphraseKeysLatest(value) }
    latest.text = value
    OwnKeys(
        groups = PassphraseKeyboard.groups,
        onKey = { key -> latest.typed(key)?.let(onValueChange) },
        // Always from the end: the dots show no caret to delete at.
        onDelete = { onValueChange(latest.deleted()) },
        // Held down: start over. A typo behind dots cannot be found, only retyped.
        onDeleteHeld = { onValueChange(latest.cleared()) },
        modifier = modifier,
        enabled = enabled,
        onDone = onDone,
        doneDescription = stringResource(R.string.common_done),
    )
}

/**
 * The app's own keys: what the passphrase screens and, on the Maximum level, the message
 * fields are typed on. The keys hold no text; a press is handed to [onKey] / [onDelete].
 *
 * Laid out left to right in every language, like a physical keyboard: mirroring the rows
 * under a right-to-left locale would move every key. It spans the window's width whatever
 * padding the screen around it has, so the keys stay finger-sized on a narrow phone.
 *
 * No key shows a pressed state and none shows a preview: someone looking at the screen
 * learns as little as from the dots (the PIN keypad's rule). A touch is answered by a tick.
 *
 * @param groups       the alphabets offered ([PassphraseKeyboard.groups] or [ComposerKeyboard.groups])
 * @param onDeleteHeld the delete key held down
 * @param width        the room the keys get; by default the window's width (a dialog gives its card's)
 * @param startGroupId the alphabet shown first; by default the app language's
 * @param onDone       shown as the key right of the space bar when given
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun OwnKeys(
    groups: List<PassphraseKeyboard.Group>,
    onKey: (String) -> Unit,
    onDelete: () -> Unit,
    onDeleteHeld: () -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onDone: (() -> Unit)? = null,
    doneDescription: String? = null,
    width: Dp? = null,
    startGroupId: String? = null,
) {
    val haptic = LocalHapticFeedback.current
    val config = LocalConfiguration.current
    var groupIndex by rememberSaveable {
        val id = startGroupId ?: PassphraseKeyboard.initialGroupId(config.locales[0]?.language ?: "")
        mutableIntStateOf(groups.indexOfFirst { it.id == id }.coerceAtLeast(0))
    }
    var pageIndex by rememberSaveable { mutableIntStateOf(0) }
    val group = groups[groupIndex]
    val page = group.pages[pageIndex.coerceIn(0, group.pages.lastIndex)]

    val width = width ?: minOf(config.screenWidthDp.dp, KeyboardMaxWidth)
    val keyHeight = if (config.screenHeightDp < 520) KeyHeightLow else KeyHeight
    // One key width for the group, set by its widest row, so the rows line up on every page.
    val columns = maxOf(10, group.pages.maxOf { p -> p.rows.maxOf { it.size } })
    val unit = width / columns
    // The page key sits beside the third row where that row leaves room for it, else by the space bar.
    val pageKeyInThirdRow = group.pages.maxOf { it.rows[2].size } <= 9

    fun tick() = haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)

    fun type(key: String) {
        if (!enabled) return
        tick()
        onKey(key)
        // One capital, then small letters again.
        if (group.hasCase && pageIndex == 1) pageIndex = 0
    }

    fun delete() {
        if (!enabled) return
        tick()
        onDelete()
    }

    fun nextPage() {
        if (!enabled) return
        tick()
        pageIndex = (pageIndex + 1) % group.pages.size
    }

    val pageKey: @Composable (Modifier) -> Unit = { m ->
        SideKey(
            label = if (group.hasCase) "\u21E7" else PassphraseKeyboard.pageLabel(group, pageIndex),
            tag = "pk_page",
            description = if (group.hasCase) stringResource(R.string.pin_key_shift) else null,
            lit = group.hasCase && pageIndex == 1,
            height = keyHeight,
            modifier = m,
            onClick = ::nextPage,
        )
    }

    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr) {
        Column(
            modifier = modifier
                .requiredWidth(width)
                .alpha(if (enabled) 1f else 0.5f)
                .semantics { testTag = "passphrase_keys" },
            verticalArrangement = Arrangement.spacedBy(6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            // Which alphabet: every one is a tap away, whatever language the app is in.
            // In less room than a phone's width (a dialog's card) the labels shrink with it,
            // so the last ones are not cut off.
            val labelScale = (width / 360.dp).coerceAtMost(1f)
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 4.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                groups.forEachIndexed { i, g ->
                    Box(
                        modifier = Modifier
                            .semantics { testTag = "pk_group_${g.id}" }
                            .heightIn(min = 36.dp)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable(
                                interactionSource = remember { MutableInteractionSource() },
                                indication = null,
                            ) {
                                if (enabled && i != groupIndex) {
                                    tick()
                                    groupIndex = i
                                    pageIndex = 0
                                }
                            }
                            .padding(horizontal = 6.dp * labelScale),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            g.label,
                            color = if (i == groupIndex) RunWhite else QuietLabel,
                            fontFamily = KeyFace,
                            fontSize = 14.sp * labelScale,
                            maxLines = 1,
                        )
                    }
                }
            }

            page.rows.forEachIndexed { r, keys ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (r < 2) {
                        keys.forEach { k -> CharKey(k, unit, keyHeight) { type(k) } }
                    } else {
                        // Third row: the page key (when it lives here), the letters, the delete key.
                        val sides = if (pageKeyInThirdRow) 2 else 1
                        val keyWidth = if (keys.isEmpty()) unit else minOf(unit, (width - SideKeyMin * sides) / keys.size)
                        if (pageKeyInThirdRow) pageKey(Modifier.weight(1f))
                        keys.forEach { k -> CharKey(k, keyWidth, keyHeight) { type(k) } }
                        SideKey(
                            label = "\u232B",
                            tag = "pk_delete",
                            description = stringResource(R.string.common_delete),
                            height = keyHeight,
                            // Takes what the letters (and the page key) leave on its side.
                            modifier = Modifier.weight(1f),
                            onClick = ::delete,
                            onLongClick = { if (enabled) { tick(); onDeleteHeld() } },
                        )
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.Center,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (!pageKeyInThirdRow) pageKey(Modifier.width(unit * 1.6f))
                page.beside.forEach { k -> CharKey(k, unit * 1.3f, keyHeight) { type(k) } }
                SideKey(
                    label = "",
                    tag = "pk_space",
                    description = stringResource(R.string.pin_key_space),
                    height = keyHeight,
                    modifier = Modifier.weight(1f),
                    onClick = { type(PassphraseKeyboard.SPACE) },
                )
                if (onDone != null) {
                    SideKey(
                        label = "\u23CE",
                        tag = "pk_done",
                        description = doneDescription,
                        height = keyHeight,
                        modifier = Modifier.width(unit * 2f),
                        onClick = { if (enabled) { tick(); onDone() } },
                    )
                }
            }
        }
    }
}

/** A key that types [key]. Its test id carries the character's number ([ComposerKeyboard.keyId]): `pk_u0061` is "a". */
@Composable
private fun CharKey(key: String, width: Dp, height: Dp, onClick: () -> Unit) {
    Box(
        modifier = Modifier
            .width(width)
            .height(height)
            .semantics { testTag = ComposerKeyboard.keyId(key) }
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onClick = onClick,
            )
            .padding(horizontal = KeyGap / 2),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(height)
                .clip(RoundedCornerShape(6.dp))
                .background(KeyFill),
            contentAlignment = Alignment.Center,
        ) {
            val label = PassphraseKeyboard.label(key)
            Text(
                label,
                color = RunWhite,
                fontFamily = KeyFace,
                // Small only for a key that shows a name or a mark on a line; an emoji is one picture.
                fontSize = if (label.length > 1 && key.length == 1) 12.sp else 20.sp,
                maxLines = 1,
            )
        }
    }
}

/** Shift / page, delete, space, done: a key that does something other than type its label. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
private fun SideKey(
    label: String,
    tag: String,
    description: String?,
    height: Dp,
    modifier: Modifier,
    lit: Boolean = false,
    onLongClick: (() -> Unit)? = null,
    onClick: () -> Unit,
) {
    Box(
        modifier = modifier
            .height(height)
            .semantics {
                testTag = tag
                if (description != null) contentDescription = description
            }
            .combinedClickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null,
                onLongClick = onLongClick,
                onClick = onClick,
            )
            .padding(horizontal = KeyGap / 2),
        contentAlignment = Alignment.Center,
    ) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(height)
                .clip(RoundedCornerShape(6.dp))
                .background(if (lit) RunGrey else KeyFill),
            contentAlignment = Alignment.Center,
        ) {
            Text(label, color = if (lit) RunWhite else QuietLabel, fontFamily = KeyFace, fontSize = 16.sp, maxLines = 1)
        }
    }
}

/**
 * The keys plus, for a vault not yet proven typeable on them, the way to the phone's keyboard.
 * Screens that ask for the CURRENT passphrase pass [offerPhoneKeyboard] from
 * [OwnKeyboardStore.proven]; screens where a NEW passphrase is chosen never offer it, so a new
 * passphrase always fits the app's keys.
 * A vault that needs the offer on the strict level is made to choose a new
 * passphrase after its next unlock (PassphraseChangeGate), so the offer ends there.
 */
@Composable
fun PassphraseKeysArea(
    value: String,
    onValueChange: (String) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    onDone: (() -> Unit)? = null,
    offerPhoneKeyboard: Boolean = false,
    onUsePhoneKeyboard: () -> Unit = {},
) {
    // These keys need the height of an upright phone (PortraitHold.kt).
    HoldPortraitWhileShown()
    // The plate spans the window like the keys do, whatever padding the screen around it has.
    val width = minOf(LocalConfiguration.current.screenWidthDp.dp, KeyboardMaxWidth)
    Column(
        modifier = modifier.requiredWidth(width).background(Plate).padding(vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        if (offerPhoneKeyboard) {
            // Off with the keys: while a check runs, the way out would clear the text under it.
            TextButton(
                onClick = onUsePhoneKeyboard,
                enabled = enabled,
                modifier = Modifier.semantics { testTag = "use_phone_keyboard" },
            ) {
                Text(stringResource(R.string.pin_use_phone_keyboard), color = QuietLabel, fontSize = 13.sp)
            }
        }
        PassphraseKeys(value = value, onValueChange = onValueChange, enabled = enabled, onDone = onDone)
    }
}
