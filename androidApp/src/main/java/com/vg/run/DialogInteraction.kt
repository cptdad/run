package com.vg.run

import android.view.View
import androidx.compose.foundation.text.contextmenu.data.TextContextMenuKeys
import androidx.compose.foundation.text.contextmenu.modifier.filterTextContextMenuComponents
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalView

// ---------------------------------------------------------------------------
// Feeding the Lever-C idle clock from dialogs.
//
// The foreground auto-lock measures idle time via Activity.onUserInteraction.
// A Compose Dialog (and Popup) renders in its OWN WINDOW, so touches inside it
// are dispatched to that window and NEVER reach the Activity callback. A user
// actively reading and tapping the About carousel, the Donate / Play tip flow,
// a referral picker or a group-invite dialog therefore looked completely idle:
// after AUTO_LOCK_TIMEOUT_MS (as little as 60 s on MAXIMUM) the app hard-closed
// mid-interaction, and because the countdown warning rendered in a Popup UNDER
// the open dialog, there was not even a visible warning first.
//
// Every dialog surface funnels its pointer events through the modifier below,
// which resets the same idle clock a direct screen touch would. It observes on
// the INITIAL pass and consumes nothing, so dialog buttons, scrolling and text
// fields behave exactly as before.
// ---------------------------------------------------------------------------

/**
 * Resets the foreground inactivity clock, as a real screen touch does. Provided
 * by MainActivity; the no-op default keeps previews, tests and any non-Activity
 * host working without wiring.
 */
val LocalKeepUnlocked = staticCompositionLocalOf<() -> Unit> { {} }

/**
 * Treat any pointer activity in this subtree as user interaction for the
 * Lever-C idle clock. Apply to the ROOT of every separate-window surface
 * (Dialog / Popup content) — in-activity content already reports through
 * `Activity.onUserInteraction` and does not need it.
 */
@Composable
fun Modifier.keepUnlockedOnInteraction(): Modifier {
    ExcludeWindowFromAutofill()
    val keepUnlocked = LocalKeepUnlocked.current
    return this.noAutofillMenuItem().pointerInput(keepUnlocked) {
        awaitPointerEventScope {
            while (true) {
                // Initial pass = observe before children; nothing is consumed, so
                // this is purely a tap on the shoulder for the idle clock.
                awaitPointerEvent(PointerEventPass.Initial)
                keepUnlocked()
            }
        }
    }
}

/**
 * No Autofill in this window. MainActivity opts its own window out in onCreate, but
 * a Dialog / Popup is a separate window with its own root view, so the Activity's
 * setting does not reach a text field hosted there. Called from
 * [keepUnlockedOnInteraction] because that modifier already sits on the content
 * root of every Dialog / Popup surface (DialogKeepUnlockedSweepSourceTest).
 * Surfaces that must NOT feed the idle clock (the lock countdown) or that open
 * their window inside a library composable (DropdownMenu, ModalBottomSheet,
 * AlertDialog, ...) call it directly at their content root;
 * AutofillOptOutSourceTest forces that.
 */
@Composable
internal fun ExcludeWindowFromAutofill() {
    // (the menu entry that asks for Autofill by hand is removed separately, see
    // [noAutofillMenuItem])
    val view = LocalView.current
    DisposableEffect(view) {
        // rootView is the window's decor view; an ancestor's EXCLUDE_DESCENDANTS
        // wins over whatever the Compose host view reports for itself.
        view.rootView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        onDispose {}
    }
}

/**
 * No "Autofill" entry in the long-press menu of any text field in this subtree.
 *
 * The window opt-out above only keeps the fields out of the requests the system starts
 * on its own. Every editable Compose text field also offers "Autofill" in its menu, and
 * a request started from there is a MANUAL one: the system then hands the Autofill
 * service every text field of the window, opted out or not, lets it fill them, and
 * afterwards offers to save what was typed (measured 2026-12-02 with a test service:
 * the vault passphrase arrived in clear text after "Save"). Without the entry there is
 * no way to start a manual request from the app.
 *
 * A separate window has its own layout tree, so this sits on the navigation host (the
 * Activity window) and, through [keepUnlockedOnInteraction], on the content root of
 * every Dialog / Popup surface that can hold a text field. TextMenuPolicySourceTest
 * guards both.
 */
internal fun Modifier.noAutofillMenuItem(): Modifier =
    filterTextContextMenuComponents { it.key != TextContextMenuKeys.AutofillKey }

/**
 * No long-press / selection menu at all in this subtree: no Paste, Cut, Copy,
 * Select all, Autofill, and none of the entries the system adds. For the passphrase
 * field, which must be typed by hand and must never reach the clipboard.
 */
internal fun Modifier.noTextMenu(): Modifier = filterTextContextMenuComponents { false }
