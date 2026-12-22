package com.vg.run

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

/**
 * Takes the focus from a text field inside a DIALOG when the app is paused.
 *
 * A dialog is its own window, so [MainActivity]'s endTextInputOnPause (which clears the
 * focus of the Activity's window) does not reach a field in it. The reason is the same:
 * the system's keyboard manager keeps the input connection of the last field it served,
 * and through it the screen that held the field, for as long as the process lives. Placed
 * in the shared dialog chrome ([RuneDialog]) so every dialog gets it. Not on a
 * configuration change: the dialog comes back and should keep its focus.
 */
@Composable
internal fun EndTextInputOnPause() {
    val focusManager = LocalFocusManager.current
    val owner = LocalLifecycleOwner.current
    val activity = LocalContext.current.findActivity()
    DisposableEffect(owner, focusManager, activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_PAUSE && activity?.isChangingConfigurations != true) {
                focusManager.clearFocus(force = true)
            }
        }
        owner.lifecycle.addObserver(observer)
        onDispose { owner.lifecycle.removeObserver(observer) }
    }
}
