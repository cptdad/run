package com.vg.run

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Owner request 2026-11-29 (two seconds; lowered to one second 2026-11-30): a NEW sent bubble is drawn one second after the tap, so that people
 * do not leave the app right after sending. Only the DRAWING waits: the send itself starts at the
 * tap, the list entry is appended at once, and the delivered map / re-drive keep using its id.
 * iOS twin: `sentBubbleShowDelayNanos` in ConversationView.swift (keep the two in step).
 */
internal const val SENT_BUBBLE_SHOW_DELAY_MS = 1_000L

/**
 * The ids of sent bubbles that are in the list but not drawn yet. Lives in the screen's composition
 * and its timers in the screen's coroutine scope, so leaving the screen cancels them and leaves
 * nothing behind. A Retry on an existing bubble never calls [hold].
 */
@Stable
internal class HeldSentBubbles(private val scope: CoroutineScope) {
    private val ids = mutableStateMapOf<String, Boolean>()

    fun isHeld(id: String): Boolean = ids.containsKey(id)

    fun hold(id: String) {
        ids[id] = true
        scope.launch {
            delay(SENT_BUBBLE_SHOW_DELAY_MS)
            ids.remove(id)
        }
    }
}

@Composable
internal fun rememberHeldSentBubbles(): HeldSentBubbles {
    val scope = rememberCoroutineScope()
    return remember(scope) { HeldSentBubbles(scope) }
}
