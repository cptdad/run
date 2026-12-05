package com.vg.run

import android.provider.Settings
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.withFrameMillis
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.vg.run.ui.theme.RunBlack
import com.vg.run.ui.theme.RuneParchment
import androidx.compose.ui.composed
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.unit.Dp
import androidx.compose.foundation.layout.offset
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.semantics.onLongClick

// ---------------------------------------------------------------------------
// The sent-bubble "did it get through yet" look (owner directive 2026-11-12). Replaces the
// small check mark: a pending bubble is GREY + TRANSLUCENT and creeps up to a cap well below
// opaque; the relay's acceptance animates it to opaque + its real colour. All numbers live in
// commonMain SentBubbleFade (shared with iOS ConversationView/GroupViews — keep in step).
//
// State is keyed per MESSAGE ID (remember(messageId)) and the creep clock derives from the
// message's own send timestamp, so a LazyColumn recycling a pending bubble resumes where it was
// instead of replaying, and a bubble that is ALREADY delivered when first composed starts opaque.
// ---------------------------------------------------------------------------

@Stable
internal class SentBubbleLook(
    private val pending: State<Float>,
    private val progress: State<Float>,
) {
    /** Current whole-bubble opacity (read in draw/graphicsLayer lambdas so frames never recompose). */
    val alpha: Float get() = SentBubbleFade.transitionAlpha(pending.value, progress.value)
    /** 0 = pending grey, 1 = the real sent-bubble colour. */
    val mix: Float get() = progress.value
}

/** Animator scale 0 ("Remove animations" / Reduce Motion) = no animation, just the two states. */
internal fun animationsEnabled(context: android.content.Context): Boolean =
    Settings.Global.getFloat(context.contentResolver, Settings.Global.ANIMATOR_DURATION_SCALE, 1f) != 0f

@Composable
internal fun rememberSentBubbleLook(messageId: String, sentAtMs: Long, delivered: Boolean): SentBubbleLook {
    val context = LocalContext.current
    val animate = remember { animationsEnabled(context) }
    val startedAt = remember(messageId) { if (sentAtMs > 0) sentAtMs else System.currentTimeMillis() }
    val progress = remember(messageId) { Animatable(if (delivered) 1f else 0f) }
    val pending = remember(messageId) {
        mutableFloatStateOf(
            if (animate) SentBubbleFade.pendingAlpha(System.currentTimeMillis() - startedAt)
            else SentBubbleFade.reducedMotionPendingAlpha()
        )
    }
    LaunchedEffect(messageId, delivered, animate) {
        if (delivered) {
            if (animate) progress.animateTo(1f, tween(SentBubbleFade.DELIVERED_MS.toInt())) else progress.snapTo(1f)
        } else {
            progress.snapTo(0f)
            if (animate) {
                while (SentBubbleFade.isCreeping(System.currentTimeMillis() - startedAt)) {
                    pending.floatValue = SentBubbleFade.pendingAlpha(System.currentTimeMillis() - startedAt)
                    withFrameMillis { }
                }
            }
            pending.floatValue =
                if (animate) SentBubbleFade.pendingAlpha(SentBubbleFade.CREEP_MS) else SentBubbleFade.reducedMotionPendingAlpha()
        }
    }
    return remember(messageId) { SentBubbleLook(pending, progress.asState()) }
}

private val PendingGrey = Color(0xFF000000.toInt() or SentBubbleFade.PENDING_GREY_RGB)

/**
 * Bubble background: grey -> [base] by the delivered progress, at the bubble's current opacity times
 * [SentBubbleFade.FILL_ALPHA] (every bubble, received too). Apply after `.clip(shape)`.
 */
internal fun Modifier.sentBubbleBackground(look: SentBubbleLook?, base: Color): Modifier =
    if (look == null) this.drawBehind { drawRect(base.copy(alpha = base.alpha * SentBubbleFade.FILL_ALPHA)) }
    else this.drawBehind { drawRect(lerp(PendingGrey, base, look.mix).copy(alpha = look.alpha * SentBubbleFade.FILL_ALPHA)) }

/** Bubble text / timestamp: the same opacity as the background (no-op for received bubbles). */
internal fun Modifier.sentBubbleContent(look: SentBubbleLook?): Modifier =
    if (look == null) this else this.graphicsLayer { alpha = look.alpha }

/**
 * The delivery status that e2e reads (`group_delivery_status` text: "·" pending / "✓" all delivered),
 * kept in the accessibility tree but NOT drawn: transparent ink in a 1 dp box. (alpha 0 would drop the
 * node from the semantics tree, so transparency is done with the text colour.)
 */
@Composable
internal fun HiddenDeliveryStatus(text: String, tag: String, xOffset: Dp = 0.dp) {
    Text(
        text = text,
        color = Color.Transparent,
        fontSize = 12.sp,
        maxLines = 1,
        softWrap = false,
        // [xOffset]: two markers in one Box must not share bounds, or Android prunes the covered
        // one from the accessibility tree (review a780836).
        modifier = Modifier.offset(x = xOffset).size(1.dp).testTag(tag),
    )
}

/**
 * Hold-to-peek message time (2026-12-01): no bubble draws its time; while a finger is HELD on a
 * bubble (long press recognised) a small centered modal shows that message's time, and it is
 * gone the instant the finger lifts or the gesture is cancelled. RAM-only UI state. iOS sibling:
 * `BubbleTimePeek` (ConversationView.swift).
 */
@Stable
internal class BubbleTimePeek {
    /** The formatted time while held, null otherwise. */
    var timeText by mutableStateOf<String?>(null)
        private set

    fun show(text: String) { timeText = text }
    fun hide() { timeText = null }
}

@Composable
internal fun rememberBubbleTimePeek(): BubbleTimePeek = remember { BubbleTimePeek() }

/**
 * Bubble gesture: [onLongPress] fires when the long press is recognised (the caller shows the
 * time peek); [onRelease] fires when the finger lifts or the gesture is cancelled (hides it);
 * [afterLongPress] fires only AFTER a recognised long press ends with the finger lifted (owner
 * 2026-12-01: the existing long-press popup opens on release, never together with the time).
 * Replaces combinedClickable(onLongClick) so release is observable.
 */
internal fun Modifier.holdToPeek(
    onLongPress: () -> Unit,
    onRelease: () -> Unit,
    afterLongPress: (() -> Unit)? = null,
    a11yTime: String? = null,
): Modifier = composed {
    val longPress by rememberUpdatedState(onLongPress)
    val release by rememberUpdatedState(onRelease)
    val after by rememberUpdatedState(afterLongPress)
    // Accessibility (review a780836): TalkBack / Switch Access cannot hold a finger, so the time
    // is exposed as the bubble's state and the existing action as a semantic long click.
    semantics {
        if (a11yTime != null) stateDescription = a11yTime
        if (afterLongPress != null) onLongClick { after?.invoke(); true }
    }.pointerInput(Unit) {
        var held = false
        detectTapGestures(
            onLongPress = { held = true; longPress() },
            onPress = {
                held = false
                var lifted = false
                // finally: a row scrolled out of the lazy list mid-hold cancels this coroutine; the
                // screen-level peek must still go (review a780836).
                try { lifted = tryAwaitRelease() } finally { release() }
                if (held && lifted) after?.invoke()
                held = false
            },
        )
    }
}

/** Dimmed backdrop + dialog-style card with the time, drawn as an in-screen overlay (no Dialog window). */
@Composable
internal fun BubbleTimePeekOverlay(peek: BubbleTimePeek) {
    val text = peek.timeText ?: return
    Box(
        modifier = Modifier.fillMaxSize().background(RunBlack.copy(alpha = 0.5f)),
        contentAlignment = Alignment.Center,
    ) {
        RuneCard(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                text = text,
                color = RuneParchment,
                fontSize = 22.sp,
                modifier = Modifier.padding(horizontal = 32.dp, vertical = 20.dp).testTag("message_time_peek"),
            )
        }
    }
}
