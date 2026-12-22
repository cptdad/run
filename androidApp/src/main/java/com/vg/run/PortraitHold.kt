package com.vg.run

import android.annotation.SuppressLint
import android.app.Activity
import android.content.pm.ActivityInfo
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.platform.LocalContext
import java.util.WeakHashMap

/**
 * Counts who is holding one activity upright. Two holders overlap for a moment when one
 * passphrase screen replaces another, so the first to leave must not let the screen turn
 * under the second. Pure, so the JVM suite can test it.
 */
internal class PortraitHolds {
    private var holders = 0

    fun enter() {
        holders++
    }

    /** True when the last holder left: the caller lets the screen turn again. */
    fun leave(): Boolean {
        if (holders > 0) holders--
        return holders == 0
    }
}

/** Main thread only (composition effects), like the activity property it guards. */
private val holdsByActivity = WeakHashMap<Activity, PortraitHolds>()

/**
 * Holds the activity upright for as long as the caller is on screen.
 *
 * WHY: lying down, a phone is too low for the app's own keys under a passphrase field: the
 * lower key rows fall off the screen, and on the Maximum level there is no other way to type.
 * So a screen that shows those keys does not turn. The iPhone app never turns at all
 * (RunApp.swift, `supportedInterfaceOrientationsFor`).
 *
 * The hold is asked for on every entry, also when this activity already has one (asking again
 * is free, and a new activity object after a turn starts without its own count). It is let go
 * only when the last holder leaves a LIVING activity: an activity being rebuilt for the turn
 * this very hold caused must keep it, or the screen would turn back and forth for ever, and a
 * finishing one is on its way out.
 *
 * Lint warns that a fixed direction suits large screens badly (a tablet, an unfolded phone).
 * From Android 16 the system does not obey this request on those, and before it an upright
 * tablet shows the keys whole as well.
 */
@SuppressLint("SourceLockedOrientationActivity")
@Composable
internal fun HoldPortraitWhileShown() {
    val activity = LocalContext.current.findActivity() ?: return
    DisposableEffect(activity) {
        val holds = holdsByActivity.getOrPut(activity) { PortraitHolds() }
        holds.enter()
        activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
        onDispose {
            val last = holds.leave()
            if (last && !activity.isChangingConfigurations && !activity.isFinishing) {
                activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
            }
        }
    }
}
