package com.vg.run

import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import java.util.concurrent.atomic.AtomicInteger

/**
 * After a lock the process may stay for a while (Tor kept warm for a quick return, or the
 * in-app lock for a periodic re-check). By then the app holds no reference to the texts the
 * screens showed, but an unreferenced String stays readable in the Java heap until a
 * collection runs, and nothing asks for one in an idle process. Measured 2026-12-17 on a
 * phone: texts of the last conversation were still in the locked process's memory; after a
 * forced collection none of the Java copies were.
 *
 * So every lock asks for collections: one shortly after the lock (the screens are being
 * torn down while the lock runs, so a collection inside the lock itself would come too
 * early) and one more a few seconds later for what the first one's finalizers released.
 *
 * A typed PIN or passphrase is the same kind of garbage once its screen lets go of it
 * (measured the same day: the PIN was still in the unlocked process's memory a minute
 * after the unlock, and gone some minutes later). Two moments ask for the collections:
 * the vault open ([afterUnlock], the one callback every unlock path reaches) and, since
 * the entry screen can keep its state through a slow session start, the moment a
 * credential screen leaves the screen ([SweepWhenCredentialScreenLeaves]) or a job that
 * outlives its screen is done with the credential ([afterCredentialReleased]).
 *
 * A conversation that leaves the screen while the vault stays OPEN is the third moment
 * ([SweepWhenConversationLeaves]): its messages lived in the screen's own state, so they
 * are garbage from then on, and without a collection they stayed readable for the rest of
 * the unlocked session (measured: texts of a conversation left a minute earlier).
 *
 * Those moments are the ones a screen can name. A JOB can hold a text past its screen (a
 * send still retrying, a relay fetch that returns after the conversation was left), and
 * every such place cannot be listed. So WHILE THE VAULT IS OPEN one more collection is
 * asked for every [WHILE_OPEN_EVERY_MS], without the job having to say so. It stops with
 * the lock or a wipe (the process then gets its two collections and is left alone).
 *
 * These are REQUESTS. The runtime decides what a collection reclaims, and reclaimed memory
 * is not overwritten; no interval here is a promise about a particular text. What was
 * measured (2026-12-17/18, debug builds, complete captures of the process), per phone:
 *  - Samsung, Android 11: the heap dump held none of the seeded texts 8 s after a
 *    conversation was left with the vault open, nor 30 s after the app left the screen;
 *    the typed PIN or passphrase was not found a minute after the unlock. Without the
 *    requests the texts were there until the process ended.
 *  - Pixel 7, Android 17: the heap dump taken about 30 s after the app left the screen
 *    held none of the texts; the complete read of its memory took until 326 s after and
 *    held none either. The left-conversation case was not measured on it.
 *
 * Two kinds of plan, each replaced only by its own kind: the SESSION's (lock, unlock) and
 * a SCREEN EXIT's. Screen exits in quick succession therefore never put off the open
 * vault's repeating collection.
 *
 * Before each collection the platform's shared text scratch buffer is overwritten
 * ([scrubPlatformTextScratch]): it is a static, so no collection ever frees what the last
 * text operation left in it (measured: a dialog's draft sat there after the lock).
 *
 * Needs [MainActivity]'s endTextInputOnPause and [EndTextInputOnPause]: while the keyboard
 * manager still holds a text field's connection the screen stays REACHABLE and no
 * collection frees it. Does NOT reach copies outside the Java heap, e.g. the node texts
 * the system hands to a running accessibility service.
 */
internal object LockMemorySweep {
    /** Milliseconds after the lock at which a collection is asked for. */
    internal val SWEEP_AT_MS = longArrayOf(1_000L, 5_000L)

    /** While the vault is open: the time between two requests for a collection. */
    internal const val WHILE_OPEN_EVERY_MS = 15_000L

    private val session = AtomicInteger()      // one plan per lock / unlock
    private val screenExit = AtomicInteger()   // one plan per screen exit or released credential

    /** A lock, or a wipe: two collections, and the open vault's repeating one ends. */
    fun afterLock(sleep: (Long) -> Unit = Thread::sleep, collect: () -> Unit = ::collectNow): Thread =
        plan(session, repeat = false, sleep, collect)

    /** A vault opened: the typed credential is garbage now; then one collection per interval until the lock. */
    fun afterUnlock(sleep: (Long) -> Unit = Thread::sleep, collect: () -> Unit = ::collectNow): Thread =
        plan(session, repeat = true, sleep, collect)

    /** A screen or a job let go of a typed credential (or the recovery code). */
    fun afterCredentialReleased(sleep: (Long) -> Unit = Thread::sleep, collect: () -> Unit = ::collectNow): Thread =
        plan(screenExit, repeat = false, sleep, collect)

    /** A conversation left the screen; the vault may still be open. */
    fun afterConversationLeft(sleep: (Long) -> Unit = Thread::sleep, collect: () -> Unit = ::collectNow): Thread =
        plan(screenExit, repeat = false, sleep, collect)

    private fun plan(kind: AtomicInteger, repeat: Boolean, sleep: (Long) -> Unit, collect: () -> Unit): Thread {
        val mine = kind.incrementAndGet()
        return Thread({
            var at = 0L
            for (next in SWEEP_AT_MS) {
                try { sleep(next - at) } catch (_: InterruptedException) { return@Thread }
                at = next
                if (kind.get() != mine) return@Thread
                collect()
            }
            while (repeat) {
                try { sleep(WHILE_OPEN_EVERY_MS) } catch (_: InterruptedException) { return@Thread }
                if (kind.get() != mine) return@Thread
                collect()
            }
        }, "lock-memory-sweep").apply { isDaemon = true; start() }
    }

    private fun collectNow() {
        scrubPlatformTextScratch()
        System.gc()
        System.runFinalization()
        System.gc()
    }

    /**
     * `android.text.TextUtils` keeps ONE recycled char array (at most 1000 chars) for its
     * text operations and never clears it. Comparing two 500-char blanks makes it take a
     * 1000-char array, fill it with the blanks and keep THAT one; the old array becomes
     * garbage for the collection that follows. Public API only; if a platform version
     * works differently this is a harmless comparison.
     */
    private fun scrubPlatformTextScratch() {
        try {
            val blank = android.text.SpannedString(" ".repeat(500))
            android.text.TextUtils.regionMatches(blank, 0, blank, 0, 500)
        } catch (_: Throwable) { /* best-effort */ }
    }
}

/**
 * Placed first in every screen where a PIN, passphrase or recovery code is typed: when the
 * screen leaves the composition its credential state is released, and the collections are
 * asked for from THAT moment (the vault-open plan may already have run by then).
 */
@Composable
internal fun SweepWhenCredentialScreenLeaves(held: () -> Boolean = { true }) {
    DisposableEffect(Unit) {
        // [held]: a screen that only SOMETIMES holds a secret says whether it did.
        onDispose { if (held()) LockMemorySweep.afterCredentialReleased() }
    }
}

/** Placed first in every conversation screen: the collections are asked for when it leaves. */
@Composable
internal fun SweepWhenConversationLeaves() {
    DisposableEffect(Unit) {
        onDispose { LockMemorySweep.afterConversationLeft() }
    }
}
