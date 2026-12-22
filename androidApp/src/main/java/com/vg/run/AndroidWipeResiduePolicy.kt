package com.vg.run

/**
 * The Android wipe's KV_SWEEP verdict (`WipeRoutine.deleteResidue`, stage 2,
 * 2026-12-16). Each part is its own read-back; the item resolves only when EVERY
 * part is proven gone. A part that could not be proven keeps the item UNRESOLVED, so
 * the wipe is never reported complete over it and the RÚN-02 triggers retry it.
 * Pure (no I/O), so the rule is pinned on the JVM (`AndroidWipeResiduePolicyTest`).
 *
 * @param prefsGone every `WipeRoutine.PREFS_FILES` file (XML and `.bak`), `secure_prefs` included
 * @param attemptTokensGone `AttemptTokens.eraseAll()` — every token alias and the anchor read back gone
 * @param pushKeysGone both UnifiedPush key-store aliases read back gone
 * @param torGone both `tor_direct` trees and the legacy Tor blob read back gone
 */
internal object AndroidWipeResiduePolicy {
    fun verdict(prefsGone: Boolean, attemptTokensGone: Boolean, pushKeysGone: Boolean, torGone: Boolean): EraseResult =
        if (prefsGone && attemptTokensGone && pushKeysGone && torGone) {
            EraseResult(EraseOutcome.DELETED, EraseResult.STATUS_NONE)
        } else {
            EraseResult.unresolved(EraseResult.STATUS_STILL_PRESENT)
        }
}
