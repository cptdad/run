package com.vg.run

import kotlin.math.max

// ---------------------------------------------------------------------------
// AttemptTokens — the wrong-credential budget anchored in the platform KEY
// STORE, so restoring the app's files cannot hand out more guesses
// (owner order 2026-12-10; docs/vault-relay-internals.md, "The wrong-attempt
// counter is anchored in the key store").
//
// The durable counter (PinAttemptsStore) lives in app files. Anyone who can
// write those files can copy them, burn guesses and put the copy back: the
// counter is low again (reproduced on Android, debug build via run-as,
// 2026-12-09). This class adds a FLOOR the files cannot move:
//  - TOKEN_COUNT keys sit in the key store; each credential attempt DELETES one
//    BEFORE the credential is checked ("spend, then check");
//  - a successful open re-creates the missing ones (refill);
//  - the ANCHOR key says "the tokens were complete at the last successful open"
//    — it is created only after every token exists, and removed whenever a
//    refill cannot complete, so ANCHOR present ⇒ the gaps are spent attempts.
// Spent attempts = TOKEN_COUNT - tokens present. The screens use
// max(file counter, spent tokens): restoring old files changes the first term
// only. A deleted key-store key does not come back with the files.
//
// Brick-safety (never wipe on an ambiguous state):
//  - ANCHOR absent (an install from before this change, a fresh vault, an
//    interrupted establish, a refill that could not complete) ⇒ NotEstablished:
//    the file counter alone, exactly the old behaviour, never a wipe. The lock /
//    recovery screen establishes the set BEFORE its first credential check, from
//    the file counter it actually read ([establishBeforeCheck]: spent = that
//    counter, so the wipe point does not move); where that is not possible the
//    next successful open establishes (refill).
//  - a key-store read that throws ⇒ Unknown: never a wipe, and no credential
//    check runs on a spend that could not be proven (the attempt is refused).
//  - the launch-time wipe on token evidence also needs the credential pair
//    PROVEN present (VaultSelector.credentialPairPresence() == true).
//
// What it does NOT stop, stated plainly: anyone who runs code as the app (or
// root) can create keys in the app's key-store namespace, or restore the key
// store daemon's own database — the public Android API offers no
// rollback-resistant key deletion. Against them the boundary stays the KDF and
// the credential's strength (the offline grind of CR-1).
//
// Android only. iOS keeps its counter in the Keychain (outside the app
// container), so a container restore cannot roll it back there.
// ---------------------------------------------------------------------------

/**
 * The key-store seam. Every method THROWS on a store failure; none ever answers
 * a guess. Android: AndroidKeyStore aliases (AndroidAttemptTokenKeys).
 */
interface AttemptTokenKeys {
    fun contains(alias: String): Boolean
    fun create(alias: String)
    fun delete(alias: String)
}

class AttemptTokens(private val keys: AttemptTokenKeys) {

    companion object {
        /**
         * Tokens minted at each refill. Must be >= every tier's wrong-credential
         * budget (ProtectionLevel.MOST_LENIENT_MAX_ATTEMPTS, pinned by
         * AttemptTokensTest), so an honest user's last allowed attempt always
         * finds a token. Raising it later reads every existing install as having
         * spent the difference until its next successful open — raise only with
         * a migration.
         */
        const val TOKEN_COUNT: Int = 10

        const val ANCHOR_ALIAS: String = "run_att_anchor_v1"
        private const val TOKEN_PREFIX: String = "run_att_tok_v1_"

        fun tokenAlias(index: Int): String = "$TOKEN_PREFIX$index"

        /** Every alias this class can create — the erase list (anchor FIRST). */
        val ALL_ALIASES: List<String> = listOf(ANCHOR_ALIAS) + (0 until TOKEN_COUNT).map { tokenAlias(it) }

        /** Attempts spent since the last successful open: the larger of the file
         *  counter and the token evidence. Token evidence counts only when
         *  established. */
        fun launchSpent(fileCount: Int, state: State): Int =
            if (state is State.Established) max(fileCount, state.spent) else fileCount

        /** The number of THIS attempt after a spend. */
        fun attemptNumber(previousFailed: Int, spend: Spend): Int =
            if (spend is Spend.Spent) max(previousFailed + 1, spend.spentAfter) else previousFailed + 1

        /**
         * The launch-time re-trigger on token evidence: established, the tokens
         * show [threshold] or more attempts spent, AND the credential pair is
         * PROVEN present ([pairPresence] == true; null / false never wipe). The
         * caller passes the interrupted-wipe threshold, never the live budget.
         */
        fun tokensProveBudgetSpent(state: State, threshold: Int, pairPresence: Boolean?): Boolean =
            state is State.Established && state.spent >= threshold && pairPresence == true

        /**
         * May the lock / recovery screen establish the set BEFORE a credential
         * check, from the file counter it read? Only when every input is POSITIVE:
         * no anchor yet ([State.NotEstablished]; never over an established set,
         * whose floor may be above a restored file counter), the file counter was
         * really read ([counterRead]: not deferred on a device-key outage), the
         * credential pair is PROVEN present (null / false: no vault to protect, or
         * an ambiguous store), no wipe ran or is unresolved in this process (no
         * key-store write after an erase), and [fileCount] leaves at least one
         * token. A count of [TOKEN_COUNT] or more is never established: zero tokens
         * would refuse every check without ever wiping; the file rule (which wipes
         * at the launch check long before such a count) keeps governing instead.
         */
        fun mayEstablishBeforeCheck(
            state: State,
            fileCount: Int,
            counterRead: Boolean,
            pairPresence: Boolean?,
            wipeBlocked: Boolean,
        ): Boolean =
            state is State.NotEstablished && counterRead && pairPresence == true && !wipeBlocked &&
                fileCount >= 0 && fileCount < TOKEN_COUNT
    }

    sealed class State {
        /** No anchor: the file counter alone governs (never a wipe on this). */
        data object NotEstablished : State()
        /** The key store could not be read: no decision, no wipe. */
        data object Unknown : State()
        data class Established(val remaining: Int) : State() {
            val spent: Int get() = TOKEN_COUNT - remaining
        }
    }

    sealed class Spend {
        /** Not established: go on with the file counter only (old behaviour). */
        data object NotEstablished : Spend()
        /** One token proven gone; [spentAfter] attempts are now spent. */
        data class Spent(val spentAfter: Int) : Spend()
        /** The spend could not be proven (store failure) or nothing is left: the
         *  caller must NOT check the credential. */
        data object Refused : Spend()
    }

    private fun presentIndices(): List<Int> = (0 until TOKEN_COUNT).filter { keys.contains(tokenAlias(it)) }

    fun read(): State = try {
        if (!keys.contains(ANCHOR_ALIAS)) State.NotEstablished
        else State.Established(presentIndices().size)
    } catch (_: Exception) {
        State.Unknown
    }

    /**
     * Spend one attempt BEFORE the credential is checked. Only [Spend.Spent] and
     * [Spend.NotEstablished] allow the check; [Spend.Refused] means stop. A
     * spend whose delete cannot be read back as gone is refused (the attempt may
     * be lost; a guess is never free).
     */
    fun spend(): Spend {
        val present = try {
            if (!keys.contains(ANCHOR_ALIAS)) return Spend.NotEstablished
            presentIndices()
        } catch (_: Exception) {
            return Spend.Refused
        }
        val victim = present.minOrNull() ?: return Spend.Refused
        try { keys.delete(tokenAlias(victim)) } catch (_: Exception) { /* read back below decides */ }
        val gone = try { !keys.contains(tokenAlias(victim)) } catch (_: Exception) { false }
        if (!gone) return Spend.Refused
        return Spend.Spent(TOKEN_COUNT - (present.size - 1))
    }

    /**
     * Give back the attempt of a check that proved nothing wrong (the neutral
     * Error / RecoveryRequired, or an attempt aborted before the check). Re-creates
     * one missing token, only while established. Best-effort: a failure costs the
     * user that one attempt until the next successful open, never the vault.
     */
    fun refund(): Boolean = try {
        if (!keys.contains(ANCHOR_ALIAS)) {
            false
        } else {
            val missing = (0 until TOKEN_COUNT).firstOrNull { !keys.contains(tokenAlias(it)) }
            if (missing == null) true else ensure(tokenAlias(missing), tries = 1)
        }
    } catch (_: Exception) {
        false
    }

    /**
     * After a SUCCESSFUL open only: re-create every missing token, then the
     * anchor. If the set cannot be completed the anchor is removed, so an anchor
     * never stands over a partial set (a key-store hiccup then means the old
     * file-only rule until the next open, never a smaller budget or a wipe).
     * Also the establish step for an install that has no anchor yet.
     */
    fun refill(): Boolean {
        var complete = true
        for (i in 0 until TOKEN_COUNT) {
            if (!ensure(tokenAlias(i))) complete = false
        }
        if (complete) complete = ensure(ANCHOR_ALIAS)
        if (!complete) {
            try { keys.delete(ANCHOR_ALIAS) } catch (_: Exception) { /* best-effort */ }
        }
        return complete
    }

    /**
     * Establish the set BEFORE the first credential check (the lock and recovery
     * screens, right before [spend]), so restoring the app's files buys nothing
     * from the first attempt on — not only after the first successful open. Runs
     * only when [mayEstablishBeforeCheck] allows it. The set is made to show
     * exactly [fileCount] attempts spent, so the next attempt number
     * max(file counter + 1, spent tokens) equals the file rule's on an honest run.
     *
     * Order (each step's kill reads NotEstablished or a correctly counted state):
     *  1. every leftover alias deleted and read back gone (a leftover token would
     *     under-count; a delete that cannot be proven ⇒ give up, file rule);
     *  2. tokens [fileCount] until [TOKEN_COUNT] created ([spend] takes the lowest
     *     index first, so this is the shape [fileCount] spends leave);
     *  3. the count read back as exactly TOKEN_COUNT - [fileCount];
     *  4. the anchor LAST. A failure removes the anchor, as [refill] does.
     * Never throws. True ⇒ established with [fileCount] spent.
     */
    fun establishBeforeCheck(
        fileCount: Int,
        counterRead: Boolean,
        pairPresence: Boolean?,
        wipeBlocked: Boolean,
    ): Boolean {
        if (!mayEstablishBeforeCheck(read(), fileCount, counterRead, pairPresence, wipeBlocked)) return false
        if (!eraseAll()) return false
        var complete = true
        for (i in fileCount until TOKEN_COUNT) {
            if (!ensure(tokenAlias(i))) { complete = false; break }
        }
        if (complete) complete = try { presentIndices().size == TOKEN_COUNT - fileCount } catch (_: Exception) { false }
        if (complete) complete = ensure(ANCHOR_ALIAS)
        if (!complete) {
            try { keys.delete(ANCHOR_ALIAS) } catch (_: Exception) { /* best-effort */ }
        }
        return complete
    }

    /**
     * Delete the anchor FIRST (so an interrupted erase reads NotEstablished, never
     * "spent"), then every token. Returns true when all are read back absent. Never
     * throws; creates nothing.
     */
    fun eraseAll(): Boolean {
        var allGone = true
        for (alias in ALL_ALIASES) {
            try { keys.delete(alias) } catch (_: Exception) { /* read back below decides */ }
            val gone = try { !keys.contains(alias) } catch (_: Exception) { false }
            if (!gone) allGone = false
        }
        return allGone
    }

    private fun ensure(alias: String, tries: Int = 3): Boolean {
        repeat(tries) {
            try {
                if (keys.contains(alias)) return true
                keys.create(alias)
                if (keys.contains(alias)) return true
            } catch (_: Exception) { /* retry */ }
        }
        return false
    }
}
