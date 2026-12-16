package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// AttemptTokens — the key-store floor under the wrong-credential counter
// (owner order 2026-12-10). A fake key store stands in for AndroidKeyStore.
// The property under test: a restored (lower) FILE counter cannot buy a guess,
// and no ambiguous or transient key-store state ever reads as "spent".
// ---------------------------------------------------------------------------

private class FakeTokenKeys : AttemptTokenKeys {
    val present = mutableSetOf<String>()
    var containsThrows = false
    var createFailuresLeft = 0
    var createAlwaysFails = false
    var deleteIgnored = false   // delete returns normally but the key stays
    var deleteThrowsAfterDeleting = false
    var createsBeforeKill: Int? = null   // after this many creates every create fails (a process kill)

    override fun contains(alias: String): Boolean {
        if (containsThrows) throw IllegalStateException("key store down")
        return alias in present
    }

    override fun create(alias: String) {
        val left = createsBeforeKill
        if (left != null) {
            if (left <= 0) throw IllegalStateException("killed")
            createsBeforeKill = left - 1
        }
        if (createAlwaysFails) throw IllegalStateException("create failed")
        if (createFailuresLeft > 0) { createFailuresLeft--; throw IllegalStateException("create failed") }
        present += alias
    }

    override fun delete(alias: String) {
        if (deleteIgnored) return
        present -= alias
        if (deleteThrowsAfterDeleting) throw IllegalStateException("delete reported failure")
    }
}

class AttemptTokensTest {

    private fun established(): Pair<FakeTokenKeys, AttemptTokens> {
        val keys = FakeTokenKeys()
        val tokens = AttemptTokens(keys)
        assertTrue(tokens.refill())
        return keys to tokens
    }

    // --- the budget -------------------------------------------------------

    @Test
    fun tokenCount_coversEveryTiersBudget() {
        // An honest user's last allowed attempt must always find a token.
        assertTrue(AttemptTokens.TOKEN_COUNT >= ProtectionLevel.MOST_LENIENT_MAX_ATTEMPTS)
        assertTrue(AttemptTokens.TOKEN_COUNT >= CredentialPolicy.MAX_CONSECUTIVE_ATTEMPTS)
    }

    @Test
    fun wipeFiresAtTheSameAttemptAsBefore_forEveryTier() {
        // The lock screen wipes on a Denied with attempt >= budget. With tokens the
        // attempt number must equal the old file-only number on an honest run.
        for (level in ProtectionLevel.entries) {
            val (_, tokens) = established()
            var failed = 0
            var wipedAt = -1
            for (n in 1..AttemptTokens.TOKEN_COUNT) {
                val spend = tokens.spend()
                assertIs<AttemptTokens.Spend.Spent>(spend)
                val attempt = AttemptTokens.attemptNumber(failed, spend)
                assertEquals(failed + 1, attempt, "honest run: tokens agree with the file counter")
                failed = attempt
                if (attempt >= level.maxConsecutiveAttempts) { wipedAt = attempt; break }
            }
            assertEquals(level.maxConsecutiveAttempts, wipedAt, "tier ${level.name}")
        }
    }

    // --- the attack: restored app files -----------------------------------

    @Test
    fun restoredLowFileCounter_doesNotBuyAGuess() {
        val (_, tokens) = established()
        // Burn 7 attempts (file counter goes to 7 alongside).
        var fileCounter = 0
        repeat(7) {
            val s = tokens.spend()
            fileCounter = AttemptTokens.attemptNumber(fileCounter, s)
        }
        assertEquals(7, fileCounter)
        // The attacker puts back a file copy taken at 0.
        fileCounter = 0
        // Next launch: the floor holds.
        val state = tokens.read()
        assertEquals(7, AttemptTokens.launchSpent(fileCounter, state))
        // Next attempt is the 8th, not the 1st.
        val s = tokens.spend()
        assertEquals(8, AttemptTokens.attemptNumber(AttemptTokens.launchSpent(fileCounter, state), s))
        assertEquals(8, AttemptTokens.attemptNumber(0, s), "even a screen that read the restored 0 counts 8")
    }

    @Test
    fun restoredFilesAfterEveryTokenIsGone_wipeAtLaunch_andNoCheckAllowed() {
        val (_, tokens) = established()
        repeat(AttemptTokens.TOKEN_COUNT) { assertIs<AttemptTokens.Spend.Spent>(tokens.spend()) }
        val state = tokens.read()
        // Launch re-trigger: every threshold any tier can have is reached.
        for (threshold in 1..ProtectionLevel.MOST_LENIENT_MAX_ATTEMPTS) {
            assertTrue(AttemptTokens.tokensProveBudgetSpent(state, threshold, pairPresence = true))
        }
        // And no further guess can be checked.
        assertEquals(AttemptTokens.Spend.Refused, tokens.spend())
    }

    @Test
    fun killBetweenSpendAndCheck_theAttemptStaysSpent() {
        val (_, tokens) = established()
        tokens.spend()                    // spent; process dies before the check
        // Relaunch with a file counter that never got written (0).
        assertEquals(1, AttemptTokens.launchSpent(0, tokens.read()))
    }

    // --- brick-safety: ambiguous and transient states ----------------------

    @Test
    fun legacyInstall_noAnchor_fileCounterAloneAndNeverAWipe() {
        val keys = FakeTokenKeys()
        val tokens = AttemptTokens(keys)
        val state = tokens.read()
        assertEquals(AttemptTokens.State.NotEstablished, state)
        assertEquals(3, AttemptTokens.launchSpent(3, state))
        assertFalse(AttemptTokens.tokensProveBudgetSpent(state, 1, pairPresence = true))
        assertEquals(AttemptTokens.Spend.NotEstablished, tokens.spend())
        assertEquals(4, AttemptTokens.attemptNumber(3, AttemptTokens.Spend.NotEstablished))
        assertTrue(keys.present.isEmpty(), "reading and spending create nothing")
    }

    @Test
    fun legacyInstall_establishesOnFirstSuccessfulOpen() {
        val keys = FakeTokenKeys()
        val tokens = AttemptTokens(keys)
        assertTrue(tokens.refill())
        assertEquals(AttemptTokens.State.Established(AttemptTokens.TOKEN_COUNT), tokens.read())
        assertEquals(0, AttemptTokens.launchSpent(0, tokens.read()))
    }

    @Test
    fun strayTokensWithoutAnchor_areNotEstablished() {
        // An establish interrupted after some tokens and before the anchor.
        val keys = FakeTokenKeys()
        keys.present += AttemptTokens.tokenAlias(0)
        val tokens = AttemptTokens(keys)
        assertEquals(AttemptTokens.State.NotEstablished, tokens.read())
        assertEquals(AttemptTokens.Spend.NotEstablished, tokens.spend())
    }

    @Test
    fun keyStoreReadFailure_isUnknown_neverAWipe_andTheCheckIsRefused() {
        val (keys, tokens) = established()
        keys.containsThrows = true
        val state = tokens.read()
        assertEquals(AttemptTokens.State.Unknown, state)
        assertEquals(2, AttemptTokens.launchSpent(2, state))
        assertFalse(AttemptTokens.tokensProveBudgetSpent(state, 1, pairPresence = true))
        assertEquals(AttemptTokens.Spend.Refused, tokens.spend())
    }

    @Test
    fun spendWhoseDeleteCannotBeProven_isRefused() {
        val (keys, tokens) = established()
        keys.deleteIgnored = true
        assertEquals(AttemptTokens.Spend.Refused, tokens.spend())
        assertEquals(AttemptTokens.State.Established(AttemptTokens.TOKEN_COUNT), tokens.read())
    }

    @Test
    fun spendWhoseDeleteThrowsButLanded_countsAsSpent() {
        val (keys, tokens) = established()
        keys.deleteThrowsAfterDeleting = true
        assertEquals(AttemptTokens.Spend.Spent(1), tokens.spend())
    }

    @Test
    fun launchWipeNeedsThePairProvenPresent() {
        val (_, tokens) = established()
        repeat(5) { tokens.spend() }
        val state = tokens.read()
        assertTrue(AttemptTokens.tokensProveBudgetSpent(state, 5, pairPresence = true))
        assertFalse(AttemptTokens.tokensProveBudgetSpent(state, 5, pairPresence = null), "ambiguous pair: never")
        assertFalse(AttemptTokens.tokensProveBudgetSpent(state, 5, pairPresence = false), "no vault: never")
        assertFalse(AttemptTokens.tokensProveBudgetSpent(state, 6, pairPresence = true), "below threshold")
    }

    // --- refund / refill ----------------------------------------------------

    @Test
    fun refund_givesTheAttemptBack_onlyWhileEstablished() {
        val (_, tokens) = established()
        tokens.spend()
        assertTrue(tokens.refund())
        assertEquals(AttemptTokens.State.Established(AttemptTokens.TOKEN_COUNT), tokens.read())
        assertTrue(tokens.refund(), "nothing missing: a no-op success")
        assertEquals(AttemptTokens.State.Established(AttemptTokens.TOKEN_COUNT), tokens.read())

        val bare = FakeTokenKeys()
        assertFalse(AttemptTokens(bare).refund())
        assertTrue(bare.present.isEmpty(), "refund never establishes (and never writes after a wipe)")
    }

    @Test
    fun refundFailure_costsOneAttempt_neverMore() {
        val (keys, tokens) = established()
        tokens.spend()
        keys.createAlwaysFails = true
        assertFalse(tokens.refund())
        assertEquals(1, AttemptTokens.launchSpent(0, tokens.read()))
    }

    @Test
    fun refill_afterLastAttemptCorrect_restoresTheFullBudget() {
        val (_, tokens) = established()
        repeat(AttemptTokens.TOKEN_COUNT) { tokens.spend() }   // the 10th was correct
        assertTrue(tokens.refill())
        assertEquals(0, AttemptTokens.launchSpent(0, tokens.read()))
    }

    @Test
    fun refillThatCannotComplete_removesTheAnchor_neverAPartialSetUnderAnAnchor() {
        val (keys, tokens) = established()
        repeat(AttemptTokens.TOKEN_COUNT) { tokens.spend() }
        keys.createAlwaysFails = true
        assertFalse(tokens.refill())
        // Not "10 spent" (which would wipe at the next launch): NotEstablished.
        val state = tokens.read()
        assertEquals(AttemptTokens.State.NotEstablished, state)
        assertFalse(AttemptTokens.tokensProveBudgetSpent(state, 1, pairPresence = true))
    }

    @Test
    fun refillSurvivesAFewTransientCreateFailures() {
        val (keys, tokens) = established()
        repeat(3) { tokens.spend() }
        keys.createFailuresLeft = 2
        assertTrue(tokens.refill())
        assertEquals(AttemptTokens.State.Established(AttemptTokens.TOKEN_COUNT), tokens.read())
    }

    @Test
    fun freshEstablishWithFailingCreates_neverCreatesTheAnchor() {
        val keys = FakeTokenKeys()
        keys.createFailuresLeft = 1_000
        val tokens = AttemptTokens(keys)
        assertFalse(tokens.refill())
        assertFalse(AttemptTokens.ANCHOR_ALIAS in keys.present)
    }

    // --- erase ----------------------------------------------------------------

    @Test
    fun eraseAll_removesEverything_anchorFirst() {
        val (keys, tokens) = established()
        assertTrue(tokens.eraseAll())
        assertTrue(keys.present.isEmpty())
        assertEquals(AttemptTokens.ANCHOR_ALIAS, AttemptTokens.ALL_ALIASES.first())
        assertEquals(AttemptTokens.TOKEN_COUNT + 1, AttemptTokens.ALL_ALIASES.toSet().size)
    }

    @Test
    fun eraseAll_thatCannotDelete_reportsIt_andCreatesNothing() {
        val (keys, tokens) = established()
        keys.deleteIgnored = true
        val before = keys.present.toSet()
        assertFalse(tokens.eraseAll())
        assertEquals(before, keys.present)
    }

    // --- establish BEFORE the first check (the update-install window) ----------

    private fun establishLikeTheScreen(
        tokens: AttemptTokens,
        fileCount: Int,
        counterRead: Boolean = true,
        pairPresence: Boolean? = true,
        wipeBlocked: Boolean = false,
    ): Boolean = tokens.establishBeforeCheck(fileCount, counterRead, pairPresence, wipeBlocked)

    /** One lock-screen attempt (establish, spend, count) that is DENIED. Returns the attempt number, or null if refused. */
    private fun deniedAttempt(tokens: AttemptTokens, screenCount: Int): Int? {
        establishLikeTheScreen(tokens, screenCount)
        val spend = tokens.spend()
        if (spend is AttemptTokens.Spend.Refused) return null
        return AttemptTokens.attemptNumber(screenCount, spend)
    }

    @Test
    fun updateInstall_restoredFilesBeforeEveryAttempt_wipeAtTheTierBudget_fromTheFirstAttempt() {
        // The reproduced attack: an older build's vault, the new build installed,
        // the file counter put back to 0 before EVERY wrong attempt.
        for (level in ProtectionLevel.entries) {
            val keys = FakeTokenKeys()
            val tokens = AttemptTokens(keys)
            var wipedAt = -1
            for (n in 1..AttemptTokens.TOKEN_COUNT) {
                val screenCount = AttemptTokens.launchSpent(0, tokens.read())   // restored file: 0
                val attempt = deniedAttempt(tokens, screenCount)!!
                if (attempt >= level.maxConsecutiveAttempts) { wipedAt = n; break }
            }
            assertEquals(level.maxConsecutiveAttempts, wipedAt, "tier ${level.name}: one budget, no more")
        }
    }

    @Test
    fun establishBeforeCheck_honestRun_wipePointUnchanged_forEveryTierAndStartingCount() {
        for (level in ProtectionLevel.entries) {
            for (start in 0 until level.maxConsecutiveAttempts) {
                val tokens = AttemptTokens(FakeTokenKeys())
                var file = start
                var wipedAt = -1
                while (true) {
                    val attempt = deniedAttempt(tokens, file)
                    assertEquals(file + 1, attempt, "tier ${level.name} from $start: the file rule's number")
                    file = attempt!!
                    if (attempt >= level.maxConsecutiveAttempts) { wipedAt = attempt; break }
                }
                assertEquals(level.maxConsecutiveAttempts, wipedAt, "tier ${level.name} from $start")
            }
        }
    }

    @Test
    fun establishBeforeCheck_spentEqualsTheFileCounter() {
        for (c in 0 until AttemptTokens.TOKEN_COUNT) {
            val keys = FakeTokenKeys()
            keys.present += AttemptTokens.tokenAlias(0)          // a leftover from an earlier vault
            val tokens = AttemptTokens(keys)
            assertTrue(establishLikeTheScreen(tokens, c))
            assertEquals(AttemptTokens.State.Established(AttemptTokens.TOKEN_COUNT - c), tokens.read(), "c=$c")
        }
    }

    @Test
    fun killAfterAnchorBeforeSpend_launchTokenRuleFiresExactlyWhenTheFileRuleDoes() {
        for (c in 0 until AttemptTokens.TOKEN_COUNT) {
            val tokens = AttemptTokens(FakeTokenKeys())
            assertTrue(establishLikeTheScreen(tokens, c))       // process dies here
            val state = tokens.read()
            assertEquals(c, AttemptTokens.launchSpent(c, state))
            for (threshold in 1..ProtectionLevel.MOST_LENIENT_MAX_ATTEMPTS) {
                assertEquals(
                    c >= threshold,
                    AttemptTokens.tokensProveBudgetSpent(state, threshold, pairPresence = true),
                    "c=$c threshold=$threshold: the token rule must equal the file rule",
                )
            }
        }
    }

    @Test
    fun firstLaunchAfterUpdate_counterAtBudgetMinusOne_lastAttemptStillChecked() {
        val max = ProtectionLevel.MAXIMUM.maxConsecutiveAttempts
        val tokens = AttemptTokens(FakeTokenKeys())
        // Launch: file counter max-1 is below the threshold, so no launch wipe.
        assertFalse(AttemptTokens.tokensProveBudgetSpent(tokens.read(), max, pairPresence = true))
        assertTrue(establishLikeTheScreen(tokens, max - 1))
        val spend = tokens.spend()
        assertIs<AttemptTokens.Spend.Spent>(spend)
        assertEquals(max, AttemptTokens.attemptNumber(max - 1, spend), "a wrong entry wipes at the budget, as before")
        // A correct entry: the open refills to a full budget.
        assertTrue(tokens.refill())
        assertEquals(0, AttemptTokens.launchSpent(0, tokens.read()))
    }

    @Test
    fun counterAtOrOverTheTokenCount_isNeverEstablished_zeroTokensWouldRefuseForever() {
        // Unreachable on the keypad (the launch file rule wipes first), but never an
        // anchor over zero tokens: the file rule keeps governing.
        for (c in listOf(AttemptTokens.TOKEN_COUNT, AttemptTokens.TOKEN_COUNT + 3, -1)) {
            val keys = FakeTokenKeys()
            assertFalse(establishLikeTheScreen(AttemptTokens(keys), c))
            assertTrue(keys.present.isEmpty(), "c=$c")
        }
        // TOKEN_COUNT - 1 leaves the one token the last allowed attempt needs.
        val tokens = AttemptTokens(FakeTokenKeys())
        assertTrue(establishLikeTheScreen(tokens, AttemptTokens.TOKEN_COUNT - 1))
        assertEquals(AttemptTokens.Spend.Spent(AttemptTokens.TOKEN_COUNT), tokens.spend())
    }

    @Test
    fun noEstablish_onAnyAmbiguousInput() {
        val cases = listOf(
            "counter deferred" to { t: AttemptTokens -> establishLikeTheScreen(t, 0, counterRead = false) },
            "pair ambiguous" to { t: AttemptTokens -> establishLikeTheScreen(t, 0, pairPresence = null) },
            "pair absent" to { t: AttemptTokens -> establishLikeTheScreen(t, 0, pairPresence = false) },
            "wipe in this process" to { t: AttemptTokens -> establishLikeTheScreen(t, 0, wipeBlocked = true) },
        )
        for ((label, call) in cases) {
            val keys = FakeTokenKeys()
            val tokens = AttemptTokens(keys)
            assertFalse(call(tokens), label)
            assertTrue(keys.present.isEmpty(), "$label: nothing created")
            assertEquals(AttemptTokens.Spend.NotEstablished, tokens.spend(), "$label: the file rule governs")
        }
        // Key store unreadable: Unknown, nothing touched.
        val keys = FakeTokenKeys()
        keys.containsThrows = true
        assertFalse(establishLikeTheScreen(AttemptTokens(keys), 0))
        assertTrue(keys.present.isEmpty())
    }

    @Test
    fun establishedSet_isNeverReestablished_fromARestoredLowerFileCounter() {
        val (keys, tokens) = established()
        repeat(7) { tokens.spend() }
        val before = keys.present.toSet()
        assertFalse(establishLikeTheScreen(tokens, 0))
        assertEquals(before, keys.present)
        assertEquals(7, AttemptTokens.launchSpent(0, tokens.read()))
    }

    @Test
    fun killDuringEstablish_beforeTheAnchor_readsNotEstablished_andTheNextAttemptEstablishesCorrectly() {
        for (createdBeforeKill in 0..(AttemptTokens.TOKEN_COUNT - 3)) {   // c = 3: 7 tokens, then the anchor
            val keys = FakeTokenKeys()
            keys.createsBeforeKill = createdBeforeKill
            val tokens = AttemptTokens(keys)
            assertFalse(establishLikeTheScreen(tokens, 3))
            assertFalse(AttemptTokens.ANCHOR_ALIAS in keys.present, "no anchor over $createdBeforeKill tokens")
            val state = tokens.read()
            assertEquals(AttemptTokens.State.NotEstablished, state)
            assertFalse(AttemptTokens.tokensProveBudgetSpent(state, 1, pairPresence = true))
            // Relaunch: the next attempt deletes the stray tokens and counts right.
            keys.createsBeforeKill = null
            assertTrue(establishLikeTheScreen(tokens, 3))
            assertEquals(AttemptTokens.State.Established(AttemptTokens.TOKEN_COUNT - 3), tokens.read())
        }
    }

    @Test
    fun leftoverThatCannotBeDeleted_noEstablish_neverAnUndercountUnderAnAnchor() {
        val keys = FakeTokenKeys()
        keys.present += AttemptTokens.tokenAlias(0)
        keys.deleteIgnored = true
        val tokens = AttemptTokens(keys)
        assertFalse(establishLikeTheScreen(tokens, 4))
        assertFalse(AttemptTokens.ANCHOR_ALIAS in keys.present)
        assertEquals(AttemptTokens.State.NotEstablished, tokens.read())
    }

    @Test
    fun establishedBeforeCheck_errorOutcomeRefund_andLaterRestoresStillCounted() {
        val tokens = AttemptTokens(FakeTokenKeys())
        assertTrue(establishLikeTheScreen(tokens, 2))
        assertIs<AttemptTokens.Spend.Spent>(tokens.spend())
        assertTrue(tokens.refund(), "a neutral Error gives the token back")
        assertEquals(2, AttemptTokens.launchSpent(0, tokens.read()), "a file restored to 0 still reads 2")
    }

    @Test
    fun leftoverSpentStateFromAnEarlierVault_isResetByTheProvisionRefill() {
        val (_, tokens) = established()
        repeat(AttemptTokens.TOKEN_COUNT) { tokens.spend() }   // old vault spent out; its wipe's delete failed
        assertTrue(tokens.refill())                             // the new vault's provision
        assertEquals(0, AttemptTokens.launchSpent(0, tokens.read()))
    }
}
