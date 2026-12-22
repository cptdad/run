package com.vg.run

// ---------------------------------------------------------------------------
// V-03 (2026-12-16): moving the Tink keyset off the LEGACY master key.
//
// `CryptoManager` wraps ONE thing under its Keystore master key: the Tink AEAD
// keyset (the device key every CryptoProvider blob sits under). Installs set up
// before 2026-05-23 have that master key under the alias `run_master_key`
// WITHOUT `setUnlockedDeviceRequired(true)` (the flag cannot be added to an
// existing key), and the old code reused whatever key that alias held. KeyInfo
// reports the flag only from SDK 36.1, so the decision is made BY ALIAS, never by
// asking the key:
//
//   LEGACY  alias `run_master_key`     entry `run_aead_keyset`     (any flags)
//   CURRENT alias `run_master_key_v2`  entry `run_aead_keyset_v2`  (always the
//           hardened spec: only this build creates it, always through
//           `CryptoManager.buildMasterKeySpec`)
//
// Both entries live in the same prefs file (`run_keyset_prefs`), so a wipe's
// whole-file delete takes both. The KEYSET never changes: the same key material
// is re-wrapped, so nothing else on the phone is re-encrypted.
//
// This file is the pure, JVM-testable half: which entry to LOAD, the step ORDER
// of the migration and what a failure after each step means. The steps
// themselves (Keystore + SharedPreferences) are injected by CryptoManager.
// ---------------------------------------------------------------------------

/** Which persisted keyset a [CryptoManager] construction loads. */
internal enum class MasterKeyLoadPlan {
    /** No keyset in either entry: a fresh install (or a wiped one) mints straight into CURRENT. */
    MINT_CURRENT,

    /**
     * The LEGACY entry exists: it is the source of truth until the migration has
     * PROVEN the CURRENT copy and removed it. A CURRENT entry next to it is a copy
     * that may not be verified yet; it is only the fallback when the legacy load
     * fails ([MasterKeyMigrationPolicy.fallbackAfterLegacyFailure]).
     */
    LOAD_LEGACY,

    /** Only the CURRENT entry exists (migrated install, or set up by this build). */
    LOAD_CURRENT,
}

/**
 * What one [MasterKeyMigrationPolicy.run] did. Public: it is the return type of the
 * public `CryptoManager.migrateLegacyMasterKey` (the instrumented tests read it).
 */
enum class MasterKeyMigrationOutcome {
    /** The gate said no (background, locked phone, wipe); nothing was touched. */
    SKIPPED,

    /** Neither entry exists (nothing loaded from either): nothing to do. */
    NOTHING_TO_DO,

    /** A step failed or the gate closed before the legacy entry was removed: the legacy entry still stands. */
    DEFERRED,

    /** The keyset is on the current alias only; the legacy alias is not proven gone yet (retried next time). */
    ALIAS_PENDING,

    /** Current entry only, legacy alias proven gone. */
    DONE,
}

internal object MasterKeyMigrationPolicy {

    /**
     * The load decision, from the two prefs entries as the process-wide
     * SharedPreferences instance holds them. Platform limit: SharedPreferences reads a
     * corrupt file as EMPTY, not as an error, so that case looks like a fresh install
     * here (as it always has); its own `.bak` copy covers a write cut short.
     */
    fun loadPlan(legacyKeysetPresent: Boolean, currentKeysetPresent: Boolean): MasterKeyLoadPlan = when {
        legacyKeysetPresent -> MasterKeyLoadPlan.LOAD_LEGACY
        currentKeysetPresent -> MasterKeyLoadPlan.LOAD_CURRENT
        else -> MasterKeyLoadPlan.MINT_CURRENT
    }

    /**
     * After a LEGACY load failed: try the CURRENT entry if one exists. Safe because
     * the CURRENT entry is only ever written from the loaded legacy keyset (or
     * minted when no legacy entry existed), so a CURRENT entry that decrypts under
     * its own key holds the same keyset. Never mints: with no CURRENT entry the
     * legacy failure is the answer.
     */
    fun fallbackAfterLegacyFailure(currentKeysetPresent: Boolean): Boolean = currentKeysetPresent

    /**
     * May an alias be (re)generated? Only when nothing on disk is wrapped by it:
     * its entry is absent, or holds a CLEARTEXT keyset (the repair). Generating
     * over an alias that merely LOOKS absent (AndroidKeyStore answers
     * `containsAlias == false` on some daemon errors too) would replace the key
     * that wraps the only copy of the keyset.
     */
    fun mayGenerateAlias(entryPresent: Boolean, entryIsCleartext: Boolean): Boolean =
        !entryPresent || entryIsCleartext

    /**
     * The wipe's DEVICE_KEY verdict over BOTH aliases: unresolved while EITHER may
     * live (a surviving legacy alias unwraps a pre-wipe image of the legacy entry,
     * and it is usable on a LOCKED phone), deleted when at least one was deleted.
     */
    fun combineAliasOutcomes(legacy: EraseOutcome, current: EraseOutcome): EraseOutcome = when {
        legacy == EraseOutcome.UNRESOLVED || current == EraseOutcome.UNRESOLVED -> EraseOutcome.UNRESOLVED
        legacy == EraseOutcome.DELETED || current == EraseOutcome.DELETED -> EraseOutcome.DELETED
        else -> EraseOutcome.ALREADY_ABSENT
    }

    /**
     * The migration's steps, injected. Every step may THROW; a throw is a failure of
     * that step. None of them may delete anything the step order below has not
     * already made redundant.
     */
    interface Steps {
        /** Foreground, device unlocked, no wipe in this process, no unresolved erase. Re-asked before EVERY step. */
        fun mayProceed(): Boolean

        /** Is the legacy entry present (process-wide prefs map)? */
        fun legacyKeysetPresent(): Boolean

        /** Is the current entry present (process-wide prefs map)? */
        fun currentKeysetPresent(): Boolean

        /** Loads the legacy keyset into RAM (the source). Never writes, never creates. */
        fun loadLegacyKeyset()

        /**
         * Deletes whatever the current alias holds and generates a fresh one with the
         * hardened spec (StrongBox preferred). Safe here: the legacy entry is still
         * on disk and is the source, so nothing depends on the current alias yet.
         */
        fun mintCurrentAlias()

        /** Wraps the loaded keyset under the current alias into the current entry (synchronous commit). */
        fun writeCurrentKeyset()

        /**
         * Reads the current entry back from the prefs, proves it is NOT cleartext,
         * decrypts it under the current alias, and proves it is the SAME keyset by an
         * AEAD round trip both ways against the loaded legacy keyset.
         */
        fun verifyCurrentKeyset(): Boolean

        /** Removes the legacy entry (synchronous commit, read back absent). True only when proven; a failed commit leaves the entry visible again. */
        fun removeLegacyKeyset(): Boolean

        /** Deletes the legacy alias and reads it back. True only when proven gone. */
        fun deleteLegacyAlias(): Boolean
    }

    /**
     * The step order. What is on disk after a failure (throw, `false`, closed gate,
     * or process death) at each point — every one of them leaves a loadable keyset:
     *
     *  1. load legacy       → nothing written; legacy entry + alias untouched.
     *  2. mint current alias → a fresh current alias; legacy untouched (loads LEGACY).
     *  3. write current     → maybe a current entry; legacy untouched (loads LEGACY;
     *                          the next run rewrites the current entry from it).
     *  4. verify            → a current entry, unproven; legacy untouched (loads LEGACY).
     *  5. remove legacy     → atomic commit: either still there (loads LEGACY) or gone
     *                          over a PROVEN current entry (loads CURRENT).
     *  6. delete legacy alias → the keyset loads from CURRENT either way; a surviving
     *                          alias is retried on every later run.
     *
     * The legacy alias is only ever deleted when the legacy entry is CONFIRMED absent:
     * then it wraps nothing on disk (only an image taken earlier).
     */
    fun run(steps: Steps): MasterKeyMigrationOutcome {
        if (!gate(steps)) return MasterKeyMigrationOutcome.SKIPPED
        val legacy = attempt { steps.legacyKeysetPresent() } ?: return MasterKeyMigrationOutcome.DEFERRED
        if (legacy) {
            if (!gate(steps) || attempt { steps.loadLegacyKeyset() } == null) return MasterKeyMigrationOutcome.DEFERRED
            if (!gate(steps) || attempt { steps.mintCurrentAlias() } == null) return MasterKeyMigrationOutcome.DEFERRED
            if (!gate(steps) || attempt { steps.writeCurrentKeyset() } == null) return MasterKeyMigrationOutcome.DEFERRED
            if (!gate(steps) || attempt { steps.verifyCurrentKeyset() } != true) return MasterKeyMigrationOutcome.DEFERRED
            if (!gate(steps) || attempt { steps.removeLegacyKeyset() } != true) return MasterKeyMigrationOutcome.DEFERRED
        } else {
            val current = attempt { steps.currentKeysetPresent() } ?: return MasterKeyMigrationOutcome.DEFERRED
            if (!current) return MasterKeyMigrationOutcome.NOTHING_TO_DO
        }
        if (!gate(steps)) return MasterKeyMigrationOutcome.ALIAS_PENDING
        return if (attempt { steps.deleteLegacyAlias() } == true) MasterKeyMigrationOutcome.DONE else MasterKeyMigrationOutcome.ALIAS_PENDING
    }

    private fun gate(steps: Steps): Boolean = try { steps.mayProceed() } catch (_: Exception) { false }

    private inline fun <T> attempt(block: () -> T): T? = try { block() } catch (_: Exception) { null }
}

/**
 * The migration's proof that the re-read CURRENT entry holds the SAME keyset as the
 * loaded legacy one: a random probe sealed by each opens under the other. Tink
 * prefixes the key id, so a different keyset (or a different primary key) fails
 * both ways. Never logs; the probe is random and discarded.
 */
internal object KeysetSameness {
    private val AD = "run-master-key-migration-v1".encodeToByteArray()

    fun roundTripsBothWays(source: com.google.crypto.tink.Aead, copy: com.google.crypto.tink.Aead): Boolean = try {
        val probe = ByteArray(32).also { java.security.SecureRandom().nextBytes(it) }
        copy.decrypt(source.encrypt(probe, AD), AD).contentEquals(probe) &&
            source.decrypt(copy.encrypt(probe, AD), AD).contentEquals(probe)
    } catch (_: Exception) {
        false
    }
}
