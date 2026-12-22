package com.vg.run

import android.app.KeyguardManager
import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.google.crypto.tink.Aead
import com.google.crypto.tink.BinaryKeysetReader
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeyTemplates
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.LegacyKeysetSerialization
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.integration.android.AndroidKeysetManager
import com.google.crypto.tink.integration.android.AndroidKeystoreKmsClient
import com.google.crypto.tink.integration.android.SharedPrefKeysetWriter
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Where a platform-keystore key actually lives, verified from `KeyInfo`.
 *
 * Surfaced LIVE IN RELEASE as a plain queryable value (NOT via the
 * LoggingState-gated [LogBuffer], which App Store / Play builds never enable),
 * so a higher layer — RunViewModel / the ProtectionLevel surface — can read it
 * and refuse to advertise a hardware at-rest guarantee the device does not
 * actually provide. [UNKNOWN] means the backing could NOT be verified; callers
 * must treat it as "not hardware" and never assume.
 */
enum class KeystoreBacking { HARDWARE, SOFTWARE, UNKNOWN }

/**
 * Pure, off-device-testable classifier for a Keystore key's hardware backing
 * across the whole minSdk-30 range (kept android-free so a JVM unit test can pin
 * both branches, exactly like [CryptoProvider.isKeystoreClassName]):
 *   - API 31+ read `KeyInfo.getSecurityLevel()` -> [fromSecurityLevel].
 *   - API 30 (no securityLevel; minSdk is 30) read the deprecated-but-present
 *     `KeyInfo.isInsideSecureHardware()` -> [fromInsideSecureHardware].
 * NEVER reports HARDWARE for a level it cannot positively place in secure
 * hardware — the "don't assume hardware when it can't be verified" rule.
 */
object KeystoreSecurity {
    // android.security.keystore.KeyProperties.SECURITY_LEVEL_* (API 31). Mirrored
    // as plain ints so the classifier compiles and unit-tests with no android
    // dependency; these are stable public framework values.
    internal const val SECURITY_LEVEL_UNKNOWN = -1
    internal const val SECURITY_LEVEL_UNKNOWN_SECURE = -2
    internal const val SECURITY_LEVEL_SOFTWARE = 0
    internal const val SECURITY_LEVEL_TRUSTED_ENVIRONMENT = 1
    internal const val SECURITY_LEVEL_STRONGBOX = 2

    /** API 31+ path: TEE / StrongBox / UNKNOWN_SECURE are hardware; SOFTWARE is
     *  software; a bare UNKNOWN (-1) is unverifiable -> [KeystoreBacking.UNKNOWN]. */
    internal fun fromSecurityLevel(level: Int): KeystoreBacking = when (level) {
        SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        SECURITY_LEVEL_STRONGBOX,
        SECURITY_LEVEL_UNKNOWN_SECURE -> KeystoreBacking.HARDWARE
        SECURITY_LEVEL_SOFTWARE -> KeystoreBacking.SOFTWARE
        else -> KeystoreBacking.UNKNOWN
    }

    /** API 30 path (minSdk 30): `isInsideSecureHardware` still gives a definite hardware
     *  vs software answer (it just can't tell TEE from StrongBox). */
    internal fun fromInsideSecureHardware(inside: Boolean): KeystoreBacking =
        if (inside) KeystoreBacking.HARDWARE else KeystoreBacking.SOFTWARE

    // The two load-bearing POLICY decisions a backing verdict feeds, kept here as
    // one shared source of truth so every sink (the Tink master key in
    // [CryptoManager], the Lever-B auth-bound key in [AuthBoundKeyStore], and
    // their unit tests) answers identically and can't silently drift.

    /**
     * May a higher layer ADVERTISE a hardware at-rest guarantee for a key with
     * this [backing]? Only a POSITIVELY-verified [KeystoreBacking.HARDWARE] key
     * qualifies: [KeystoreBacking.SOFTWARE] (extractable) and
     * [KeystoreBacking.UNKNOWN] (unverifiable) both fail — the "never claim
     * hardware we can't prove" rule.
     */
    fun claimsHardware(backing: KeystoreBacking): Boolean =
        backing == KeystoreBacking.HARDWARE

    /**
     * May we ACCEPT a key whose lifecycle we control — a fresh mint, or a stale
     * alias on a NEW Lever-B enable — with this [backing]? Refused ONLY when the
     * key is positively [KeystoreBacking.SOFTWARE] (extractable, no hardware
     * barrier). [KeystoreBacking.HARDWARE] is accepted; [KeystoreBacking.UNKNOWN]
     * is ALSO accepted (fail toward not blocking access — the probe couldn't
     * place it and refusing would over-block devices whose `KeyInfo` isn't
     * derivable), while [claimsHardware] still never claims hardware for it. The
     * two decisions differ EXACTLY on UNKNOWN: never claim it, never refuse it.
     */
    fun acceptsForNewKey(backing: KeystoreBacking): Boolean =
        backing != KeystoreBacking.SOFTWARE
}

/**
 * Byte-level probe for the state of the PERSISTED Tink keyset. Kept as a separate, android-free object for the same reason as
 * [KeystoreSecurity]: this decision is load-bearing, so it must be pinnable by a
 * JVM unit test, and it must NOT depend on a library flag.
 *
 * Why not `AndroidKeysetManager.isUsingKeystore()`: in the pinned tink-android
 * 1.21.0 it is literally `masterAead != null`, i.e. it reports that a Keystore
 * AEAD HANDLE was obtained — never whether the bytes on disk are encrypted. The
 * builder's *second* cleartext fallback (`parseEncryptedKeyset` throws ->
 * `readKeysetInCleartext`) runs with `masterAead` ALREADY SET, so the one state
 * the repair exists for — a cleartext keyset on disk while the Keystore is
 * healthy — reports `isUsingKeystore() == true`. Ask the bytes instead.
 *
 * The discriminator: a cleartext `google.crypto.tink.Keyset` parses with
 * [LegacyKeysetSerialization.parseKeyset]; the `EncryptedKeyset` proto a healthy
 * (wrapped) install persists does NOT — different field numbers/wire types, and
 * the keyset-level validation additionally rejects it (empirically verified
 * against tink-android 1.21.0: `InvalidProtocolBufferException`).
 *
 * Both error directions are safe, which is why a parse is an acceptable oracle:
 * a false CLEARTEXT verdict merely re-writes an already-wrapped keyset with the
 * same key material, and a false WRAPPED verdict is exactly today's behaviour.
 */
internal object KeysetWrapProbe {

    /**
     * Decodes the hex string `SharedPrefKeysetWriter` persists (it stores
     * `Hex.encode(bytes)`; upper case is accepted too). Returns null — meaning
     * "no classifiable bytes" — for an absent/empty/odd-length/non-hex value.
     * Hand-rolled rather than `Hex.decode` so the decoder is total (no throw)
     * and unit-testable without pulling in a `subtle` internal.
     */
    fun hexToBytesOrNull(hex: String?): ByteArray? {
        if (hex.isNullOrEmpty() || hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        var i = 0
        while (i < hex.length) {
            val hi = hexDigit(hex[i])
            val lo = hexDigit(hex[i + 1])
            if (hi < 0 || lo < 0) return null
            out[i / 2] = ((hi shl 4) or lo).toByte()
            i += 2
        }
        return out
    }

    private fun hexDigit(c: Char): Int = when (c) {
        in '0'..'9' -> c - '0'
        in 'a'..'f' -> c - 'a' + 10
        in 'A'..'F' -> c - 'A' + 10
        else -> -1
    }

    /**
     * True when [raw] IS a cleartext Tink keyset, i.e. the AES-256 data key is on
     * disk in the clear with no Keystore involved. Absent/empty bytes are NOT
     * cleartext (nothing to classify — see the callers for the two opposite
     * readings of that). The parsed handle is discarded immediately and never
     * logged: on a `true` verdict it holds live key material.
     */
    fun isCleartextKeyset(raw: ByteArray?): Boolean {
        if (raw == null || raw.isEmpty()) return false
        return try {
            LegacyKeysetSerialization.parseKeyset(
                BinaryKeysetReader.withBytes(raw),
                InsecureSecretKeyAccess.get(),
            )
            true
        } catch (_: Exception) {
            // Not a cleartext keyset: a wrapped EncryptedKeyset, or garbage.
            false
        }
    }
}

/**
 * CryptoManager handles all symmetric encryption and decryption for the app.
 *
 * Keys are generated and managed by Google Tink using the AES-256-GCM algorithm.
 * The keyset is stored in SharedPreferences and wrapped (encrypted at rest) by a
 * master key that lives exclusively in the Android Keystore — it never leaves
 * secure hardware on supported devices.
 *
 * The master key is UNLOCKED-DEVICE-bound (not "auth-bound" — in this codebase
 * that term means the Lever B biometric key in AuthBoundKeyStore): we pre-create
 * it with `setUnlockedDeviceRequired(true)` BEFORE Tink wraps the keyset, so the key —
 * and therefore the entire wrapped keyset and every CryptoProvider-encrypted
 * blob beneath it — can only be unwrapped while the device is unlocked. This
 * denies forensic tooling that images or accesses a locked-but-powered device,
 * matching the iOS posture (`kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`).
 *
 * Installs set up before 2026-05-23 wrapped the keyset under a master key made
 * WITHOUT that flag; it cannot be added in place, so [migrateLegacyMasterKey]
 * re-wraps the same keyset under a new alias (V-03, MasterKeyMigration.kt).
 *
 * @param context Application or activity context used to access SharedPreferences
 *                and the Android Keystore.
 */
class CryptoManager(context: Context) {

    companion object {
        // SharedPreferences file that holds the serialized (wrapped) Tink keyset —
        // BOTH entries below live in it, so the wipe's whole-file delete takes both.
        // Not private: the wipe routine must delete this file.
        const val PREF_FILE_NAME = "run_keyset_prefs"

        // V-03 (2026-12-16): two (alias, entry) slots, decided BY NAME — see
        // MasterKeyMigration.kt. The CURRENT alias is only ever created by this
        // build, always through [buildMasterKeySpec] (unlocked-device-required). The
        // LEGACY alias may predate that flag (installs from before 2026-05-23); no new
        // keyset is ever wrapped under it (only the cleartext repair of an existing
        // legacy entry may still re-create it, hardened), and [migrateLegacyMasterKey]
        // moves the keyset off it. Public so the instrumented tests can name them.
        const val CURRENT_KEYSET_ENTRY = "run_aead_keyset_v2"
        const val CURRENT_MASTER_KEY_ALIAS = "run_master_key_v2"
        const val LEGACY_KEYSET_ENTRY = "run_aead_keyset"
        const val LEGACY_MASTER_KEY_ALIAS = "run_master_key"

        /** One (master key alias, prefs entry) pair. */
        private enum class Slot(val alias: String, val entry: String) {
            LEGACY(LEGACY_MASTER_KEY_ALIAS, LEGACY_KEYSET_ENTRY),
            CURRENT(CURRENT_MASTER_KEY_ALIAS, CURRENT_KEYSET_ENTRY);

            // URI that tells Tink to use the Android Keystore for the master wrapping key.
            val uri: String get() = "android-keystore://$alias"
        }

        /**
         * Serialises every load, the migration and the erase in this (single)
         * process. Without it a load that saw the legacy entry could reach Tink's
         * builder after the migration removed that entry, and the builder GENERATES a
         * new keyset when its entry is absent — a different data key under the old
         * name. The erase takes it too, so a migration step can never land after it.
         */
        private val keyLock = Any()

        /**
         * Verified hardware backing of the active master wrapping key, refreshed
         * on every keyset load (i.e. every CryptoManager construction).
         * LIVE IN RELEASE — a plain value, NOT the LoggingState-gated [LogBuffer]
         * warning — so a higher layer (RunViewModel / ProtectionLevel) can read it
         * to warn the user or refuse to advertise a hardware at-rest guarantee.
         * A [KeystoreBacking.SOFTWARE] master key is extractable from a filesystem
         * image, collapsing CR-1 at-rest protection to the credential alone.
         * Starts [KeystoreBacking.UNKNOWN] until the first crypto use.
         */
        @Volatile
        var masterKeyBacking: KeystoreBacking = KeystoreBacking.UNKNOWN
            private set

        /**
         * REAL consumer surface for [masterKeyBacking]: the
         * master key wraps the whole Tink keyset, so it is the at-rest CR-1
         * barrier for EVERY tier (not just Lever B). Returns true ONLY when that
         * key is positively hardware-backed; a [KeystoreBacking.SOFTWARE]
         * (extractable) or [KeystoreBacking.UNKNOWN] (unverifiable) verdict
         * returns false. Refreshed on every [CryptoManager] construction
         * (`loadSlot` → `auditMasterKeySecurityLevel`).
         *
         * NOT WIRED as of 13ce3610: no production code calls this (only
         * KeystoreBackingClassifyTest's comments name it), so no surface is gated
         * on it today. The honest consumer would be a UI/tier gate. Before advertising a hardware at-rest
         * guarantee — the PRIVATE/MAXIMUM "keyed to this phone's security chip"
         * copy / the runestone hardware assurance — RunViewModel / the
         * ProtectionLevel surface MUST gate on
         * `CryptoManager.isMasterKeyHardwareBacked()`; when it is false, render
         * the "at-rest security falls back to the credential alone" warning
         * instead and do not claim the hardware barrier. NEVER refuse to open the
         * vault on a false result — the data is already at rest, so blocking
         * helps no one and would brick the minority of devices with a software
         * keystore; this is observational + refuse-to-CLAIM, never refuse-access.
         */
        fun isMasterKeyHardwareBacked(): Boolean =
            KeystoreSecurity.claimsHardware(masterKeyBacking)

        /**
         * Cryptographic erasure. Deletes the Android Keystore
         * master key and the wrapped Tink keyset. Without the Keystore key
         * the keyset can never be unwrapped, so every CryptoProvider-encrypted
         * blob — credential verifiers, the PIN-wrapped SQLCipher DB keys
         * (CR-1), the wrong-PIN counter (CR-5) — becomes permanently
         * unrecoverable, even from a disk image taken before the wipe and
         * even if the subsequent file deletions are interrupted. This is
         * why every wipe path must call it FIRST, before deleting databases
         * or prefs: destroying the key is instantaneous and irreversible,
         * whereas file deletion is best-effort and racy.
         *
         * Best-effort and idempotent: a missing alias / absent keyset file
         * is a no-op (e.g. wipe invoked before first crypto use).
         *
         * This used to be ONE unverified
         * `deleteEntry` inside a bare `catch {}` plus an unchecked
         * `deleteSharedPreferences` — the single irreversible step of the whole
         * wipe, with no read-back, no retry and no second kill. A swallowed
         * Keystore failure left the alias alive, and a pre-wipe image of
         * `run_keyset_prefs` + a later unlocked device then reduced CASUAL to an
         * unthrottled offline Argon2id grind (the PIN-attempt counters are wiped
         * too). Now: (1) the alias delete is read back with `containsAlias` and
         * retried; (2) INDEPENDENTLY, the wrapped keyset ciphertext is overwritten
         * in place with random hex of the same length via a synchronous
         * `commit()` BEFORE the file is deleted, so either half alone completes
         * the crypto-erase; (3) the outcome is returned and logged, never
         * silently swallowed. Returns true when at least one half is PROVEN.
         */
        fun eraseMasterKey(context: Context): Boolean {
            val (alias, blobDestroyed) = eraseMasterKeyBothHalves(context)
            return alias != EraseOutcome.UNRESOLVED || blobDestroyed
        }

        /**
         * RÚN-02: the wipe's DEVICE_KEY item. Runs exactly [eraseMasterKey]'s two
         * kills, but reports the ALIAS half alone: DELETED / ALREADY_ABSENT only when
         * `containsAlias` proves the master key gone. A surviving alias over a
         * destroyed keyset is UNRESOLVED on purpose — a pre-wipe image of
         * `run_keyset_prefs` unwraps under that alias forever, and the next keyset
         * would be wrapped by it too — so the wipe stays latched (no new keyset, no
         * fresh setup) until a retry removes it.
         */
        fun eraseMasterKeyChecked(context: Context): EraseResult =
            EraseResult(eraseMasterKeyBothHalves(context).first, EraseResult.STATUS_NONE)

        // V-03: BOTH aliases and BOTH entries. The alias verdict is unresolved while
        // EITHER alias may live (MasterKeyMigrationPolicy.combineAliasOutcomes): the
        // legacy one is usable on a locked phone and unwraps a pre-wipe image of the
        // legacy entry; the current one unwraps a pre-wipe image of the current entry.
        //
        // TWO strikes. The first takes no lock: a load or a migration step in
        // progress (a StrongBox key generation takes seconds) holds [keyLock], and an
        // emergency erase must not wait for it. The second runs under the lock and is
        // the one that PROVES: it removes whatever that step still wrote after the
        // first strike, and later steps are refused (both wipe latches are set before
        // this is called). The verdict is the second strike's read-back; a key that
        // the first one deleted is still reported as deleted.
        private fun eraseMasterKeyBothHalves(context: Context): Pair<EraseOutcome, Boolean> {
            val (firstAlias, _) = eraseStrike(context)
            val (provenAlias, blobDestroyed) = synchronized(keyLock) { eraseStrike(context) }
            val alias = if (provenAlias == EraseOutcome.UNRESOLVED) provenAlias
            else MasterKeyMigrationPolicy.combineAliasOutcomes(
                if (firstAlias == EraseOutcome.DELETED) firstAlias else EraseOutcome.ALREADY_ABSENT,
                provenAlias,
            )
            return alias to blobDestroyed
        }

        private fun eraseStrike(context: Context): Pair<EraseOutcome, Boolean> {
            val legacyAlias = deleteAliasChecked(LEGACY_MASTER_KEY_ALIAS)
            val currentAlias = deleteAliasChecked(CURRENT_MASTER_KEY_ALIAS)
            val aliasOutcome = MasterKeyMigrationPolicy.combineAliasOutcomes(legacyAlias, currentAlias)
            val aliasGone = aliasOutcome != EraseOutcome.UNRESOLVED
            // Second, independent kill: destroy the ciphertext itself. Overwrite
            // (not just delete) so a pre-wipe copy of the file is the only copy that
            // ever held the real blob, and a surviving alias unwraps only junk here.
            // Both entries in ONE synchronous commit.
            var blobDestroyed = false
            try {
                val prefs = context.getSharedPreferences(PREF_FILE_NAME, Context.MODE_PRIVATE)
                val editor = prefs.edit()
                var anyPersisted = false
                for (entry in listOf(LEGACY_KEYSET_ENTRY, CURRENT_KEYSET_ENTRY)) {
                    val existing = prefs.getString(entry, null) ?: continue
                    editor.putString(entry, bytesToHex(generateSecureRandom(maxOf(16, existing.length / 2))))
                    anyPersisted = true
                }
                // Nothing persisted — nothing to destroy; else synchronous, never apply().
                blobDestroyed = !anyPersisted || editor.commit()
            } catch (e: Exception) {
                platformLogWarn("CryptoManager", "keyset overwrite failed: ${e::class.simpleName}")
            }
            val fileGone = try { context.deleteSharedPreferences(PREF_FILE_NAME) } catch (_: Exception) { false }
            if (!aliasGone && !blobDestroyed) {
                platformLogError("CryptoManager", "crypto-erase NOT proven: alias survived and keyset overwrite failed (file deleted=$fileGone)")
            } else if (!aliasGone || !blobDestroyed) {
                platformLogWarn("CryptoManager", "crypto-erase proven by one half only (alias=$aliasGone blob=$blobDestroyed file=$fileGone)")
            }
            return aliasOutcome to blobDestroyed
        }

        /**
         * Deletes one master-key alias and reads it back (three attempts). Only a
         * read-back proving it gone resolves ([WipeErasePolicy.aliasDeleteOutcome]).
         * Log lines carry the attempt number and an exception class only.
         */
        private fun deleteAliasChecked(alias: String): EraseOutcome {
            var everPresent = false
            var goneAfter: Boolean? = null
            for (attempt in 1..3) {
                try {
                    val ks = keyStore()
                    if (ks.containsAlias(alias)) {
                        everPresent = true
                        ks.deleteEntry(alias)
                    }
                    goneAfter = !ks.containsAlias(alias)
                    if (goneAfter == true) break
                    platformLogWarn("CryptoManager", "master key alias survived deleteEntry (attempt $attempt)")
                } catch (e: Exception) {
                    goneAfter = null
                    platformLogWarn("CryptoManager", "master key delete attempt $attempt failed: ${e::class.simpleName}")
                }
            }
            return WipeErasePolicy.aliasDeleteOutcome(everPresent, goneAfter)
        }

        private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        private fun keysetPrefs(context: Context) =
            context.getSharedPreferences(PREF_FILE_NAME, Context.MODE_PRIVATE)

        /**
         * RÚN-02: true when a master-key alias AND its wrapped keyset exist (either
         * slot), i.e. constructing a [CryptoManager] would only LOAD. Any read failure
         * answers false (the mint gate then refuses — the deferrable direction).
         */
        private fun deviceKeyExists(context: Context): Boolean = try {
            val ks = keyStore()
            val prefs = keysetPrefs(context)
            Slot.entries.any { ks.containsAlias(it.alias) && prefs.getString(it.entry, null) != null }
        } catch (_: Exception) {
            false
        }

        /**
         * Builds the [KeyGenParameterSpec] for the Tink master wrapping key.
         * Mirrors the AES-256-GCM / no-padding spec Tink's
         * `AndroidKeystoreKmsClient` would otherwise create by default, but adds
         * `setUnlockedDeviceRequired(true)` so the key can only be exercised
         * while the device is unlocked.
         *
         * We deliberately use `setUnlockedDeviceRequired`, NOT
         * `setUserAuthenticationRequired`: the app's auth factor is its own PIN,
         * not the device credential, and per-operation device-credential prompts
         * would conflict with that model. Unlocked-device binding is the
         * proportionate control for the threat (forensic access to a
         * locked-but-powered device) and mirrors iOS's `WhenUnlocked`-class
         * accessibility.
         *
         * Public so the unlocked-device flag can be asserted directly in tests:
         * it is not exposed by `KeyInfo`, so the spec is the only deterministic
         * place to verify the property. (Available since API 28, so present
         * across the whole minSdk-30 range.)
         *
         * [strongBox] requests the device's dedicated secure element (StrongBox,
         * API 28+) for the strongest hardware binding. Not all devices have one,
         * so callers must catch [StrongBoxUnavailableException] and retry with
         * `false` — see [generateMasterKey].
         */
        fun buildMasterKeySpec(alias: String, strongBox: Boolean = false): KeyGenParameterSpec =
            KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUnlockedDeviceRequired(true)
                .apply { if (strongBox) setIsStrongBoxBacked(true) }
                .build()

        /**
         * Generates the master wrapping key [alias] with the hardened
         * [buildMasterKeySpec] BEFORE Tink is asked to wrap a keyset under it
         * (preferring StrongBox, falling back to the TEE); Tink then finds and
         * reuses it instead of auto-creating one without setUnlockedDeviceRequired.
         *
         * PRECONDITION (every caller): nothing on disk is wrapped by [alias] — its
         * entry is absent, holds a cleartext keyset, or the legacy entry is still
         * the source ([MasterKeyMigrationPolicy.mayGenerateAlias]). Generating over
         * an existing alias REPLACES the key. This used to run as "if
         * `containsAlias` is false, create" on every construction, and
         * AndroidKeyStore also answers false on some daemon errors: a false
         * "absent" over a wrapped keyset would have replaced the only key that
         * opens it. A wrapped entry whose alias is not visible now DEFERS instead
         * ([loadSlot]).
         */
        private fun generateMasterKey(ks: KeyStore, alias: String) {
            fun generate(strongBox: Boolean) =
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
                    .apply { init(buildMasterKeySpec(alias, strongBox)) }
                    .generateKey()
            try {
                generate(strongBox = true)           // prefer the dedicated secure element
            } catch (_: StrongBoxUnavailableException) {
                generate(strongBox = false)          // no StrongBox — fall back to the TEE
            } catch (_: Exception) {
                // Some OEMs signal absent StrongBox with a generic exception
                // rather than the typed one; clean up a half-created alias and
                // fall back rather than failing key creation outright.
                //
                // A generic exception is ambiguous —
                // it can equally be a TRANSIENT keystore outage, and this branch
                // runs exactly once per alias (at the mint or the migration),
                // so a momentary blip used to pin the install to a TEE key for
                // life with no path back: re-attempting StrongBox later would mean
                // deleting the master key, which crypto-erases the vault. Retry
                // once before conceding, and say so loudly when we do concede.
                try { ks.deleteEntry(alias) } catch (_: Exception) {}
                try {
                    generate(strongBox = true)
                } catch (_: StrongBoxUnavailableException) {
                    generate(strongBox = false)
                } catch (e: Exception) {
                    try { ks.deleteEntry(alias) } catch (_: Exception) {}
                    LogBuffer.append(
                        "W", "CryptoManager",
                        "StrongBox keygen failed twice (${e.javaClass.simpleName}) — pinning this install to a TEE key",
                    )
                    generate(strongBox = false)
                }
            }
        }

        /**
         * Builds (or loads) the [AndroidKeysetManager] that stores the wrapped
         * Tink keyset in SharedPreferences under [slot]'s master key. With the entry
         * present the builder only LOADS (never generates); with it absent it
         * generates a keyset and writes it — so callers build only a slot whose
         * entry exists, or the CURRENT slot at a mint.
         */
        private fun buildKeysetManager(context: Context, slot: Slot): AndroidKeysetManager =
            AndroidKeysetManager.Builder()
                .withSharedPref(context, slot.entry, PREF_FILE_NAME)
                .withKeyTemplate(KeyTemplates.get("AES256_GCM"))
                .withMasterKeyUri(slot.uri)
                .build()

        /**
         * The load, under [keyLock]: picks the slot from the two entries
         * ([MasterKeyMigrationPolicy.loadPlan]) and never creates a keyset next to an
         * existing one. An unreadable prefs file is a DEFER, never "absent".
         */
        private fun loadKeysetHandle(context: Context): KeysetHandle {
            val prefs = keysetPrefs(context)
            val (hasLegacy, hasCurrent) = try {
                prefs.contains(LEGACY_KEYSET_ENTRY) to prefs.contains(CURRENT_KEYSET_ENTRY)
            } catch (e: Exception) {
                throw KeyUnavailableException("device keyset store unreadable: ${e.javaClass.simpleName}")
            }
            return when (MasterKeyMigrationPolicy.loadPlan(hasLegacy, hasCurrent)) {
                MasterKeyLoadPlan.MINT_CURRENT -> {
                    // RÚN-02: a mint is refused while an erase is unresolved.
                    if (!WipeErasePolicy.mayMintDeviceKey()) {
                        throw KeyUnavailableException("device key not available (not created)")
                    }
                    // A fresh alias even if one is left over: no entry is wrapped by
                    // it, and an orphan could still open an image of an older entry.
                    val ks = keyStore()
                    try { ks.deleteEntry(CURRENT_MASTER_KEY_ALIAS) } catch (_: Exception) {}
                    generateMasterKey(ks, CURRENT_MASTER_KEY_ALIAS)
                    loadSlot(context, Slot.CURRENT)
                }
                MasterKeyLoadPlan.LOAD_LEGACY -> try {
                    loadSlot(context, Slot.LEGACY)
                } catch (legacyFailure: Exception) {
                    if (!MasterKeyMigrationPolicy.fallbackAfterLegacyFailure(hasCurrent)) throw legacyFailure
                    try { loadSlot(context, Slot.CURRENT) } catch (_: Exception) { throw legacyFailure }
                }
                MasterKeyLoadPlan.LOAD_CURRENT -> loadSlot(context, Slot.CURRENT)
            }
        }

        /**
         * Loads [slot]'s keyset (or, for the CURRENT slot at a mint, lets Tink
         * generate it under the alias just created). Creates the alias ONLY when
         * nothing on disk is wrapped by it; a WRAPPED entry whose alias is not
         * visible is [KeyUnavailableException] — the defer type — never a new key
         * (AndroidKeyStore reports "absent" on some daemon errors too, and a genuinely
         * lost key must not be answered with a new one either). Includes the
         * cleartext repair ([rewrapKeysetUnderKeystore]) for both slots.
         */
        private fun loadSlot(context: Context, slot: Slot): KeysetHandle {
            val ks = keyStore()
            val entryPresent = keysetPrefs(context).getString(slot.entry, null) != null
            if (!ks.containsAlias(slot.alias)) {
                val cleartext = entryPresent && persistedKeysetIsCleartext(context, slot)
                if (!MasterKeyMigrationPolicy.mayGenerateAlias(entryPresent, cleartext)) {
                    throw KeyUnavailableException("device key not visible")
                }
                if (!WipeErasePolicy.mayMintDeviceKey()) {
                    throw KeyUnavailableException("device key not available (not created)")
                }
                generateMasterKey(ks, slot.alias)
            }
            val manager = buildKeysetManager(context, slot)

            // AndroidKeysetManager silently DISABLES the
            // master key and persists the keyset as CLEARTEXT in SharedPreferences if
            // its Keystore probe fails (documented library behaviour), and the read path
            // then prefers that cleartext keyset forever. auditMasterKeySecurityLevel
            // inspects the Keystore KEY (which looks perfectly healthy), never the
            // keyset WRAPPING, so the downgrade is invisible: a transient Keystore outage
            // during first provision leaves every credential verifier, PIN-wrapped DB key
            // and attempt counter readable from a disk image with no Keystore at all.
            //
            // HOW that is detected is load-bearing:
            // the decider is the BYTES ON DISK ([persistedKeysetIsCleartext]), never the
            // library flag. `AndroidKeysetManager.isUsingKeystore()` is exactly
            // `masterAead != null`, and the builder's SECOND cleartext
            // fallback (`parseEncryptedKeyset` throws -> `readKeysetInCleartext`) leaves
            // `masterAead` SET — so the one state this repair exists for (cleartext on
            // disk, healthy Keystore) reported "using keystore" and the repair could
            // never fire. The flag is kept only as a cheap ADDITIONAL trigger for the
            // masterAead == null case (Keystore probe failed at this launch), where the
            // two agree anyway: a wrapped keyset could not have been parsed without it.
            //
            // Detect and re-wrap rather than fail: the cleartext keyset IS the real
            // keyset, so refusing to load it would brick the vault it is meant to protect.
            val handle = if (persistedKeysetIsCleartext(context, slot) || !manager.isUsingKeystore()) {
                rewrapKeysetUnderKeystore(context, slot, manager.keysetHandle)
            } else {
                manager.keysetHandle
            }
            // Whatever key ends up active, verify its hardware backing and publish it
            // to [masterKeyBacking] (live in release).
            auditMasterKeySecurityLevel(ks, slot.alias)
            return handle
        }

        /**
         * V-03: moves the keyset off the LEGACY master key (which may lack
         * `setUnlockedDeviceRequired`) onto a fresh CURRENT one, and deletes the
         * legacy alias once nothing is wrapped by it. The step order and what a
         * failure after each step leaves are [MasterKeyMigrationPolicy.run]; the
         * keyset itself never changes, so nothing else is re-encrypted.
         *
         * ONLY from a foreground session after a real vault unlock
         * (`RunViewModel.recordUnlockBookkeeping` is the one caller,
         * `MasterKeyMigrationWiringSourceTest`); never from a receiver, a service or
         * any system-started component. Every step re-checks, under [keyLock]: the
         * caller's [stillInForeground], the device unlocked (`KeyguardManager`),
         * no wipe in this process ([ProcessWipeLatch]) and no unresolved erase.
         * Idempotent: once migrated it costs one alias read per unlock. Never throws.
         */
        fun migrateLegacyMasterKey(context: Context, stillInForeground: () -> Boolean): MasterKeyMigrationOutcome =
            try {
                synchronized(keyLock) {
                    MasterKeyMigrationPolicy.run(LegacyMigrationSteps(context.applicationContext, stillInForeground))
                }
            } catch (_: Exception) {
                MasterKeyMigrationOutcome.DEFERRED
            }

        /**
         * DEBUG-ONLY fixture for the instrumented migration tests, and a **no-op that
         * answers false in release builds** (`isDebugBuild`): recreates the on-disk
         * state of an install set up before 2026-05-23 — the LEGACY alias made WITHOUT
         * `setUnlockedDeviceRequired`, a keyset in the LEGACY entry wrapped by it —
         * after deleting both slots. Nothing in the app calls it.
         */
        fun installLegacyKeysetForTest(context: Context): Boolean {
            if (!isDebugBuild) return false
            synchronized(keyLock) {
                eraseMasterKeyBothHalves(context)
                AeadConfig.register()
                KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply {
                    init(
                        KeyGenParameterSpec.Builder(
                            LEGACY_MASTER_KEY_ALIAS,
                            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                        ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                            .setKeySize(256)
                            .build(),
                    )
                }.generateKey()
                buildKeysetManager(context, Slot.LEGACY)   // entry absent ⇒ Tink writes a keyset under it
                return keysetPrefs(context).contains(LEGACY_KEYSET_ENTRY)
            }
        }

        private fun migrationGate(context: Context, stillInForeground: () -> Boolean): Boolean =
            stillInForeground() &&
                !ProcessWipeLatch.wipedThisProcess &&
                WipeErasePolicy.mayMintDeviceKey() &&
                context.getSystemService(KeyguardManager::class.java)?.isDeviceLocked == false

        /** The Keystore + prefs steps of [MasterKeyMigrationPolicy]. Runs under [keyLock]. */
        private class LegacyMigrationSteps(
            private val context: Context,
            private val stillInForeground: () -> Boolean,
        ) : MasterKeyMigrationPolicy.Steps {
            private var source: KeysetHandle? = null

            override fun mayProceed(): Boolean = migrationGate(context, stillInForeground)

            override fun legacyKeysetPresent(): Boolean = keysetPrefs(context).contains(LEGACY_KEYSET_ENTRY)

            override fun currentKeysetPresent(): Boolean = keysetPrefs(context).contains(CURRENT_KEYSET_ENTRY)

            override fun loadLegacyKeyset() {
                source = loadSlot(context, Slot.LEGACY)
            }

            override fun mintCurrentAlias() {
                val ks = keyStore()
                try { ks.deleteEntry(CURRENT_MASTER_KEY_ALIAS) } catch (_: Exception) {}
                generateMasterKey(ks, CURRENT_MASTER_KEY_ALIAS)
                if (!ks.containsAlias(CURRENT_MASTER_KEY_ALIAS)) {
                    throw KeyUnavailableException("current master key not created")
                }
            }

            override fun writeCurrentKeyset() {
                val handle = checkNotNull(source)
                // SharedPrefKeysetWriter commits synchronously and throws when the
                // commit returns false; the encryption runs before the write.
                handle.write(
                    SharedPrefKeysetWriter(context, CURRENT_KEYSET_ENTRY, PREF_FILE_NAME),
                    AndroidKeystoreKmsClient().getAead(Slot.CURRENT.uri),
                )
            }

            override fun verifyCurrentKeyset(): Boolean {
                val handle = source ?: return false
                val bytes = readPersistedKeysetBytes(context, CURRENT_KEYSET_ENTRY) ?: return false
                return try {
                    if (KeysetWrapProbe.isCleartextKeyset(bytes)) return false
                    // The exact read AndroidKeysetManager uses (empty associated data),
                    // but one that can never fall back to generating a keyset.
                    val reread = LegacyKeysetSerialization.parseEncryptedKeyset(
                        BinaryKeysetReader.withBytes(bytes),
                        AndroidKeystoreKmsClient().getAead(Slot.CURRENT.uri),
                        ByteArray(0),
                    )
                    reread.keysetInfo.primaryKeyId == handle.keysetInfo.primaryKeyId &&
                        KeysetSameness.roundTripsBothWays(
                            handle.getPrimitive(Aead::class.java),
                            reread.getPrimitive(Aead::class.java),
                        )
                } finally {
                    bytes.fill(0)
                }
            }

            override fun removeLegacyKeyset(): Boolean {
                val prefs = keysetPrefs(context)
                val wrapped = prefs.getString(LEGACY_KEYSET_ENTRY, null)
                if (!prefs.edit().remove(LEGACY_KEYSET_ENTRY).commit()) {
                    // A failed commit (full disk) has already changed the process-wide
                    // map while the file still holds the entry. Put it back, or the
                    // next run in this process reads "legacy absent" and deletes the
                    // alias that still wraps the entry on disk.
                    prefs.edit().putString(LEGACY_KEYSET_ENTRY, wrapped).commit()
                    return false
                }
                return !prefs.contains(LEGACY_KEYSET_ENTRY) && prefs.contains(CURRENT_KEYSET_ENTRY)
            }

            override fun deleteLegacyAlias(): Boolean =
                deleteAliasChecked(LEGACY_MASTER_KEY_ALIAS) != EraseOutcome.UNRESOLVED
        }

        /**
         * Raw bytes of the PERSISTED keyset, exactly as `SharedPrefKeysetWriter`
         * wrote them (the pref holds `Hex.encode(bytes)`). Returns null when the
         * entry is ABSENT or not hex-decodable; the two call sites read that null
         * in DELIBERATELY OPPOSITE directions — see each of them.
         *
         * Never logged and never returned upward: on a cleartext install this
         * array IS the AES-256 data key, so callers zero it after classifying.
         */
        private fun readPersistedKeysetBytes(context: Context, entry: String): ByteArray? =
            try {
                KeysetWrapProbe.hexToBytesOrNull(
                    context.getSharedPreferences(PREF_FILE_NAME, Context.MODE_PRIVATE)
                        .getString(entry, null),
                )
            } catch (_: Exception) {
                // Unreadable prefs — indistinguishable from absent here; the
                // detector below treats that as "nothing to repair", never as a
                // reason to rewrite the one copy of the keyset.
                null
            }

        /**
         * The REAL cleartext detector — over the bytes on disk, not over
         * `AndroidKeysetManager.isUsingKeystore()` (see [KeysetWrapProbe] for why
         * that flag cannot see this state at all).
         *
         * ABSENT reads as NOT cleartext: a missing entry is a first provision (or
         * a keyset Tink is about to write), not evidence of a downgrade. Only a
         * value that positively parses as a cleartext keyset triggers the repair.
         */
        private fun persistedKeysetIsCleartext(context: Context, slot: Slot): Boolean {
            val raw = readPersistedKeysetBytes(context, slot.entry) ?: return false
            return try {
                KeysetWrapProbe.isCleartextKeyset(raw)
            } finally {
                raw.fill(0)   // don't keep a second copy of a cleartext keyset in RAM
            }
        }

        /**
         * The persisted keyset is NOT Keystore-wrapped (Tink fell back to
         * cleartext when its master-key probe failed, at this launch or at any
         * earlier one). Re-wrap it in place under the master key and verify the
         * rewrite took — by re-reading the BYTES, never by asking the library.
         *
         * Re-wrapping rather than refusing is deliberate: the cleartext keyset is the
         * only copy of the key that decrypts this install's vault material, so
         * failing closed on it would destroy exactly what we are trying to protect.
         * If the re-wrap does NOT stick we throw [KeyUnavailableException] — the
         * deferrable type every caller already handles — so the app retries on the
         * next launch instead of silently operating on an unwrapped keyset.
         *
         * Ordering is what makes this brick-safe: `KeysetHandle.write` ENCRYPTS
         * first and only then hands the result to the writer, and
         * `SharedPrefKeysetWriter` throws when the SharedPreferences commit returns
         * false — so an unusable master key (locked device, Keystore outage) or a
         * failed commit throws BEFORE the only copy of the keyset is replaced.
         * Nothing on this path deletes anything.
         */
        private fun rewrapKeysetUnderKeystore(context: Context, slot: Slot, handle: KeysetHandle): KeysetHandle {
            LogBuffer.append(
                "E", "CryptoManager",
                "master keyset is NOT Keystore-wrapped (cleartext in prefs) — re-wrapping",
            )
            val masterAead = AndroidKeystoreKmsClient().getAead(slot.uri)
            handle.write(SharedPrefKeysetWriter(context, slot.entry, PREF_FILE_NAME), masterAead)

            // Verification = the detector IN REVERSE, over the bytes now on disk:
            // the cleartext parse must FAIL. The old check (`verified.isUsingKeystore()`)
            // was vacuous — true whenever `getAead` worked, whether or not the write
            // landed. NOTE the deliberate asymmetry with the pre-write reading of a
            // null/unreadable pref: there it means "nothing to repair"; HERE it means
            // the write did not land, which is a failure.
            val after = readPersistedKeysetBytes(context, slot.entry)
            val stillCleartext = after == null || KeysetWrapProbe.isCleartextKeyset(after)
            after?.fill(0)
            if (stillCleartext) {
                throw KeyUnavailableException(
                    "master keyset could not be wrapped by the Android Keystore"
                )
            }

            // Re-read through the manager too. With the bytes PROVEN not to parse as
            // a cleartext keyset, the only way this build can succeed is Tink's
            // parseEncryptedKeyset path — i.e. the Keystore key really did unwrap
            // what we just wrote.
            val verified = try {
                buildKeysetManager(context, slot)
            } catch (e: Exception) {
                // A PERMANENT invalidation keeps its identity — it has its own,
                // distinct handling upstream — but everything else becomes
                // DEFERRABLE: failing to re-read a keyset we wrote seconds ago is a
                // Keystore/storage problem, never a forged blob, and a bare
                // GeneralSecurityException escaping here could be misread as tamper
                // by the counter path. Class name only in the message — never the
                // exception text, never bytes.
                if (CryptoProvider.isPermanentKeyInvalidation(e)) throw e
                throw KeyUnavailableException(
                    "re-wrapped master keyset could not be re-read: ${e.javaClass.simpleName}"
                )
            }
            LogBuffer.append("I", "CryptoManager", "master keyset re-wrapped under the Keystore key")
            return verified.keysetHandle
        }

        /**
         * Verifies and records the hardware backing of the active master key.
         *
         * Runs across the WHOLE minSdk-30 range — API 31+ via
         * `KeyInfo.getSecurityLevel()`, API 30 via the deprecated-but-present
         * `KeyInfo.isInsideSecureHardware()` — so Android 10/11 are covered, not
         * skipped. The verdict is published to [masterKeyBacking], which is LIVE
         * IN RELEASE (unlike the [LogBuffer] warning, which production builds never
         * enable), so a SOFTWARE-backed (extractable) master key — which collapses
         * at-rest protection to the credential — is surfaced through a queryable
         * channel instead of being silently accepted. We record rather than refuse
         * to launch: refusing would brick the minority of devices with no hardware
         * keystore. Best-effort: an underivable `KeyInfo` yields
         * [KeystoreBacking.UNKNOWN], which callers must treat as "not hardware".
         */
        private fun auditMasterKeySecurityLevel(ks: KeyStore, alias: String) {
            val backing = probeMasterKeyBacking(ks, alias)
            masterKeyBacking = backing
            when (backing) {
                KeystoreBacking.SOFTWARE -> LogBuffer.append(
                    "W", "CryptoManager",
                    "master key is SOFTWARE-backed — extractable; at-rest security falls back to the credential alone",
                )
                KeystoreBacking.UNKNOWN -> LogBuffer.append(
                    "W", "CryptoManager",
                    "master key security level could not be verified — treating as NOT hardware-backed",
                )
                KeystoreBacking.HARDWARE -> LogBuffer.append(
                    "I", "CryptoManager", "master key is hardware-backed",
                )
            }
        }

        private fun probeMasterKeyBacking(ks: KeyStore, alias: String): KeystoreBacking = try {
            val key = ks.getKey(alias, null) as? SecretKey
                ?: return KeystoreBacking.UNKNOWN
            val factory = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore")
            val info = factory.getKeySpec(key, KeyInfo::class.java) as KeyInfo
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.S) {
                KeystoreSecurity.fromSecurityLevel(info.securityLevel)   // API 31+ (guarded)
            } else {
                // API 30 (minSdk): securityLevel is API 31; isInsideSecureHardware still
                // distinguishes secure hardware from software here — a real answer,
                // not a skip.
                @Suppress("DEPRECATION")
                KeystoreSecurity.fromInsideSecureHardware(info.isInsideSecureHardware)
            }
        } catch (_: Exception) {
            // KeyInfo not derivable on this keystore — non-fatal; leave UNKNOWN.
            KeystoreBacking.UNKNOWN
        }
    }

    // The AEAD primitive is the single entry point for encrypt/decrypt operations.
    // It is initialised once and reused for the lifetime of this CryptoManager instance.
    private val aead: Aead

    init {
        // Register all AEAD key types with the Tink runtime.
        // This must be called before any keyset operations.
        AeadConfig.register()

        aead = synchronized(keyLock) {
            // RÚN-02: while a wipe's erase is unresolved, no master key and no keyset may
            // be CREATED — and a fresh keyset wrapped by a SURVIVING old master key is a
            // creation too. Same rule as iOS getOrCreateKey: an existing key (alias AND
            // keyset both present, either slot) still loads; only a mint is refused.
            // Throwing is the existing defer path (CryptoProvider passes
            // KeyUnavailableException through), so nothing is created at all. Neutral
            // message (it can be logged). [loadKeysetHandle] repeats the gate at the
            // two places that could create a key.
            if (!WipeErasePolicy.mayMintDeviceKey() && !deviceKeyExists(context)) {
                throw KeyUnavailableException("device key not available (not created)")
            }
            // Load the keyset from the slot the two entries select (V-03, see
            // MasterKeyMigration.kt); a fresh install mints straight into the CURRENT
            // slot, whose master key is pre-created with the hardened spec so Tink
            // REUSES it (its own auto-create would use a spec without
            // setUnlockedDeviceRequired).
            loadKeysetHandle(context).getPrimitive(Aead::class.java)
        }
    }

    /**
     * Tink AES-256-GCM with [contextInfo] as associated data. The one thing that
     * matters beyond AEAD basics: Tink prefixes a 5-byte key-id header, so every
     * Android device-key blob is 5 B LONGER than the iOS one for the same
     * plaintext — which `SelectorMetaPolicy.isSelectorMetaBlobShaped`'s ≥ 28-byte
     * floor (IV + tag) tolerates on both platforms.
     */
    fun encrypt(plaintext: ByteArray, contextInfo: ByteArray): ByteArray {
        return aead.encrypt(plaintext, contextInfo)
    }

    /** Inverse of [encrypt]; throws `GeneralSecurityException` on a wrong key, tamper or context mismatch. */
    fun decrypt(ciphertext: ByteArray, contextInfo: ByteArray): ByteArray {
        return aead.decrypt(ciphertext, contextInfo)
    }
}
