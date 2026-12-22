# Vault & relay-protocol internals (authoritative reference)

**This file is the single source of truth** for the encrypted-vault security model and the relay/message protocol. Read it in full before modifying — or making any security claim about — vault/KDF/device-key/wipe code or `MessageManager`/`RatchetManager`/envelope code. ARCHITECTURE.md keeps only pointers here.

## Encrypted vault (core security primitive)

`VaultSelector` gates unlock to the single encrypted vault, implemented per platform behind the `VaultDatabase` interface (`DatabaseManager` on Android / SQLCipher, `IosVaultDatabase` on iOS). The entered PIN is checked with **constant-time comparison** against a stored verifier; on a match the PIN-wrapped SQLCipher passphrase is unwrapped and the DB opened (CR-1: the DB key is bound to **both** the PIN and a device key, so neither alone can open it). Precise limitation: the device-key factor is hardware-*rooted at rest* on both platforms — Android wraps a Tink AEAD keyset with a non-exportable AndroidKeystore key (StrongBox-preferred, `setUnlockedDeviceRequired(true)`); iOS stores the device key under `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` (keybag/UID-bound). By default (Lever B off) it is **not** Secure-Enclave-resident on iOS (no SE-generated key) and the Android Tink keyset is software once unwrapped in RAM, so on a *live, unlocked* device the default device-key half is reachable and security leans on the PIN at the **KDF below**. Don't describe the default device key as "hardware-backed" without this nuance. **The memory-hard KDF and biometric hardening ARE now implemented (do not repeat the old "not yet" wording):** new provisions and change-PIN use **Argon2id — `KDF_VERSION_3` is `CURRENT_KDF_VERSION`** (64 MiB × 3 passes; `PlatformCrypto.argon2id`); legacy `KDF_VERSION_2` (PBKDF2-600k) / v1 vaults still verify with the KDF they were written with (upgrade-only, no downgrade). And **Lever B (opt-in, HW auth-bound DB key) shipped** — Android wraps the DB key with an AndroidKeystore RSA key gated by the platform `BiometricPrompt`; iOS with a **Secure Enclave** ECIES key (`SecureEnclaveHelper.swift`) — via the `DbKeyProtector` seam (`ab:` blobs on both platforms). `VaultFactory` keeps platform-specific instantiation out of `commonMain`.

### The vault schema has NO message table (v9, 2026-09-15)

Messages are never written to disk — the store listing says so, `VaultDatabase` exposes no message method, and nothing has inserted one since 2026-05-24. But that change removed the **writer** and left the **table**, so the claim was true of the code and false of the data: a vault provisioned by a pre-2026-05-24 build and never wiped still held every message row it ever received, encrypted under a key one compelled PIN recovers. Schema **v9** destroys it, on both platforms, on the first open after the update.

- **Android** — `DATABASE_VERSION` 8 → 9. The `oldVersion < 9` step in `DatabaseManager.onUpgrade` turns `secure_delete` ON first (it is consulted at FREE time, so the pages the drop frees are zeroed as they are freed, not merely unlinked) and then runs `DROP TABLE IF EXISTS Messages`. The VACUUM that returns those pages to the OS **cannot** run there — SQLite forbids VACUUM inside a transaction and `SQLiteOpenHelper` wraps `onUpgrade` in one — so the helper records `droppedLegacyMessagesTable` and `init` issues the VACUUM as its very last statement, after the open has committed. `MigrationBundleCodec.CURRENT_SCHEMA` moves with the version (`MigrationSchemaPinTest` fails the build otherwise); the device-move bundle never carried messages, so a v9 bundle is byte-compatible with a v8 importer, which will nevertheless answer the conservative `SCHEMA_TOO_NEW` — non-destructive, and it tells the user to update the new phone.
- **iOS** — there is no `user_version` counter (the schema is idempotent-create), so the DROP *is* the migration and it replaces the `CREATE TABLE IF NOT EXISTS messages` that used to stand there. `createTables` (right after `_meta` exists) probes `sqlite_master` for the table and only when it is present does it `DROP` + `VACUUM`, outside any transaction (`createTables` is called from `init`, never from `withTransaction`) and before `init`'s second `protectDbFiles`, which re-protects the sidecars the rewrite materialises. Absent ⇒ both are skipped, so a fresh vault never pays for a whole-file rewrite on launch.
- **A failed VACUUM is retried (K-09, both platforms).** Once the DROP has landed the probe can no longer see the table, so a VACUUM that failed after it (BUSY, no temp space, process death) used to be retried never. Both statements are now checked; the `_meta` singleton `legacy_vacuum_pending` (`LEGACY_VACUUM_PENDING_META_KEY`) is written only AFTER the drop committed and removed only AFTER a VACUUM succeeded, and every open that finds it retries the VACUUM (iOS `dropLegacyMessagesTable`, Android the end of `DatabaseManager.init`). Not carried by a move (no `MoveMetaPolicy` allow prefix matches it), erased by the wipe with every other row. Residual: a marker write that fails AND a VACUUM that then fails too leaves nothing to retry from (one open, two independent failures).

Every step of this is wrapped on both platforms: **a vault that opened is a vault that opened.** A failed VACUUM costs unreclaimed free pages, never an unlock; on iOS a drop that did not land simply re-runs at the next open, because the probe — not a stored version — is the gate, and a VACUUM that did not land re-runs from the K-09 marker. Nothing else moved: `_meta`, `wipeAllTables`, `ratchetMetaKeysForContact`/`GroupMetaKeys` and the `VaultDatabase` interface are untouched (the interface never had a message method to remove), and the two per-contact / wipe-all `DELETE FROM messages` statements simply went away with the table. Do not re-add a message table "just for a cache": `LegacyMessageTableRemovalTest` (JVM source guard over BOTH actuals), `LegacyMessagesMigrationTest` (Android instrumented, real v8 → v9 SQLCipher fixture) and `IosLegacyMessagesDropTest` (iosTest, scripted bridge) exist to catch it.

### What can open the vault (the complete list)

Enumerating decrypt paths from the paragraph above alone MISSES one. There are **two independent** ways into the vault:

1. **The credential (PIN / passphrase)** — the CR-1 path described above: verifier match → PIN-wrapped SQLCipher passphrase unwrapped under the device key.
2. **The recovery code** — `VaultStoreKeys.RECOVERY_BLOB` (`vlt_rc`) wraps the *same SQLCipher passphrase* (stable across PIN changes; re-keyed only on a tier strengthening, and the enable that mints a code re-keys FIRST — see `vlt_cn` below) under a user-held 160-bit Base32 code, **completely independent of the PIN** (`VaultSelector.enableDbKeyAuthBindingWithRecovery` / `recoverWithCode`). It exists so Lever B cannot brick a vault when the hardware key dies. Consequences: it MUST be crypto-erased by every wipe path (it is — `IosUserDefaultsKeys.all` / `WipeRoutine`), and it is a second credential sink that needs the same rate limiting as unlock (fixed 2026-07-19). `recoverWithCode` deliberately commits the plain (Lever-B-off) blob and deletes the recovery blob **before** the vault open, so a failed open leaves a usable plain vault rather than a brick — do not "fix" that ordering. **After the open, a PRIVATE vault on a device that can still hardware-bind is re-armed at once** (`reconcileTierAfterRecovery` → `tryReEstablishLeverBAfterRecovery`): Lever B goes back on and `vlt_rc` is re-minted under the **same** user-held code, which therefore STAYS a live second decrypt path — the user-facing copy (`protection_recovery_entry_subtitle`, SECURITY_OVERVIEW "Recovery code") must say so, never "the hardware lock stays off". Only when the device can no longer bind (or the re-arm's round trip / read-back fails) does the vault stay plain with `vlt_rc` gone; a later enable then mints a NEW code.

**`vlt_rp` — the recovery-enable pending marker (2026-08-02).** Enabling Lever B is two-phase, and abandoning it between the phases (back press, auto-lock mid-transcription, backgrounding, process death) used to leave `vlt_rc` on disk forever over a still-plain vault: a live second decrypt path the user believes was never created. `VaultStoreKeys.RECOVERY_PENDING` (`vlt_rp`) is a device-key-authenticated marker armed **before** the `vlt_rc` write and cleared by every path that legitimately claims or drops the blob; `unlock()` purges an orphan only when the marker is armed AND the key blob is provably plain. Three rules that are load-bearing and non-obvious:

- **The arm-before-evidence ordering is the deliberate INVERSE of the inactivity/wrong-PIN anchors.** Those markers authorise a *wipe*, so they must never precede their evidence. This one authorises only a `vlt_rc` delete over a proven-plain blob, so the dangerous direction is a *missing* marker. Do not harmonise them.
- **`tryReEstablishLeverBAfterRecovery` clears the marker BEFORE re-minting `vlt_rc`.** That path deliberately re-mints under the *same* user-held code so the code the user already wrote down keeps working; moving the clear after the auth-bound commit re-opens a false fire that silently revokes a code the UI still promises. Two of that path's failure modes (a silent `kvPut` no-op on a locked keybag, and a throw) leave the plain+blob state permanently, so this is not a race that can be ignored.
- **Fail toward NONE on every ambiguous read, and never purge while an iOS write-ahead journal or an in-RAM pending auth-bound blob is live** — deferred journal replay can commit the `ab:` blob at a *later* launch than the one that purged, which would land an auth-bound vault with no recovery path.

The fix is prospective only: vaults that already carry an orphan have no marker and are never purged, because that on-disk state is genuinely ambiguous between an abandoned enable and a post-recovery re-establish.

### `vlt_cn` — the SQLCipher key rotation on a credential TIER UPGRADE (2026-08-02)

The SQLCipher passphrase used to be minted once at provision and never regenerated, so an archived `vlt_c` captured while the vault was weak, plus that old credential, plus the still-current device key, opened **today's** vault: a vault's effective protection was the weakest configuration it had ever had, permanently, for anyone holding a copy from that era. `VaultDatabase.rekey` + `VaultFactory.probeKey` now retire that archived wrap on the one transition where it matters.

**Scope: every tier STRENGTHENING, nothing else (RUN-01, 2026-11-12).** Until RUN-01 only Decent → Maximum re-keyed; Decent → Secure and Secure → Maximum kept the provision-time key, so an archived Decent-era (or Secure-era) `vlt_a` + `vlt_c` + the old PIN + the device key still opened the strengthened vault. Each of the three transitions now re-keys, always while `vlt_c` is **plain** (so the `vlt_cn` record is a plain wrap and the unlock reconcile never raises a second biometric prompt) and never over a live recovery code:

- **Decent → Maximum** — inside `changeCredentialInner` (`mayRotateDbKey`), unchanged: a credential **upgrade** (PIN → passphrase), `vlt_rc` absent/forged, plain blob, a live handle (`vaultProvider`, wired from `RunViewModel.vault` / `IosAppController.vault`), nothing pending.
- **Decent → Secure** — inside `enableDbKeyAuthBindingWithRecovery`, after the credential verified and BEFORE the hardware wrap and the recovery code: batch `{vlt_c (byte-identical), vlt_cn}` under the current KEK → re-key → probes → read-back-gated promotion. Only `RotationResult.ROTATED` (PROMOTE **and** a proven promotion) goes on; the enable then re-reads `vlt_c`, proves the new key **opens the file** (`probeKey`), and only then seals `vlt_rc` over it — so the code the user is shown and acknowledges is never dead. Anything else returns `Failed` with **no code minted** (vault plain, PIN opens it; an unresolved record is the unlock reconcile's). `finalizeDbKeyAuthBinding` refuses while a `vlt_cn` record is pending.
- **Secure → Maximum** — the credential change still cannot re-key (the `ab:` blob and a PROVEN `vlt_rc` veto it). The Settings chain (both platforms, `ProtectionUpgradePlan.rotatesDbKeyAfterLeverBDrop`) calls `VaultSelector.rotateDbKeyAfterTierUpgrade(credential)` strictly AFTER `setDbKeyAuthBinding(false)` has proven the plain blob and removed `vlt_rc` — Maximum keeps no recovery code, so there is none to kill. It verifies the credential (KEK source; rate-limited by the change-PIN floor) and runs the same batch → re-key → probes → promotion. Best-effort: the MAXIMUM tier is honest either way.

The two non-credential paths share one pure gate, `DbKeyRotationPolicy.strengtheningRotation`: auth-bound blob or no live handle ⇒ SKIP (onboarding enables before the session owns the handle — the unchanged flow); a pending record, an iOS journal pending/unknown, or an UNREADABLE `vlt_rc` ⇒ DEFER (the step refuses, nothing written, retried later); a **PROVEN** `vlt_rc` ⇒ SKIP — the recovery-blob veto stays absolute: `vlt_rc` wraps the current passphrase under a 160-bit code displayed once and never persisted, so a re-key would silently kill a code the user has written down. Still never on a same-tier PIN rotation and never on `recoverWithCode` / its Lever B re-establish (which re-mints under the SAME code). Known residuals: a vault that reached Secure or Maximum-via-Secure BEFORE this fix is not retro-rotated (a PRIVATE vault would need a replacement code shown — new UI); a crash between the Lever B drop and the post-drop rotation leaves that vault unrotated, and a later re-apply has no credential in hand (`credentialKindProven` skips the chain); Secure → Maximum with an already-proven passphrase (no credential chain) never rotates.

**The invariant is `union {vlt_c, vlt_cn} always contains the key the file is encrypted with`** — the same shape as the read-capability rotation (below), and the reason no cross-storage-engine 2PC is needed. Batch A (one `putStringsSync`) writes the new verifier, `vlt_c` = the **OLD** key under the NEW KEK, and `vlt_cn` = the **NEW** key under the NEW KEK; only then, gated on `vlt_cn` reading back, does the re-key run. Four rules are load-bearing:

- **Decide from probes, never from `rekey`'s return value.** `sqlite3_rekey_v2` returns `SQLITE_OK` on both its commit and its rollback branch. Exactly one of `probeKey(new)` / `probeKey(old)` answering `true` is the only actionable outcome; **both or neither ⇒ change nothing and keep both records**, because `probeKey` cannot distinguish "wrong key" from "could not tell", and keeping the old key over an already-rotated file is a brick.
- **The promotion's read-back gate is mandatory.** Promotion is a pure byte copy of `vlt_cn` onto `vlt_c`, and `remove(vlt_cn)` may only follow a **proven** write: on iOS `kvPut` no-ops silently on a locked keybag while `remove` may still succeed (whether `SecItemDelete` works on a locked keybag is NOT measured — `KeychainHelper.kvRemove`'s comment claims the opposite; see "A wipe's deletions are CHECKED" below), so a dropped copy plus a successful delete leaves `vlt_c` on the old key over a new-key file. Permanent brick. The gate is right under either answer.
- **`unlock()` reconciles before `migrateCredentialToCurrentKdf`**, gated on one cheap `contains` so the steady state is untouched. `vlt_c`'s key is tried first; if it opens, the rotation never landed and the record is dropped. Otherwise `vlt_cn`'s key is tried and promoted **strictly after** the confirmed open — the open is the only positive evidence about which key the file holds. Neither opening is the existing neutral `Error`: never `Denied`, never a wipe, and the records are never removed on an ambiguous path.
- **Anything that re-wraps `vlt_c` under a fresh KEK must refuse while a record is pending** — the credential change, the KDF migration and the Lever-B enable all defer benignly, because a new KEK would make `vlt_cn` unreadable and collapse the union to one record. The Lever-B finalize refuses too (an `ab:` blob next to a plain `vlt_cn` could be overwritten by the reconcile's promotion).
- **Probe `false` is never acted on alone.** On iOS (rollback journal since RUN-02) a probe can block on a concurrent commit and answer `false` on `SQLITE_BUSY`. The only new use of a lone probe is the enable's "does the rotated key open the file?" check, and its `false` only refuses to mint the code (no write, no delete).

A change-credential that reports SUCCESS never reports the rotation's outcome: the credential change has landed, and turning a rotation that may well have succeeded into a reported failure sends the user back to re-enter a credential that already works. Concurrency is deliberately not quiesced — Android's pool NPEs when a statement is in flight, which the library turns into a loud, non-destructive `false`, and the probes decide either way.

### Android adopts SQLCipher's raw-key mode WITHOUT a rekey (2026-10-07)

Android created every vault in SQLCipher **passphrase mode**: the 32 random bytes `VaultSelector` unwraps (dbKey, "R") are stretched by SQLCipher with PBKDF2-HMAC-SHA512 × 256 000 and the 16-byte salt at offset 0 of `run.db` — on **every** open. Measured on a Samsung A13 (Dimensity 700), same file: **2090 ms** passphrase open vs **5.7 ms** raw-key open. Stretching a uniformly random 256-bit key buys nothing, so an Android vault now *adopts* raw-key mode. iOS is unchanged — it has always opened in raw-key mode with R itself (`x'<hex R>'`, `SwiftDatabaseBridge`), so it has no stretch to skip and its `VaultFactory` keeps the "unsupported" defaults.

- **No rekey, no page touched.** K' = PBKDF2-HMAC-SHA512(R, file salt, 256 000, 32) is exactly the key SQLCipher derives in passphrase mode; opening with the 67-byte raw keyspec `x'<hex K'>'` reads the salt from the same header and derives the page-HMAC key from (K', salt) exactly as after the stretch, so both modes open the byte-identical file and each reads every page the other writes. `RawKeyAdoptionTest` (androidTest, real device) is the gate and proves: passphrase-created → raw open with `cipher_integrity_check` clean and the file hash unchanged; raw-created (explicit salt) → passphrase open; raw-handle writes → passphrase read; wrong K' → non-destructive failure; a re-key from a raw-opened handle → a passphrase-mode file under the new key that can itself be adopted. If any of that ever stopped holding, adoption stops at the probe and the vault stays in passphrase mode.
- **The mode lives INSIDE the KEK-AEAD'd inner plaintext** of `vlt_c` — the bytes `aesGcmEncrypt(·, kek, VaultCryptoContexts.DBKEY_INNER)` seals, which `vlt_cn` and every `ab:` blob also wrap — never in a separate store key and never outside the KEK layer. `32 B = R` (legacy, untagged ⇒ PASSPHRASE, establish-on-read) · `33 B = R‖0x01` (PASSPHRASE, tagged) · `65 B = R‖0x02‖K'` (RAW) · anything else ⇒ malformed ⇒ the unlock's neutral `Error` (`DbKeyPayloadCodec.decodeDbKeyPayload`). **R is kept in every payload**, so every payload can always be opened in passphrase mode; the unlock tries the tagged mode first and falls back to R (`openModeOrder`). A raw-open failure is never `Denied`, never a wipe.
- **The promotion rule** (`rawKeyAdoptionAllowed` + `rawKeyAdoptionMayCommit`, both pure and pinned by commonTest `RawKeyAdoptionDecisionTest`): only after THIS unlock's vault open succeeded in **passphrase mode** with R; not when the KDF migration or the `vlt_cn` reconcile rewrote the credential blobs in this unlock; `vlt_cn` confirmed absent and no iOS write-ahead journal pending (unknown ⇒ refuse); an `ab:` blob additionally needs a **PROVEN** `vlt_rc`. Then K' is derived from the file's salt, `VaultFactory.probeRawKey(K')` must OPEN the real file, `vlt_c` must still be the blob this unlock unwrapped, and a plain blob must round-trip (unwrap + decrypt back to the exact payload) — then ONE `putStringSync` of `vlt_c`, read back. A torn or dropped write is harmless: old and new blob both carry R. New provisions run the same evidence chain right after the provision's own create, so a new Android vault is raw-key from its first unlock.
- **Lever B (`ab:`) vaults are re-wrapped during unlock, not skipped.** The re-seal is wrapped under the SAME live auth-bound key that unwrapped it seconds earlier — a public-key op with no second biometric prompt, the identical unverified re-wrap change-PIN and the KDF migration already perform — and only behind a PROVEN recovery blob, which wraps R and so stays valid (adoption never changes R). `maybeReconcileLegacyAuthBoundKey`, `setDbKeyAuthBinding`, the enable/finalize pair and `tryReEstablishLeverBAfterRecovery` all re-wrap the inner ciphertext VERBATIM, so they never disagree with the tag.
- **What can never migrate, by design.** `vlt_rc` wraps R only (the code is never persisted, so it can never learn K'): `recoverWithCode` keeps opening in passphrase mode with R, keeps its ordering (plain blob committed + `vlt_rc` deleted BEFORE the open), and commits a PASSPHRASE-tagged payload; the next normal unlock re-adopts. A key rotation pending (`vlt_cn`) blocks adoption; every re-wrap (change-PIN, KDF migration) re-seals the whole payload, so it never drops an adopted vault back to passphrase mode. A re-key's target is always passphrase mode (`rekey` hands SQLCipher the raw new bytes): the new `vlt_cn` record is a PASSPHRASE payload, the rotation probes probe the OLD key in every mode its payload offers, and the vault re-adopts on the unlock after the rotation resolves. Debug and release builds behave identically here (this is not the Argon2 cost gate).
- **Costs and trade-offs.** The adopting unlock pays the passphrase open plus one PBKDF2 (≈2 s each on an A13) once; steady-state unlocks then skip it. K' sits next to R inside the same KEK-AEAD — no new secret, it is a function of R. **Downgrade**: an older build reading a 33/65-byte payload hands it to SQLCipher as a passphrase and gets `NOTADB` ⇒ the neutral, non-counting `Error` on every unlock until the app is upgraded again (no wipe, no data loss; Play/App Store do not offer downgrades).

### A device with no lock screen is FORCED to MAXIMUM (2026-07-21)

`DeviceLockPolicy` (commonMain) holds the rule and both platforms consume it; nothing about it is duplicated per-platform except the probe itself (`KeyguardManager.isDeviceSecure` / `LAContext.canEvaluatePolicy(.deviceOwnerAuthentication)`).

**Why.** Without a lock screen the device-key factor of CR-1 is free to anyone holding the phone: iOS cannot satisfy `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`, so `KeychainHelper` falls back to `AfterFirstUnlockThisDeviceOnly` (readable in any AFU extraction), and on Android `setUnlockedDeviceRequired(true)` is vacuous while Lever B cannot exist at all. CR-1 collapses to ONE factor — the credential, over Argon2id. CASUAL's 6-digit PIN is ~20 bits, i.e. a compute budget rather than an infeasibility; MAXIMUM's ≥70-bit passphrase (`CredentialPolicy.MIN_PASSPHRASE_BITS`) still holds after a full device-key capture.

Three load-bearing details:

- **Only a DEFINITE "no lock" forces.** `DeviceLockState.Unknown` (an ambiguous `LAContext` error) leaves the chosen tier alone — the same fail direction the four existing iOS probe sites use. Forcing an irreversible credential migration on probe noise is worse than missing one launch, and the check re-runs on **every unlock**.
- **The check runs at unlock, not just at onboarding** (`postUnlockRoute` / `ContentView.needsForcedProtection`). Gating the chooser alone misses the phone that HAD a lock at provision time and lost it after: on Android CASUAL nothing else notices (no auth-bound key to invalidate). iOS is partly self-solving — the `WhenPasscodeSet` purge takes the device key *and* the recovery blob with it.
- **The forced route reuses the settings flow** (`ProtectionLevelSettingsScreen`/`View` with `forced = true`), because that is the only path that drives the credential change inline. Persisting the tier alone would claim a passphrase the vault doesn't have — an over-claiming failure. It offers no cancel; the way out is setting a device passcode, which retires the forcing on the next unlock.

The forced tier carries MAXIMUM's **7-day inactivity self-wipe**, which this user never opted into, so applying it requires an explicit acknowledgment naming that consequence (`protection_forced_notice` / `protection_forced_ack`).

### A tier read is only trusted for ENFORCEMENT if it was AUTHENTICATED (2026-07-30)

`vlt_lvl` selects the inactivity-wipe window, the wrong-credential budget and the auto-lock timeout,
so a forged value is a security downgrade. `readSelectorMeta` has always had a legacy-cleartext
fallback: if AEAD decryption fails and the value is not blob-shaped it returns the raw string, so
vaults written before selector metadata was sealed keep working. The hole was that a filesystem-write attacker could plant the six
bytes `casual` — which decodes to 4 bytes, under the 28-byte blob threshold — and have it classed as
legacy cleartext and honoured.

The rule now: **`readSelectorMetaRaw` reports whether the value came from a successful AEAD decrypt,
and `protectionLevelForEnforcement()` fails secure to `Present(MAXIMUM)` for anything
unauthenticated.** The purely display-only reader (`protectionLevelOrNull`) keeps the lenient read,
so a genuine legacy vault still shows its true tier and still migrates on write. **But the
forced-MAXIMUM floor gate reads `protectionLevelForFloorCheck()` (2026-08-26), NOT the
lenient reader**, and `currentProtectionLevel()` resolves through it too — an unauthenticated
(planted cleartext) `vlt_lvl` is treated as "not proven at the floor ⇒ force the migration", never
as a trusted MAXIMUM. The forced flow re-writes an *authenticated* level on completion, so a genuine
legacy vault self-heals on its first tier write rather than looping.

**`isPassphraseMode` is NOT one of them (2026-08-01).** It reads the same
legacy-cleartext-tolerant slot (`vlt_m`) but it picks the ENTRY WIDGET, and on a MAXIMUM vault the
three planted bytes `pin` select the 6-digit keypad — which Lever A's ≥70-bit floor guarantees can
never enter the real credential, so every auto-submitted entry is durably counted and MAXIMUM's
budget of 5 emergency-wipes a vault that has no recovery code (that is tied to Lever B / PRIVATE).
So an unauthenticated `vlt_m` now fails **OPEN to the passphrase field**, the same direction and for
the same reason as the damaged-blob branch: unlock is input-widget-agnostic, so a PIN user can still
type six digits into a text field, while the keypad hard-locks a passphrase user out. Its sibling is
load-bearing and must move with it — `changeCredentialInner` resolves an unauthenticated mode from
the NEW credential's *shape* (`resolveChangeCredentialMode`), never from the stored token, or a
rotation would re-persist the plant AUTHENTICATED over a credential the keypad cannot enter. The
untrusted token still gets one vote, tightening-only: if it claims `phrase`, the Lever A floor is
still applied. Do **not** "fix" this by migrating an unauthenticated `vlt_lvl` to an
authenticated blob on unlock: that blesses an attacker's planted value the first time a coerced user
unlocks, which reopens the planted-cleartext hole in the coercion model. It was considered and rejected.

**…and every TIER-UPGRADE decision asks a different, proof-gated reader (2026-09-22).** The fail-open answer above is right for the widget and for `changeCredentialInner`, but
it is the wrong input for "may this upgrade to MAXIMUM skip the credential rotation?": ≥28 bytes of
base64 garbage planted in `vlt_m` made `isPassphraseMode()` say `true`, so the upgrade became a pure
metadata write — an AUTHENTICATED `vlt_lvl=maximum` over an unchanged 6-digit PIN, permanently
satisfying the lock-less floor. `VaultSelector.credentialKindProven(): Boolean?` is the tri-state
those four sites (both Settings apply paths, both one-time choosers) consume through
`ProtectionUpgradePlan.needsCredentialChange`: `true` only from an AEAD-authenticated `vlt_m ==
phrase`, `false` for an authenticated `pin` or a genuinely absent marker, `null` for anything damaged
or unauthenticated. Only `true` skips the rotation; `false` and `null` both route through it, which
also re-persists `vlt_m` authenticated. The two readers must NOT be merged: the widget must fail open
(a passphrase user behind the keypad is locked out), the upgrade must fail closed (a PIN user labelled
MAXIMUM is over-claimed). Deliberately NO guard at `setProtectionLevel` itself — the one-time
chooser's unproven write is what re-arms the floor rather than escaping it.

`ProtectionLevelRead` is four-state, and the distinction is load-bearing:

- **`Damaged`** — the device key works but this one value failed AEAD, i.e. tamper. Selects
  MAXIMUM's policy window. Previously collapsed into `Unreadable`, which meant one flipped byte
  inside the base64 permanently disarmed the 7-day dead-man's switch.
- **`Unreadable`** — the device key is transiently unavailable. Still defers (`null` threshold),
  because a healthy blob is indistinguishable from a damaged one when the key cannot be used.
- **`Absent`** — establish-on-read, legacy default window. Deleting the value is not tamper.

**`Damaged` selects a policy window; it is never itself a wipe trigger.** A wipe still requires
independent positive evidence (a decryptable timestamp genuinely past the window, or the deletion
anchor below). Keep it that way.

The sealed last-active record is `InactivityPolicy.formatStamp`'s `<wallMs>[|<uptimeMs>]` — the wall
clock plus a kernel-uptime anchor inside the same AEAD blob (2026-08-01). Expiry is the
**disjunction** of a wall-clock term and a monotonic term; the monotonic one must never *veto* the
wall-clock one, because a mono delta that understates real elapsed time (reboot, or iOS `systemUptime`
not advancing in deep sleep) would then be a permanent disarm. A backward wall step needs
`CLOCK_BACK_TOLERANCE_MS` (24 h) of slack before it counts, and is skipped entirely when a same-boot
anchor vouches for the elapsed time — the old zero-tolerance rule crypto-erased the vault, recovery
blob included, on an ordinary NTP correction. Legacy bare-decimal records still parse (wall-clock
rules only, i.e. the old behaviour) and migrate on the next write.

Related, same shape: the Android inactivity timestamp now has a deletion anchor
(`inactivity_armed_v1` in `vault_selector_prefs`, the fate-shared store holding `vlt_c`), mirroring
`PinAttemptsStore`'s deletion anchor — marker armed + timestamp absent + vault configured means
deliberate deletion; marker absent means establish-on-read and never a wipe. **The ordering is the
invariant: the timestamp must be written DURABLY (`commit()`, return value checked) before the marker
is armed.** Arming a durable marker over an `apply()`'d timestamp lets a crash between them wipe a
legitimate vault, and a read-back gate does not substitute — `getString` reads the in-memory map that
`apply()` already updated. iOS keeps both items in the Keychain KV service for the same reason: a
UserDefaults pair is deletable by exactly the adversary this defends against, and
`UserDefaults.set` has the same async-flush hazard as `apply()`.

### Security decisions read SEALED preferences, never plaintext; `vlt_rc` is classified, not presence-checked (2026-09-23)

`SealedPref` (commonMain) is the one primitive for a preference that feeds a security decision: a
device-key AEAD envelope with the SLOT NAME as authenticated context, NUL-padded to a fixed length,
read back as a four-way provenance — `PROVEN` / `ABSENT` / `UNAUTHENTICATED` / `UNREADABLE`. A
consumer honours `PROVEN` only; a planted plaintext, a blob copied from another slot or another
install, and a damaged blob are all "not on". It gives NO freshness: a blob the same device sealed
earlier still decrypts, so any slot where a replay matters must carry its own epoch (below).

- **Debug-log consent** (`debug-mode-consent:v1`, Android — iOS was already Keychain): sealed ON,
  plaintext `"0"` remains the revocation belt (revoking must work exactly when sealing cannot).
  Deliberately NO legacy migration — a plaintext `"1"` is byte-identical to a plant; the user
  re-consents with one tap. Replay of an old sealed ON is accepted (it only re-enables redacted
  uploads this device once consented to).
- **Push consent** (`notif_consent`, both platforms): the ONLY reader a vendor-push registration
  (FCM / APNs / UnifiedPush / `registerRefs`) may use is `NotificationLevelStore.provenLevel`. The
  plaintext `notif_level` is demoted to the locked-screen WAKE GATE the push-wake processes read
  (no device key there) and has no vote on minting. The sealed payload is `"<level>:<epoch>"` and
  the vault `_meta` singleton `notif_consent_v1` holds the current epoch: a blob is proven only at
  `epoch == vault` (or `vault + 1`, the seal-first/latch-last crash window, which heals forward);
  older is `UNAUTHENTICATED`. Every proven write and every opt-out seals at `epoch + 1` first and
  records it second, so a filesystem image restored after an opt-out cannot revive the consent. The
  legacy plaintext is honoured ONCE, at the first vault-open read with no latch (epoch 1); with the
  latch present an absent proof means "removed", not "fresh install". No vault open ⇒ OFF, never a
  migration — which is why the iOS APNs request moved AFTER unlock. The marker is global: not in
  `ratchetMetaKeysForContact`, not in `GroupMetaKeys`, denied by `MoveMetaPolicy`. Known limitation:
  an opt-out taken in a push-wake process with no vault open is invalidated at the next vault-open
  read, so a restored blob wins that one window.
- **`vlt_rc`** is classified by `classifyRecoveryBlob` (decrypt under `VaultCryptoContexts.RECOVERY`), and three
  deliberately non-equal predicates consume it: `recoveryBlobVetoesRotation` and
  `recoveryPathOffered` are true for PROVEN **and UNREADABLE** (a transient device-key outage must
  never enable the `vlt_cn` re-key that would orphan a real blob), `recoveryBlobUsableAsNet` for PROVEN
  only (Lever B never arms over a forged net). `recoverWithCodeInner` splits the device-layer and
  code-layer decrypts so a forged blob answers the neutral `Error`, never `Denied` — the wipe budget
  is spent only on a wrong code against a REAL blob. The `vlt_cn` rotation never touches `vlt_rc`; a
  forged blob is left inert and classifies FORGED on every later read. (The Lever B enable's
  rotation runs BEFORE it mints its own `vlt_rc`, so the new code wraps the rotated key.)

### No Android prefs write may use `apply()` (2026-07-31)

Broader than the anchor ordering above, and for a different reason: `apply()` SNAPSHOTS the whole
in-memory map and flushes it later, `Context.deleteSharedPreferences` neither cancels nor awaits that
flush, and `SharedPreferencesImpl.writeToFile` only short-circuits a no-change write **when the file
still exists**. So a write issued moments before a wipe lands *after* it and RE-CREATES the file from
the pre-wipe snapshot — `vlt_a`, `vlt_c` and `vlt_rc` back on disk, dated after the crypto-erase, and
on the next launch that reads as configured-but-unreadable and re-arms the orphan wipe. Every
SharedPreferences write in the Android app now uses `commit()` (`KeyValueStore.putString`/`remove`,
`InactivityWipe.refreshMtimeProbe` were the last `apply()` sites); `PrefsApplySourceGuardTest` pins
that there are no others. `KeyValueStore.remove` additionally returns early when the key is absent —
`edit().remove()` on a missing key still MINTS the file when the file is gone, and `VaultSelector`'s
constructor issues four unconditional removes on every construction, three times per launch.

**This is deliberately NOT a `ProcessWipeLatch` gate.** The latch stops a write *issued* after a wipe;
this one is issued before it and merely *lands* after, so a latch cannot cancel it. Worse, the writes
a latch would block are the load-bearing ones — `provisionCredentialAndVault` persists the verifier
and the wrapped DB key through `putString`, and re-provisioning in the same process after a wipe is a
supported route — so gating them would give Android the silent-write-failure mode iOS's locked-keybag
`kvPut` has: a vault file with no credential behind it. iOS needs no sibling change here; Keychain
writes commit synchronously, and `NSUserDefaults` mutates one shared domain dict (no per-write
snapshot), so a later `removeObject` + `synchronize` always wins.

**A LIBRARY's `apply()` has the same effect, and the wipe itself can start it (2026-12-07).** The
UnifiedPush connector's store getter (`DBStore.Companion.get`, connector 3.3.6), when no store is
open in the process, submits a legacy migration to a background executor; that migration ends in a
no-change `apply()` on `unifiedpush.connector`, which writes an EMPTY file when the file is absent.
The wipe's own `UnifiedPushSupport.destroyLocalPushIdentity` was the first connector call of a
launch-time wipe, so the file came back after the sweep: an empty `unifiedpush.connector.xml` on
every wiped phone, none on a fresh install (found on a Samsung A20e). `WipeRoutine` now calls
`UnifiedPushSupport.openConnectorStoreWithoutLegacyMigration` first: it fills the connector's
singleton itself (reflection: the public `DBStore(Context)` constructor and the `instance` field,
both kept by `proguard-rules.pro`), so the getter starts no migration. Nothing is lost: no Rún
version shipped a 2.x connector, and the sweep deletes the legacy prefs by name. Pinned by
`UnifiedPushWipeWedgeSourceTest` (order + names + keep rule) and on a device by
`UnifiedPushArtifactSweepTest.wipeOrder_leavesNoLegacyPrefsFile` plus the control
`connectorGetter_mintsTheLegacyPrefsFileByItself`. Not covered: a store the connector opened itself
moments before the wipe in the same process (its migration is already on its way).

**An empty `no_backup/` folder after a wipe (`google` flavour; found 2026-12-07, closed
2026-12-08).** A fresh install has none at its first screen. Two things made it.
`VendorPush.sweepLocalArtifacts` looked the folder up through `Context.getNoBackupFilesDir()`,
which creates it (now `noBackupDirIfPresent`). And the Firebase SDK creates it inside
`VendorPush.destroyLocalPushIdentity`: `deleteToken()` builds the SDK's token store, which writes
its restore marker there, and `FirebaseInstallations.delete()` resolves its state file there, also
on an install that never registered for push. The folder must NOT be deleted afterwards: the SDK
keeps file paths under it for the life of the process, and most wipe paths go on to set-up in the
same process (the Installations lockout class, `FisTeardownGate`). So the wipe asks first:
`VendorPush.hasPushIdentityToRevoke` is true when `currentToken` asked the SDK for a token in this
process, when a teardown ran earlier in this process, when the token store
(`com.google.android.gms.appid` prefs) or a `PersistedInstallation.*.json` is on disk, when the
SDK's auto-init is on, and on every doubt. Only then does `WipeRoutine` call
`destroyLocalPushIdentity`. Otherwise it revokes the notification-delegation grant, runs the same
synchronous sweep, and starts `VendorPush.sweepLateWithoutTeardown`: the bounded delete-only
passes for the two files the SDK writes back on its own threads (auto-init prefs, heartbeat
dates), which a launch-time wipe races. Those passes touch no identity file and stop once the
process asks the SDK for a token. The push opt-out paths are unchanged: they always run the
teardown. Proven on a Samsung A20e: fresh install against test wipe, 30 s each, no `no_backup/`
and no Firebase file after the wipe.

### Argon2id cost is pinned PER VAULT, not read from the constants

A v3 credential blob stores its own Argon2 cost (`m ‖ t ‖ p`, appended after the verifier — the 58-byte layout) and **re-derives with that pinned cost on every future unlock**. The `ARGON2_*` constants govern what a *new* blob pins, not what an existing vault uses; that is what makes a cost change a per-vault migration instead of a brick-everyone.

Two things follow, both load-bearing:

- **Debug builds provision and unlock at a WEAK cost** — `1 MiB × 1 pass` versus the release `64 MiB × 3` (`runtimeArgon2MemoryKiB` / `runtimeArgon2Iterations`, gated on `isDebugBuild`). A debug vault is self-consistent and is never opened by a release build in normal use.
- **…but data can outlive the build that wrote it.** A vault provisioned by a debug build and carried into a release binary (iOS dev/TestFlight → App Store in-place upgrade preserves app data) keeps its pinned weak cost. `assertKdfBuildIntegrity` checks the cost this build would WRITE, not the cost STORED, so it passes and never notices. Since 2026-07-19, a release build re-pins such a blob to the release cost on the next successful unlock — see `needsCredentialRewrap`, which is the single decision point for both this and the v1/v2 → v3 upgrade.

### Android runs Argon2id natively — same sources as iOS, BouncyCastle only as the link-failure fallback (2026-10-07)

The Android `argon2id` actual (`PlatformCrypto.android.kt`) calls `librunargon2.so` first: the vendored PHC reference C under `iosApp/Argon2/` — the exact files iOS links, compiled in place by `shared/src/androidMain/cpp/CMakeLists.txt` (`-O3`, `ARGON2_NO_THREADS`, only the JNI symbol exported), entered via the same `argon2id_hash_raw` (`NativeArgon2.argon2idRaw`). Same algorithm, same cost, same output: BouncyCastle took 3.79 s at the release cost on a Samsung A13. Rules: (1) BouncyCastle (`argon2idBouncyCastle`) runs ONLY when the library cannot be linked (`UnsatisfiedLinkError` on load or on the JNI symbol, logged once with no inputs); an argon2 error code from the native code is THROWN, never retried on BouncyCastle — the reference C rejects inputs BouncyCastle silently clamps (m < 8·p KiB, salt < 8 B), none of which any provision ever wrote. (2) Every existing Android vault was derived by BouncyCastle, so byte equality is the gate, not a nicety: `Argon2BouncyCastleKatTest` (JVM) pins BouncyCastle to RFC 9106 §5.3, the PHC vectors and the vault release/debug cost vectors (derived from the vendored C), and `Argon2NativeEquivalenceTest` (on device) proves the .so equal to BouncyCastle at those costs plus 20 random pairs. (3) `scripts/verify-argon2-src.sh` now pins the KDF core of BOTH apps; R8 must keep `com.vg.run.NativeArgon2.argon2idRaw` by name (`androidApp/proguard-rules.pro`), or release builds silently drop to the slow path. The .so ships for the same four ABIs as Tor/SQLCipher.

### iOS multi-key writes must be journalled

The Keychain has no multi-item transaction, so coupled writes (verifier + wrapped DB key) go through `putStringsSync` (`KeyValueStore.ios.kt`) — a hand-rolled write-ahead journal under `vlt_txn_journal`, with read-back-gated cleanup and `recoverPendingBatch` on the next construction. Change-PIN, KDF migration, recovery-enable and the legacy key-name migration all depend on it. Never issue sequential `kvPut`s for a coupled pair: `kvPut` **fails silently on a locked keybag**, so any unguarded copy-then-remove on the credential path can destroy the only copy.

That silence propagates upward, and the two fixes for it fail in OPPOSITE directions on purpose (2026-08-01):

- **Deleting the recovery blob needs positive proof** (`plainDbKeyReadBackProves`, used by `recoverWithCode` and `setDbKeyAuthBinding(false)`). `putStringSync` returns `Unit` and may write nothing, while `remove` is a bare `SecItemDelete` that may still succeed (unmeasured on a locked keybag, see "A wipe's deletions are CHECKED" below; the rule holds either way) — asymmetric failure that leaves an `ab:` blob wrapped by an already-dead hardware key with its only recovery path gone. So the plain blob must READ BACK before the `vlt_rc` delete. Ambiguity keeps the recovery blob (a stale one is a harmless orphan; a missing one is a brick), and `recoverWithCode` then returns the neutral `Error`, which both recovery screens roll back off the wipe budget.
- **Reporting a change-PIN as FAILED needs positive proof** (`credentialWriteRefuted`). Both wrong answers are destructive here — a false SUCCESS leaves the user entering a PIN that was never set, a false FAILURE leaves them entering one that no longer works, and either way those attempts count toward a wipe. So an ambiguous read refutes nothing, and only the credential PAIR (`vlt_a` + `vlt_c`) is verified: a torn write that dropped only the trailing `vlt_m` really did rotate the credential, and the journal replay repairs the marker. On Android the read-back sees the in-memory map `commit()` already updated, so it catches nothing there — accepted, and not a false positive.

Related: `isConfigured()` **fails toward `true`** on any transient store error — deliberately, because a false "not configured" routes a real vault into provision-over-itself. New callers must not treat `configured == true` as proof a vault exists.

### The provision guard: never provision over an existing vault file (2026-07-22)

`isConfigured()`'s fail-toward-true was the *only* thing standing between a bad store read and total data loss, and it is a single point of failure: it can only defend the routes it is on, and on iOS the UserDefaults plist backing it is itself lock-gated (NSFileProtectionComplete), so it reads empty on a locked/prewarm launch. When anything reaches first-run setup on a provisioned install, completing setup is destructive — `provisionCredentialAndVault` opens `run.db` with a NEW db key, the existing file reads as `SQLITE_NOTADB`, and the `isProvision && NOTADB` branch **deletes it**. A live vault and a corrupt header are indistinguishable at that point; both are just `NOTADB`.

The fix is two layers, both keyed on the **filesystem** rather than the credential store — an independent witness that does not share the store's failure mode:

- **Routing (primary).** Never show first-run setup when a vault file exists: `isConfigured() || vaultFileExists()` ⇒ unlock (`MainActivity.startDestination`, `AppState.vaultPresent()` feeding `isConfigured`). On iOS this is scoped to *routing only* — the orphaned-credential and inactivity wipes still read `controller.isConfigured()` directly, because those are questions about credential state and widening them would change which vaults get wiped.
- **Provision guard (backstop).** `provisionCredentialAndVault` throws `ExistingVaultException` before writing anything if `vaultFactory.vaultFileExists()`. `setRealCredential`'s Boolean overload converts it to `false` so it never crosses the non-`@Throws` Swift bridge.

`VaultFactory.vaultFileExists()` is deliberately **not defaulted** — a default would have to be `false`, silently disarming the guard at any call site that forgot it. Build factories via `androidVaultFactory(context)` / `iosVaultFactory()` so the probe and the open can never disagree about which file they mean; on iOS both resolve through `iosVaultBaseDir()` for the same reason (a duplicated Application-Support-else-Caches fallback could have the guard checking one path while the destructive branch deletes another).

**Consequence to know about:** the guard deliberately leaves an unopenable dead end — vault file present, credential confirmed absent — rather than resolving it destructively. `VaultSelector.orphanedVaultFile()` detects exactly that, and the unlock screen offers an explicit, confirmed "Erase and start over" (`erase_orphaned_vault_button`). Two gates keep that offer away from healthy vaults: `orphanedVaultFile()` is `false` whenever the store is merely unreadable (because `isConfigured()` fails toward true), and callers additionally require the device to be unlocked / protected data available. On iOS the erase goes through `AppState.eraseOrphanedVault()` → `emergencyWipe(deniable: false)`: a panic wipe latches a black screen for deniability, but a user who asked to start over must land on setup.

### The provision itself is now ATOMIC and VERIFIED (2026-08-09)

The guard above stops a provision from destroying a vault. It said nothing about a provision that half-succeeds, and that is what reached the App Store: `provisionCredentialAndVault` wrote the credential verifier (`vlt_a`), the wrapped DB key (`vlt_c`), the mode (`vlt_m`) and the tier (`vlt_lvl`) as **four independent, un-journalled, unverified writes**, and `setProtectionLevel` wrote `vlt_lvl` as a fifth. All of them reach iOS `KeychainHelper.kvPut`, which is fire-and-forget **and** fail-closed: when the strict `WhenPasscodeSet` add fails while `deviceHasPasscode()` transiently answers true, the `AfterFirstUnlock` fallback is skipped and the item is **silently dropped**. Nothing upward could tell. Three self-re-arming loops followed, and none of them is a wipe — they are *stuck* states:

- **dropped `vlt_c`** ⇒ next launch reads creds-without-dbkey ⇒ `purgeHalfCredentialPairIfNeeded` clears the whole credential set ⇒ `isConfigured()` false ⇒ first-run setup again — now over the `run.db` the failed provision already materialised, which the guard then (correctly) refuses forever.
- **dropped `vlt_lvl`** ⇒ reads as "no tier ever chosen", exactly what `needsProtectionChoice` / `DeviceLockPolicy.needsForcedMigration` gate on ⇒ the protection chooser on **every** unlock, each pass dropping the write again.
- **dropped `vlt_m`** ⇒ reads as PIN mode ⇒ the 6-digit keypad on a passphrase vault, whose entries Lever A guarantees are wrong, each durably counted, and MAXIMUM's budget of 5 emergency-wipes a vault with no recovery code.

Four rules now, and each is load-bearing:

- **All four values land in ONE `putStringsSync` batch, then READ BACK.** Android becomes atomic (one editor `commit()` instead of four); iOS becomes journalled and replayable. `storeWriteProven` is the gate and is the **deliberate inverse** of `credentialWriteRefuted`: there both wrong answers are destructive so ambiguity refutes nothing, while here nothing depends on the write yet, so ambiguity is **not proof** and the provision fails. Do not harmonise their fail directions. Read its `true` as **iOS-proof / Android-residual**: on iOS it is a real Keychain round-trip, on Android it reads the in-memory map `commit()` already updated, so a failed disk commit still reads back (covered instead by the single atomic commit and the loud `commit() == false` log). `false` is trustworthy on both.
- **A failed provision ROLLS ITSELF BACK, including the `run.db` it just created — but the unlink is CONDITIONAL.** This is the only legal vault-file delete outside a wipe (`VaultFactory.deleteVaultFileAfterFailedProvision`, one caller). It is safe *only* because the guard proved no file existed at the top of the same invocation, so the file is one this call created seconds earlier under a key that never left its locals — zero user data. Order: **journal FIRST**, then the credential pair (crypto-erase before the file), then the metadata (`PROVISION_ROLLBACK_KEYS`, pinned — anything added to the batch must be added to it). The unlink then runs **only if `mayDeleteVaultFileAfterRollback` proves every `PROVISION_FILE_DELETE_BLOCKERS` key (journal, `vlt_a`, `vlt_c`) confirmed absent.** `kvRemove` discards its `OSStatus`, so a silently-failed removal is possible, and the state a wrong bet produces is the **inverse** of the orphan and the one dead end nothing escapes: a surviving credential record — or a surviving journal that `recoverPendingBatch` replays back at the next construction — over a DELETED `run.db` means `isConfigured()` true with no database, i.e. a permanent non-counting `UnlockResult.Error` on every unlock, while `orphanedVaultFile()` (`vaultFileExists && !isConfigured`) is exactly the opposite test and never fires. Keeping the file is always the safe side: it holds nothing, and the state degrades to a working vault (full journal replay) or to `orphanedVaultFile()` and its confirmed erase. (Since RÚN-02 the inverse state — credential pair PROVEN present, no `run.db` in any directory, no journal — is no longer a dead end: the launch-time post-wipe-residue rule erases it; see the next section. The rollback rule above is unchanged.)
- **This is what keeps honest users off the orphan screen.** Routing is an OR-gate (`isConfigured() || vaultFileExists()`), so a leftover `run.db` with no credential sends the user to an unlock prompt that rejects every entry. `orphanedVaultFile()`'s confirmed "Erase and start over" is the right backstop for a *genuinely ambiguous* file — both torn halves reach it — but landing there because our own write failed was the bug.
- **`setProtectionLevel` returns `false` on an unproven write.** Every shipped caller already aborts its apply on `false`, so nothing changed at the call sites; what changed is that a dropped tier is now reported instead of looping. `writeSelectorMeta` (encrypt-then-`putString`, verify nothing) is **deleted** — no selector value may be persisted again without riding the provision batch or gating on `storeWriteProven`.

`putStringsSync` still returns `Unit` on a torn apply, and deliberately: it keeps its journal, so the write may yet land, and throwing would report change-PIN / the KDF migration / the Lever-B finalize as FAILED over a write that succeeds later — the false-FAILURE hazard. Each caller decides for itself, with the fail direction that suits it; both actuals now log the torn apply loudly (and Android logs `commit() == false`, the only drop signal it has, since `getString` there reads the in-memory map the editor already updated).

### A wipe's deletions are CHECKED; an unresolved erase blocks setup (RÚN-02, 2026-11-23)

Every wipe path deleted its keys without looking at the result: iOS discarded the `OSStatus` of `SecItemDelete` on the device key, the Secure Enclave key and the bulk kv sweep (and a null bridge holder skipped the call silently); Android discarded `eraseMasterKey`'s Boolean and swallowed the Lever B `deleteEntry`. Worse than not knowing: `getOrCreateKey` then **reused a surviving device key** for the next setup, so an archived pre-wipe `vlt_c` / `vlt_rc` + `run.db` image stayed decryptable with the old PIN or code. `WipeErase.kt` (commonMain) is the fix, on both platforms.

- **Three outcomes per item** (`EraseOutcome`): `DELETED` (delete succeeded AND a read-back proves it gone), `ALREADY_ABSENT` (read-back: nothing there), `UNRESOLVED` (anything else: refused delete, still visible, a throw, a missing bridge). Items, in crypto-erase-first order (`WipeItem`): device key, hardware key (Secure Enclave / Android auth-bound RSA), the kv sweep (iOS: `com.vg.run.kv` + `com.vg.run.diag`; Android: every `WipeRoutine.PREFS_FILES` file — this is where `vlt_a` / `vlt_c` / `vlt_rc` and the iOS journal live), the iOS block list, the vault files (`run.db` / `run_b.db` + sidecars, in Application Support AND Caches; V-04: a directory iOS cannot resolve is `UNRESOLVED` with status `STATUS_DIR_UNRESOLVED` (-4), never skipped as done, while the resolvable one is still cleared in the same pass). Swift probes with attribute-only queries (never `kSecReturnData`, never a key reference — no use, no prompt). Android reads aliases back with `containsAlias`; the master key is `UNRESOLVED` while its **alias** survives even if the keyset ciphertext was destroyed (a pre-wipe image of `run_keyset_prefs` would unwrap under it).
- **"Absent" is trusted only while protected data is available.** Whether a locked keybag lets `SecItemDelete` / the probe see a `WhenPasscodeSet` item is not established (the doc said `remove` "needs no class key"; `KeychainHelper.kvRemove`'s comment says the delete does not happen), and `errSecItemNotFound` under a locked keybag could be a lie. So while `isProtectedDataAvailable` is false (Swift's snapshot; Android always true) `ALREADY_ABSENT` becomes `UNRESOLVED`, and so does the bulk sweep's "verified empty". The RÚN-02 device procedure measures the real behaviour per key class; until it has run on hardware this stays the conservative rule.
- **Independent, bounded, idempotent.** Each item is attempted on its own (one failure never skips another), three immediate passes over what is unresolved (owner decision D6), then one pass per trigger: device unlock (`protectedDataDidBecomeAvailable`), app activation / `onResume`, and the Retry button. No timers. A retry touches only unresolved items and costs nothing once complete.
- **The unresolved state is RAM only** (`WipeEraseLatch`; owner decision D4 — a persistent marker would itself prove use and a wipe). It arms before the first delete: `begin()` hands the wipe a token, and only `finish(token, report)` from that wipe clears the in-flight guard; a retry or the fresh-setup purge records through `recordOutcome`, which is refused while a wipe is in flight (so nothing can drop a running wipe's guard and allow a mint mid-wipe). While unresolved, `WipeErasePolicy` refuses: minting a device key (iOS `getOrCreateKey`, Android `CryptoManager` init — no keyset, no master key), replaying the iOS write journal (`recoverPendingBatch`), opening the old vault (`VaultSelector.unlock` / `recoverWithCode` answer the neutral, never-counted `Error`), and any provision. Distinct from Android's one-way `ProcessWipeLatch` and from the deniable black cover.
- **UI and deniability** (D1/D2): the explicit "Finishing the erase" screen (`finishing_erase`, Retry = `erase_retry_button`; strings `pin_erase_finishing_title` / `_message`) appears ONLY when a NON-deniable, user-requested wipe ("Erase and start over", the post-move wipe) ran in THIS process (iOS `AppState.userRequestedEraseThisProcess`, Android `RunViewModel.userRequestedErase`). Every other unresolved state — leftovers found at launch after a relaunch, the unattended launch wipes (inactivity, reinstall over a surviving Keychain, orphaned credentials), a refused fresh-setup purge — shows a NEUTRAL blocked setup (`setup_blocked`, Retry = `setup_retry_button`; title `pin_device_key_busy_title` "Couldn't finish setup", message `pin_setup_blocked_message`) whose text, icon and ids never mention erasing: on a phone that must look never configured, an erase screen would itself prove the wipe. A DENIABLE panic wipe keeps its black cover and retries silently. Both buttons use `common_retry`. No detail about which item failed is ever shown. Every log line naming the wipe or an item class exists in DEBUG builds only (`wipeEraseDebugLog`, Swift `#if DEBUG`, Android `BuildConfig.DEBUG`), and the Kotlin wipe appends nothing after its `LogBuffer.clear()`; the old unconditional "all data destroyed" line is gone.
- **Why a retry can never delete a newly provisioned key — the ordering** (pinned by `WipeRetryNeverTargetsNewKeyTest`): in-process, deletions run only while the latch is unresolved, and an unresolved latch refuses every mint and provision. Across a relaunch the latch is gone; deletions then run only (a) in the launch-time wipe checks, before setup is reachable, and (b) in `FreshProvisionGate.prepare`, the FIRST step of a fresh setup, strictly before the first seal (iOS `pinAttempts.establishVerified()`, Android `VaultSelector.setRealCredential`) — the first point a key can exist for the new vault. The gate purges a leftover device / hardware key only on a provably empty install (pair CONFIRMED absent — never the fail-toward-true `isConfigured` — no vault file in any directory, both resolved, no journal), refuses the setup if that purge stays unresolved — latching ONLY when it actually deleted a key (positive evidence a leftover existed; on an install that never wiped, an unconfirmable delete is a plain retryable setup failure with no erase state) — and always drops the cached key (iOS also `inactivityCrypto`) so the provision seals under the key actually persisted.
- **Post-wipe residue at launch** (R2, owner decision D3): credential pair PROVEN present + no `run.db` in any directory + no journal ⇒ the checked erase runs (`postWipeResidueDetected` in `runLaunchSecurityChecks`, after the orphan check and before the inactivity check; Android in `MainActivity.selfHealOrphanedCredentials`, same unlocked-device gate). Nothing can be opened without the file. A healthy vault always has its file (the provision creates it before any credential is written).
- **Mint refusal = the same rule on both platforms**: only CREATING a device key is refused (iOS `getOrCreateKey`'s mint branch; Android `CryptoManager` when the master-key alias or the wrapped keyset is missing — a fresh keyset under a surviving alias is a creation too); a key that fully exists still loads. Chosen because it adds the fewest new failure points (loads already had to survive the locked-keybag defer) while still preventing every new key. Every pre-unlock / background consumer absorbs the refusal (`KeyUnavailableException`, the existing defer type): DebugMode, the external-proxy setting, the push-consent proof, the PIN-attempt counters' non-`@Throws` entry points, the VaultSelector readers, the inactivity record (Swift `try`/`try?`, Android `catch KeyUnavailableException`), the block list — pinned by `WipeEraseRefusalConsumersTest` (commonTest), `WipeEraseVaultSelectorGateTest` (androidUnitTest), `IosWipeEraseConsumersTest` (iosTest, real CryptoProvider) and source guards (no `try!` in the Swift consumers; every controller `reloadKey` inside a `try`). The iOS app has no extension or widget target.
- **Debug probe** (device procedure only, compiled out of release): `--test-wipe-probe` logs `dk / se / kv count / diag count / bl / db / pending / report` (flags, counts and OSStatus numbers — never key material) to LogBuffer and the `wipe_probe` element; `--test-wipe-after-ms=<n>` (≤ 25 000) arms one wipe inside a background task so it can run on a locked phone — deniable, or NON-deniable with `--test-wipe-nondeniable`.
- **Residuals, stated plainly.** (a) A wipe whose key deletes AND file unlink fail, followed by process death before any retry, leaves the old vault openable after relaunch — accepted under D4 (no marker); the orphan / residue rules and the wrong-PIN retrigger cover the partial cases. (b) A sweep that failed with the journal surviving is replayed at the next launch's first `KeyValueStore()` (before the launch checks), after which the orphan / residue rules see the credentials and erase them. (c) OS-managed copies (Keychain DB pages, SE metadata, freed flash blocks) are outside app control. (d) The locked-keybag `SecItemDelete` behaviour is unmeasured until the device procedure runs.

### iOS wipe order and non-key residue (stage 2, 2026-12-16)

- **Close before unlink (G1).** `IosAppController.emergencyWipe`: checked key erase → credential sweep + block list → UserDefaults sweep → `wipeAllTables()` → ACK fence → `vault.close()` → vault files → Tor dir + `wipediag.txt`. Table wipe and close are each caught, so neither can skip the file erase. A closed bridge answers every statement "failed" and creates nothing; before this change a session write between the unlink and the close could re-create `run.db-journal` by path (argued from the code, not reproduced on a phone).
- **Non-key residue is checked (G2, `WipeResidue.kt`).** The UserDefaults sweep, the Tor working dir and `wipediag.txt` are deleted and read back (up to three passes; not trusted while protected data is unavailable) and recorded in a RAM latch. They never gate key creation, unlock, journal replay or set-up; "done" needs both reports (`wipeFullyConfirmed`). No in-process retry: the wiped process stays on its cover, and the next start retries in `runLaunchSecurityChecks` before Tor, only on a provably empty install (no vault file in either directory, no journal, credential pair confirmed absent) with no wipe in that process. It sweeps the UserDefaults keys that exist only after a set-up (never EULA, theme or plain mode) and, in release builds, `wipediag.txt`; never the Tor dir.
- **Protection read-back is re-applied and queryable (G3).** `protectFilesChecked` re-applies a class or backup exclusion that did not read back and reads it again; the last pass's outcome is `IosAppController.vaultFileProtectionState()` (0 none / 1 confirmed / 2 not confirmed). Reporting only: never a refused open, probe or delete. Temporary files: the linked SQLCipher is built with `SQLITE_TEMP_STORE=2` and nothing sets `temp_store`, so they stay in memory.

### The wrong-attempt counter is anchored in the key store on Android (2026-12-10)

**The weakness (reproduced 2026-12-09, Samsung A20e + A13, debug build via `run-as`).** `PinAttemptsStore`'s counter, its 24 h window and the "established" marker all live in app files on Android (`pin_attempts_prefs`, marker in `vault_selector_prefs`). Copy the app's files, burn wrong attempts, put the copy back: the AEAD blobs still decrypt (same device key, no freshness) and the counter is low again — 18 wrong PINs against a budget of 10, no wipe. The plain `"1"` markers can also simply be edited out of the XML, which turns an absent counter into establish-on-read. On a release build the file write needs root or an exploit.

**The anchor: `AttemptTokens` (commonMain policy, `AndroidAttemptTokenKeys` = AndroidKeyStore).** Ten key-store aliases (`TOKEN_COUNT` = `MOST_LENIENT_MAX_ATTEMPTS`, pinned) plus an anchor alias, held by the system key-store daemon outside the app's data directory, so a restored or edited file state cannot bring a deleted key back. The keys are never used for crypto; only their existence counts, so they carry no `setUnlockedDeviceRequired`, no auth and no StrongBox (a spend or refund must not fail together with the device key).
- **Spend, then check.** The lock screen (`PinEntryScreen`, which is also the MAXIMUM re-auth prompt) and the recovery-code screen (`RecoveryEntryScreen`) delete one token and read it back gone BEFORE the file counter write and BEFORE `unlock` / `recoverWithCode`. A spend that cannot be proven (store failure, nothing left) runs no check at all. The attempt number is `max(file counter + 1, spent tokens)`, so the wipe still fires at the same budget per tier on an honest run, and a restored low file counter does not lower it. `AttemptTokenSpendFirstSourceTest` pins the order and a census of every file that calls `vaultSelector.unlock(` / `recoverWithCode(` (the setup screen's call checks a credential it just set).
- **Refill / refund.** A successful open (both screens and the provision) re-creates the missing tokens, then the anchor; if the set cannot be completed the anchor is REMOVED, so an anchor never stands over a partial set. The non-counting outcomes (`Error`, `RecoveryRequired`, an attempt aborted before the check) re-create one token — safe because `unlock` / `recoverWithCode` never answer `Error` after a credential or code MISMATCH (`evalCredential` throws `KeyUnavailableException` only before it compares). `Denied` never refunds.
- **Launch re-trigger.** Next to the file counter's `persisted >= interruptedWipeAttempts`, both screens wipe when `tokensProveBudgetSpent`: anchor present, spent tokens ≥ the interrupted-wipe threshold, AND `credentialPairPresence() == true`.
- **Established BEFORE the first check, not after the first open (2026-12-10).** The store updates the app in the background, and a seized phone is never unlocked by its owner again, so establish-on-success left every updated phone open to unlimited file restores until its next unlock (reproduced: 13 wrong PINs, no wipe). Now both screens call `AttemptTokens.establishBeforeCheck` right before the spend, from the count the screen itself read, and only when `mayEstablishBeforeCheck` sees every input positive: no anchor, the file counter really read (not `counterDeferred`), `credentialPairPresence() == true`, no wipe in this process (`ProcessWipeLatch`) and no unresolved erase (`WipeEraseLatch`), and a count below `TOKEN_COUNT` (zero tokens would refuse every check without ever wiping; such a count is wiped by the launch file rule first anyway). Order: delete every leftover alias and read it back gone (else give up), create tokens `count … TOKEN_COUNT−1` (the shape that many spends leave), read the count back as exactly `TOKEN_COUNT − count`, anchor LAST; a failure removes the anchor. So spent = the file counter at that moment: the attempt number `max(file counter + 1, spent)` equals the file rule's, and the launch token re-trigger right after an establish fires exactly when the file rule does (a counter at the threshold is wiped by the file rule before the keypad, so it never reaches an establish). A kill before the anchor reads `NotEstablished` (the next attempt erases the strays and re-establishes); a kill after the anchor and before the spend reads exactly the file counter. Tokens are minted per `TOKEN_COUNT`, not per tier: the tier budget is applied to the attempt number, so a MAXIMUM vault still wipes at 5. `prepareFreshProvision`, the provision refill and `WipeRoutine` are unchanged (an establish needs the pair proven present, which an empty install never has).
- **Ambiguous states, never a wipe.** No anchor (an install from before this change, a fresh vault, an interrupted establish, a refill that could not complete) ⇒ `NotEstablished`: the file counter alone, exactly the old rule, until the establish above runs at the next credential check; where it cannot (a deferred counter, an ambiguous pair, a key-store failure) the next successful open establishes (refill; no lockout). A key-store read that throws ⇒ `Unknown`: no wipe and no check. A device-key outage at launch (`counterDeferred`) still reads the token floor but never wipes on it. A pair that is not PROVEN present never wipes on token evidence. A kill between spend and check costs that attempt (it stays spent), never a free guess.
- **Erase.** `WipeRoutine` deletes every alias right after the checked key erase (anchor first, so an interrupted delete reads "not established"); `prepareFreshProvision` deletes leftovers on a provably empty install (pair confirmed absent, no vault file), and the provision's refill resets them anyway.
- **What it does NOT stop, stated plainly.** Code running as the app uid (an exploit; on a debug build possibly `run-as`, not tested) can create keys in the app's key-store namespace. Root can restore the key-store daemon's own database: the public API (android-37.2) has no rollback-resistant key deletion, so on every Android device a root attacker who restores that database gets the deleted tokens back — and root can also skip the counter in-process or grind the credential offline (CR-1). Against them the boundary is Argon2id and the credential's strength. Also not covered: an OLDER authenticated `vlt_lvl` restored from a time the vault was at a gentler tier still selects that tier's budget (up to 10, the token count), which needs a file copy taken before the tier change. On a phone updated from a build without tokens, an attacker who resets the file counter before the FIRST credential check after the update gets one fresh budget for the tier (5 on MAXIMUM, 10 at most) instead of what was left; from that check on, restores buy nothing. A phone kept from receiving the update runs the old build and has no anchor at all. A file state whose counter cannot be read (`counterDeferred`) is not established on; the vault unlock needs the same device key, so no credential is checked then either. The 24 h window cap and the change-PIN / move-export counters (in-session only, the vault already open) stay file-based.
- **Residual (same as before the change).** A correct credential on the very last allowed attempt followed by a process kill in the moment before the refill (or a refill AND its anchor removal both failing) reads as "budget spent" at the next launch and wipes — the file counter had the identical window before `reset()`.
- **iOS needs none of this.** The counter, window and marker are Keychain items (`WhenPasscodeSetThisDeviceOnly`, not in backups), outside the app container, so a container restore cannot roll them back. A backup restore brings no `WhenPasscodeSet` item and no `run.db` (excluded from backup), so nothing opens. A jailbreak that restores the Keychain database rolls them back — the same root residual as Android.

**The inactivity deadline is unchanged, on purpose** (its locked-screen alarm, added the same day, is described in the next section). Its stamp is refreshed only on a real unlock, so a restored file state can only bring an OLDER stamp (closer to the wipe). The file-level lever is editing the plain `inactivity_armed_v1` marker out of `vault_selector_prefs` and deleting the stamp, which reads as establish-on-read and restarts the clock; that needs a file write (root on release). A weaker attacker already defeats the deadline without any write (review 2026-11-06, S2 F5): with the device passcode, turn off automatic time, set the clock just after the seizure and reboot (the reboot drops the uptime anchor; Android offers no app-usable trusted clock). A key-store marker would close only the stronger attacker's route, so none was added.

### The inactivity wipe fires on a locked Android phone (2026-12-10)

**Before:** the inactivity wipe ran only from `MainActivity.onCreate` on an unlocked phone, so a seized phone kept powered and locked never wiped. **Now (Android only; owner order — iOS has no guaranteed background execution and keeps the launch check only):** every real vault unlock arms ONE `AlarmManager` alarm for the window's deadline; it fires on a powered, LOCKED phone without Rún being opened and crypto-erases through `WipeRoutine`. The launch check stays as the backstop. Code: `InactivityAlarm.kt` (arm, cancel, receiver), the pure `InactivityAlarmPolicy` (unit-pinned by `InactivityAlarmPolicyTest`, false-wipe cases first; wiring by `InactivityAlarmSourceTest`).

- **Arm.** `InactivityWipe.recordUnlock` (the single vault-open callback) arms strictly AFTER the stamp commit; a failed commit CANCELS instead (the stored stamp is then the previous unlock's, and an alarm for it would fire a window after that earlier unlock). Window = the launch check's mapping (`thresholdMsOrNull`, 7-day default; `Damaged` ⇒ MAXIMUM), except that an `Unreadable` tier arms with the LONGEST window (late, never early). Every tier write in the session is wrapped (`RunViewModel.rearmInactivityAlarm`): before the write with the longer of the old and new window, after it with the stored one, so a process death between write and re-arm can only leave a late alarm. The window is never "turned off" (always on per tier).
- **One slot, so every arm supersedes the previous one.** One `PendingIntent` identity (explicit component, fixed action, one request code; mode and facts ride in extras), `FLAG_UPDATE_CURRENT`; `AlarmManager.set*` cancels the previous alarm for the same `IntentSender`. Every wipe cancels it (`WipeRoutine`, after the crypto-erase; `FLAG_NO_CREATE`, no file write).
- **What the receiver decides with, without any key** (the stamp cannot be decrypted while locked — unlocked-device-required device key): (1) *identity* — the alarm carries a SHA-256 of the stored stamp CIPHERTEXT; every unlock re-seals the stamp under a fresh AEAD nonce, so an alarm from an earlier unlock, a wiped vault or a vault set up again after a wipe never matches; (2) *time* — `ELAPSED_REALTIME_WAKEUP` (kernel uptime incl. deep sleep; nothing the holder can set; never survives a reboot, so arm and fire share a boot); the receiver re-checks `uptime − armUptime ≥ window` (an early delivery re-arms); (3) a vault file must exist. Anything else is IGNORE — the launch check owns deletion tamper and the backward-clock verdict, which this path never uses. Nothing new is stored on disk.
- **Reboot.** Alarms do not survive one. `BOOT_COMPLETED` (normal permission `RECEIVE_BOOT_COMPLETED`; delivered only after the first unlock — the app is NOT direct-boot aware and must stay so) runs an evaluation that never wipes: on a still-unlocked screen it decrypts the stamp (throwaway provider, scrubbed) and arms a DEADLINE with the wall-clock remainder held between `SETTLE_MS` (10 min) and the window, plus a wall-clock requirement: at the fire BOTH the uptime since that arm and the wall deadline must have passed. So "deadline already passed at boot" wipes about 10 minutes after the boot-time evaluation, not at the instant of boot, where a lost RTC or a not-yet-received network time is most likely; a clock that reads EARLY re-arms (at most one window ahead), never wipes. A screen already locked again, or a busy key, arms an hourly EVALUATE retry in the same slot; a stamp that does not decrypt on a usable key is left to the launch check.
- **App update:** nothing added. `AlarmManagerService` keeps a package's alarms across an update (`ACTION_PACKAGE_REMOVED` with `EXTRA_REPLACING` is skipped); only a reboot, a force-stop or an uninstall drops them. Not measured on a device.
- **Timing / worst case.** API 31+: `setAndAllowWhileIdle` (no permission; fires in Doze). The platform documents delivery within an hour of the trigger on Android 12+ unless battery restrictions apply; allow-while-idle alarms are spaced (about every minute, in Doze up to ~15 min per the API docs). API 30: `setExactAndAllowWhileIdle`, which needs no permission there (`SCHEDULE_EXACT_ALARM` exists from API 31) and avoids API 30's inexact window of up to 75 % of the delay (days for a 7-day alarm). No exact-alarm permission in any manifest. Not measured beyond the platform documentation.
- **What works on a locked (after-first-unlock) phone.** Deleting AndroidKeystore entries is not gated by `setUnlockedDeviceRequired` (that governs USE of the key) and every key delete in `WipeRoutine` is read back (`containsAlias`); an unproven delete is `UNRESOLVED` (RÚN-02), never claimed done. Credential-encrypted files stay accessible after the first unlock until reboot. `WipeRoutine` needs no Activity / ViewModel: the cover and navigation are not involved; the push teardown runs (Firebase calls are network-bound and best-effort, the synchronous sweep stands alone); an unresolved erase stays RAM-only and is retried on the next foreground of the same process, else handled at the next launch by the orphan / residue rules (D4).
- **What a file image learns:** nothing new — no file or key is added. The alarm's facts live in `system_server`; the system's alarm list (`dumpsys alarm`, adb shell or root) shows a pending alarm for the app and its trigger time, from which the last unlock follows within the tier's window. Cancelled at every wipe.
- **What it does not stop, stated plainly:**
  - A phone powered off and never unlocked again (BFU): nothing of Rún runs; at-rest crypto is the protection. If it is later unlocked, the boot evaluation re-arms; the launch check also runs on the next launch.
  - A device-passcode holder who force-stops Rún (cancels the alarm; a stopped app also gets no `BOOT_COMPLETED`): the launch check still fires when Rún is next launched — unless the clock was set back first.
  - Booting to safe mode (a reboot: the alarm is gone, third-party apps do not run), setting the clock to just after the last unlock and booting normally: the boot re-arm and the launch check both read that clock and keep postponing (no false wipe either). Same for turning automatic time off and rebooting.
  - Root / code as the app's uid: can cancel the alarm, edit the files, or skip the check; the boundary stays Argon2id and the credential.
  - The platform's unused-app hibernation (Android 12+, "Pause app activity if unused", on by default, after roughly three months without use) can stop the app, which cancels the alarm — relevant to PRIVATE (90 d) and CASUAL (180 d), not to MAXIMUM (7 d). The launch check still fires on the next launch. Not measured.
    - What the app does about it (Android only, since 2026-12-10): on Secure (PRIVATE) and Decent (CASUAL), on Android 12+ (API 31) only (Android 11 revokes permissions of unused apps but never stops them, so nothing asks there), after unlock, when `PackageManager.isAutoRevokeWhitelisted()` says the phone may pause Rún, the contact list shows one modal (after the other startup notices; it is a local warning, so it also shows with no network, and it is evaluated again after every tier write) that asks the person to turn the setting off, with "Open settings" (the app details page) and "Not now" (one plain-storage boolean, `UnusedAppPause`, reset by a wipe). The protection-level settings screen shows a persistent row with the same button while the setting is on, whatever "Not now" said. Decision: pure `UnusedAppPausePolicy`. The text quotes ANDROID'S OWN name of the switch for the phone's version (`settingNames`: "Remove permissions and free up space" on 12, "Pause app activity if unused" on 13 and 14, "Manage app if unused" on 15+; a Pixel on Android 17 showed the last one), and those names are the system's labels in every language (`unused_app_setting_name_*`, read out of the system packages of a Pixel and a Samsung with `aapt2 dump resources`; Somali has no system translation and carries the English ones) — never reworded by a translator. The names are resolved in the PHONE'S language, not the app's (`UnusedAppPause.settingNameTexts`; when two names coincide in a language, the third is the example; a phone language the app does not ship gets the app's language rather than the English default, `UnusedAppPausePolicy.labelLanguageFor`, which also reads a phone's "no" from the "nb" folder), once per context and configuration (`rememberUnusedAppSettingNames`). A maker's own skin may still call it something else. What remains: the person can decline or never see the modal; an unknown state (the call failed) never asks; MAXIMUM never asks (7 d); the "Restricted" battery mode is a separate cause, still open; whether the phone reports the exemption exactly as the setting shows it on every OEM is not measured. iOS has no background alarm and no such system setting.
  - A process the alarm finds with the PIN screen visible (a launch before the deadline, still on screen after it) is wiped underneath it — the deadline really passed; what that screen shows afterwards is not tested.
  - The boot evaluation decrypts the stamp with a throwaway device-key provider on an unlocked screen; like the launch check, `wipeKey()` only drops the reference. Since 2026-12-10 the receiver ends its process once `onReceive` has returned (the alarm it arms is set synchronously before that; the broadcast is finished in the same main-thread message): `ProcessEnd.afterAlarmWork` in a `finally`, trigger `ALARM_WORK_DONE`; it is the only system-started code that opens the device key (see "Ending the Android process after the app leaves the screen"). A process the alarm WIPED in follows the unchanged rule: it waits for the push SDK's late passes, and stays while the erase is unresolved.
- **Debug proof hook** (debug builds only; the release `TestHooks` returns null): `--el TEST_INACTIVITY_ALARM_WINDOW_MS <n>` on a launch intent replaces the window of every alarm ARMED from then on (not the launch check's), kept in the debug-only `e2e_test_hooks` prefs; `0` or a `TEST_WIPE` launch without it clears it.

> Note: Rún previously shipped a second "decoy" vault for plausible deniability. That feature was **removed**. `VaultSelector` retains a one-time purge of leftover decoy credential/DB-key blobs and the wipe paths still delete a stale `run_b.db`, so installs provisioned before the removal are cleaned up — don't reintroduce decoy code paths.

## Relay & message protocol (`MessageManager`)

Custom **capability-based** HTTP API on the relay (not REST-conventional):

- Inboxes are PoW-minted (`mintInboxPair`, bounded grind budget). Each holds an opaque `inboxId` plus a read and a write **capability** (bearer tokens), not a guessable id+secret.
- `POST /inbox/{id}` — send (requires `X-Write-Capability`). `GET /inbox/{id}?lease=1` — poll (requires `X-Read-Capability`); since 2026-11-03 it LEASES and deletes nothing — `POST /ack` deletes (see "Retrieve-ack" below). The bare `GET /inbox/{id}` still deletes at fetch on the relay (every released client) and is never used by the app any more. `PUT /inbox/{id}/read-capability` / `.../write-capability` — rotation (both require the **read** cap). Caps are validated for control chars + length before they enter any header (CRLF/header-injection guard).
- Wire format (legacy/fallback path): AES-256-GCM with `key = sha256(sharedSecret)` and AEAD context `sha256(key + "message-aead")` as AAD. Layout `IV(12) ‖ ct ‖ tag(16)`. NOTE: this static-key path has NO forward secrecy (compromise of `sharedSecret` decrypts all past + future static-key blobs); the "epoch" (`messageEpoch`) is an anti-replay tag, not a rekey. **BUT the Double Ratchet IS wired for the text channel** (`RatchetManager`, `MessageManager` send/receive) — once engaged (self-describing wire + first-inbound-gated enablement) the text channel has forward secrecy; the static envelope above is the legacy/pre-ratchet fallback, not the whole story. Precisely, for a **legacy contact** (every contact made before the one-time bootstrap, every pairing with an older build, every introduction where either side lacks `bv` — none is made any more, and the existing ones are deleted 30 days on unless paired again: "Older pairings: sunset"): its texts ride the static envelope **until the first inbound text from the peer** — unbounded for a peer that never sends (a one-directional conversation stays on the static envelope for as long as it stays one-directional); the shared secret stays at rest for every pairing regardless, so this adds no forensic exposure beyond what the pairing already carries. **A v3 contact (`ContactRecord.ratchetBootstrapV3`) never uses the static envelope for text (1:1 or group), the inbox announce or the sealed control kinds** — its ratchet exists from birth on both sides and `dr-on` is written by the pairing transaction; only the chatty control kinds (`act`, `screenshot`, `plvl`, `chlost`) stay static, keyed by `sha256` of the row's stored secret (`ss'` / `ss_ref`). See "The one-time ratchet bootstrap ("v3") for NEW pairings" below.
- Anti-replay: a per-contact **monotonic counter + epoch** are sealed inside the AEAD; receive enforces strict-monotonic after an in-drain sort, top-level JSON is parsed depth-1 to block poisoning, and legacy no-counter envelopes are hard-dropped.
- **Two more AEAD-bound fields beyond counter+epoch** (both enforced on receive, not merely parsed — `AntiSpliceReplayTest` covers each end-to-end):
  - `"ch"` — **channel tag** (`"m"` main / `"c"` control / `"g"` group text — see the third-inbox-pair section below). Each of the pairing's inboxes keeps an INDEPENDENT counter space, so without this a relay could move an authentic blob between them and it would pass the replay check. Once a peer has been seen tagging, an untagged blob from it is dropped as a downgrade; a genuinely legacy peer never sets that marker and stays accepted.
  - `"di"` — **destination-inbox id**. Distinguishes DIRECTION within a channel, which `ch` cannot: it defeats a relay reflecting your own outbound blob onto your inbound inbox (both are `"m"`, and the two directions have separate counter baselines). Same capable-peer downgrade rule as `ch`.
- Padding: power-of-two buckets 256 B → 131 KB + random fill, hides plaintext length from the relay and any observer.
- Envelope: richer than `{"t","m"}` — carries epoch/counter/routing fields. Legacy no-counter / plaintext-only envelopes are **hard-dropped** on receive (`parseEnvelope` returns null → the caller `?: continue`s) — consistent with the anti-replay rule above, NOT "still accepted".
- Groups come in two kinds. Old-style groups ride the pairwise inboxes described in this section. **Relay groups** use
  a group object on the relay (`/group…` endpoints, `RELAY_SPEC.md` 3.16 to 3.26) and one delivery inbox per member and
  group; their client side is `GroupV2*.kt`, described in "Relay groups ("groups v2")" below. Statements in this file
  about groups mean old-style groups unless they say otherwise.
- Self-healing: the relay collapses NOT_FOUND/UNAUTHORIZED/LOCKED into a single `404`. A **persistent 404 streak** (relay up, inbox gone — e.g. cap rotated out) flags the contact for re-pair on the control and message channels (the GROUP channel is deliberately excluded — it self-heals in band by re-mint + re-announce; see the third-inbox-pair section below). Relay-loss state is `SyncLock`-guarded since the channels poll on different coroutines. A 404 on a SEND is separate evidence about the PEER's inbox: it never badges anything, it only ends automatic re-drives once proven (see "A 404 on a send ends the automatic re-drive of that item" below). `429` backs off silently. Inbound and outbound use **separate inboxes** (plus a separate control-inbox pair and, since v10, a group-text pair) to avoid echo loops.

### Retrieve-ack: the relay deletes on ACK, not on fetch; the screens persist + ack only once a message is on screen (2026-11-03)

Relay side: the relay's `retrieveCore`, `authenticatedAck` and `post("/ack")` handlers. Delete-on-fetch lost every message whose response died over Tor or whose app was
torn down with a GET in flight — which is why the conversation screens used to require "leave with the back arrow".

- **Wire.** Every client drain is `GET /inbox/{id}?lease=1` (`MessageManager.RETRIEVE_LEASE_QUERY`, set in `prepareDrain`
  — the ONE drain funnel for text, control and group inboxes, so the group fan-out leases too). Answer
  `{"blobs":[b64…],"ids":[…],"token":"…"}`: nothing is deleted; the returned blobs are LEASED (60 s on dev,
  relay-configurable) — invisible to every other retrieve AND peek — until `POST /ack`
  `{"v":1,"items":[{"id","rc","token","delete":[ids]}]}` deletes the listed ids and RELEASES every other blob of that token
  at once. Idempotent; unknown ids ignored; ≤ 64 items, ≤ 256 ids per item, ≤ 256 KiB at the relay endpoint but 128 KiB
  at the reverse proxy in front of it, which is the limit that applies (client byte budget `ACK_BATCH_MAX_BODY_BYTES` =
  100 000 — `chunkAcks` splits). No auth header: the read cap rides the body exactly as in `POST /peek` (owner capability; the same
  `isValidInboxId` / `capValidForHeader` gate runs first). Relay `token`/`ids` are UNTRUSTED input: both must be 22-char
  base64url (`isValidBlobRef`) and `ids` exactly as long as `blobs`, or nothing is acked for that drain (the lease
  expires; a release-only ack would just loop a batch we cannot settle). `token == ""` = empty inbox. An answer with NO
  token is a relay that predates the lease (it ignored the query and deleted at fetch): no ack, and a screen drain commits
  INLINE — byte-for-byte today's semantics, so the client ships safely ahead of the prod relay.
- **Per-blob outcome** (`MessageManager.BlobOutcome`, recorded per blob position in the drain's `BlobLedger` by the phases of `finishDrainCoreHoldingSecret` — `splitDrainBlobs`, `drainRatchetHalf`, `openLegacyBlobs`, `applySortedLegacy` — and turned into the ack by `buildDrainOutcome`):
  `ACCEPTED` (authenticated and taken — surfaced or applied), `REJECTED` (tamper, malformed base64 / too short, replay /
  duplicate / re-delivery, wrong epoch / channel / inbox binding, unknown kind, text-lock / announce-lock / sealed-control-lock drops), `DEFERRED` (sealed
  control parked in `dr/<id>/ctl-deferred` — the vault copy is the one retried) → all ACKED; `NOT_PROCESSED` → never
  acked: the ratchet cutoff tail after `MAX_CONSECUTIVE_FAILURES_PER_BATCH`, a blob refused only by a spent per-drain
  `RatchetWorkBudget` (`refusals()` counter), everything past `MAX_BLOBS_PER_POLL` (2048 — the tail used to be silently
  LOST), a blob held behind an uncommitted screen advance (below), and the legacy batch whose baseline could not be persisted
  (its earlier deliberate drop is now a re-delivery instead of a loss). The default is NOT_PROCESSED, so a path that forgot to
  decide costs a duplicate, never an ack for something unseen. Acking REJECTED blobs is load-bearing: duplicates count as
  ratchet failures, so ≥ 8 unacked duplicates would otherwise sit in front of new messages until their TTL. A stored
  deferral (or forced wire) that a batch did not process is RE-STORED with its original stamp (`keepStored`) — rewriting the
  store without it would lose it.
- **Ack timing, background drains** (control sweep, connect-time pre-drain, group fan-out, every plain `poll*`): state is
  persisted exactly as before (ratchet inside `decryptBatch`, legacy baseline in `persistLegacyBaseline`), THEN the ack.
  `GroupManager.drainControlInboxes`, `pollGroupIntoBuffer` and `drainBothTextInboxes` collect into one
  `MessageManager.AckBatch` and flush in a `finally` AFTER `ingest` applied what came back; a bare `pollMessages` /
  `pollControlMessages` acks at the end of its own drain. Fire-and-forget: `sendAcks` LAUNCHES (`ackLauncher`, an IO
  coroutine; a test seam) and never blocks a poll result or a commit; a failed ack is a re-delivery. Freeze-gated
  (`moveFrozen("retrieve ack")`). Log lines are counts only — no inbox id, blob id, token or cap.
- **Ack timing, the conversation screens** — `MessageManager.pollMessagesPending` / `pollGroupInboxPending`
  (`pollChannelPending`, internal, `Chan.MAIN|GRP` only), `GroupManager.pollDirectPending` / `pollGroupPending` return a
  `PendingDrain<T>` (`messages` + `commit()` + `abandon()`). Decrypt WITHOUT persisting: the ratchet advance stays in RAM
  (`RatchetManager.PendingTicket`, from `decryptBatch(persist = false, drainGroup = …)`), the legacy baseline is not
  written (`PendingPart.legacyBaseline`), the text lock's grace is consumed at commit. The screen shows the messages, THEN calls
  `commit()` off-main: persist (ratchet ticket, legacy baseline under `pendingLock`), then one fire-and-forget ack. No commit
  (home, swipe, app switcher, lock, process death) ⇒ nothing persisted, nothing acked ⇒ the relay re-delivers after its lease
  and the blobs decrypt again. `abandon()` (screen gone mid-poll) discards the advance and RELEASES the lease at once, so
  the next poll shows them. Both are idempotent, thread-safe, never throw; the first to run wins. Items an older path
  parked in the screen buffer (system notices) are returned first and leave the buffer only on commit.
- **THE RULE for a second drain over an uncommitted advance** (`RatchetManager` header, rules 1–6; one ratchet chain per
  contact, `dr/<id>/text`, shared by the text, group and control inboxes):
  1. same drain group (one screen poll — a contact's text inbox then its group inbox) ⇒ BUILDS ON the
     uncommitted head (linear history; committing the head commits its base);
  2. a newer screen poll (another drain group) ⇒ DISCARDS the stale lineage (its lease released via
     `PendingTicket.onDiscarded`) and decrypts from the store; the stale blobs come back on the next poll and open from the
     skipped-key cache;
  3. a persisting drain (the control sweep) ⇒ NEVER builds on or overwrites it: every ratchet wire is NOT_PROCESSED and
     comes back on the next sweep; `drainRatchetHalf` pre-checks `hasUncommittedAdvance` so the stored deferrals are not
     even loaded; decryptBatch enforces it atomically under its lock;
  4. a send (`tryEncrypt`) / single `decrypt` ⇒ DISCARDS it first (persisting on top of an unshown advance would commit
     it); the stale drain's blobs are released and re-delivered — worst case shown twice, never lost;
  5. an advance older than `PENDING_ADVANCE_MAX_AGE_MS` (15 s, ≪ the 60 s lease) is discarded at the next touch — an
     abandoned poll nobody released, rolled back before its re-delivery arrives;
  6. read-only probes (`hasRatchetedPastBootstrap`, `hasSentAtLeast`, `isBootstrapped`) read the STORE, so a lock arms /
     a send-chain probe flips one drain later (the conservative direction).
  **Compare-and-swap commit.** `commitPending` persists only if the store still holds the exact state the lineage was
  built on (SHA-256 `storeFingerprint`); otherwise it discards (false ⇒ not acked ⇒ re-delivered). This closes the one
  cross-instance hole: a Tor restart rebuilds `MessageManager` (a NEW `RatchetManager`) WITHOUT a scrub, and an old
  screen's late commit would otherwise roll back an advance the new instance persisted (a DH fork if a send used it).
  **The legacy half** (`legacyPendingBlocks`, process-wide `PendingLegacyRegistry` for the same reason): the
  strict-monotonic counter cannot take a lower counter once a higher one is persisted, so while a screen's legacy advance
  on (contact, channel) is uncommitted, a persisting drain leaves its legacy blobs NOT_PROCESSED, and a newer screen poll
  discards the stale one, releases it and ALSO holds its own legacy blobs for one round — so the stale and new counters
  meet in ONE sorted drain. Teardown: `MessageManager.scrubInMemory` sets `acksClosed` FIRST (no ack launched or sent,
  no commit writes — `pendingLock` fences a commit inside its persist), and `RatchetManager.scrubInMemory` zeroes every
  uncommitted snapshot without firing release hooks (a lock / wipe causes no network I/O).
  **UI contract:** commit after render and BEFORE the next poll of the same conversation starts; a commit that loses
  that race costs a duplicate on screen, never a lost message.
- **Re-delivery label.** A duplicate within 10 min of an ack this channel sent and never got a 200 for is logged
  "re-delivery after a lost ack" (legacy, instead of "replay/dup") / "likely re-delivery after a lost ack" (ratchet drop
  line). Label only — same blob, same drop; RAM-only `ackUnconfirmed` map (≤ 256, scrubbed). After a lost ack and a DH
  step a duplicate CONTROL blob can be classed `OLD_CHAIN` by `wouldDamageSkippedKeys` and land in the sealed-control deferral
  instead of being rejected — acked, bounded by the store caps / 10 min short age, refused (and advancing nothing) once
  tried. Pinned in `RatchetPendingAdvanceTest`.
- **Known limitations (stated plainly).** (a) A retained copy during the ack window (≤ the lease, ≤ 24 h TTL if every ack is lost)
  is decryptable only where the envelope is static-key: the responder's first text before its first ratchet receive / the
  legacy fallback (legacy contacts only — a v3 contact has neither), and the CONTROL inbox as the normal case — `act`
  activity notices and screenshot notices are never ratcheted, for any contact. Low-sensitivity, accepted. (A
  re-delivered RATCHET blob whose advance an earlier session persisted fails to decrypt and is acked as REJECTED; see
  the v3 section, "Retrieve-ack interaction", for the log line it produces.) (b) Burn on read: a message that reached the screen a moment before the home press
  counts as read (committed) — same as before. (c) A pending drain applies what it cannot defer at decrypt time: a legacy
  peer's control on its text inbox, a 1:1 screenshot notice on a pre-v7 text inbox, ratchet UI ids (RAM-only), the `ch` / `di` / `cr`
  latches; a teardown before commit re-applies them on the re-delivery (idempotent upserts; a screenshot notice may show
  twice). (d) A hostile relay can re-serve a blob inside a screen's render window and have it shown twice at most once
  (accepted). (e) A deferral-store write failure after the ack loses that sealed control wire (as before).
  (f) Acks reveal nothing new: the relay already sees retrieve timing, and the ack uses the same capability.
- **Tests.** `RetrieveAckTest` / `RetrieveAckGroupTest` (leasing relay double: exact ack ids incl. rejected, cutoff tail
  and > 2048 tail NOT acked and re-delivered, deferred control acked, PendingDrain no-commit / commit / idempotent /
  abandon, a newer poll over an uncommitted one on both paths, rule 3 for a control sweep, rule 4 for a send, lost-ack
  re-delivery labels on both paths, old relay, malformed lease never echoed, no identifiers in the log, 64 / 256 split,
  one batch per fan-out) and `RatchetPendingAdvanceTest` (rules 1–5, CAS, scrub, abandon, cutoff / budget not-processed,
  the OLD_CHAIN duplicate).

### The READ capability is the inbox OWNER capability — vault-only, no mirrors (2026-07-30)

The name undersells it. `X-Read-Capability` authenticates far more than `GET`: it also authorises
`DELETE /inbox/{id}` (destroy the inbox, severing that contact permanently), **both**
`PUT /inbox/{id}/read-capability` and `PUT /inbox/{id}/write-capability` (rotation authenticates with
the read-cap header *only* — see the unwired, deprecated `MessageManager.rotateWriteCapabilityNonDurable`), and `PUT|DELETE
/inbox/{id}/push`. So the rule is: **read capabilities live in the vault and nowhere else**, and every
`PushRegistration.register/unregister` caller must source `readCap` from an OPEN vault
(`allInboundTextInboxes`).

Android used to break that rule. `NotificationPollStore` mirrored `(inboxId, readCap)` into
`notif_manifest_prefs/manifest_enc`, sealed by `ManifestCrypto` under a Keystore key deliberately
built **without** `setUnlockedDeviceRequired(true)` — the Android equivalent of iOS's
AfterFirstUnlock class — so a locked-device FCM token rotation could re-register without a vault. An
AFU forensic image of a seized, powered, locked phone therefore yielded, per inbound text inbox, a
token to drain it, destroy it, lock the owner out and mint write access. The mirror, its codec and
`ManifestCrypto` are **deleted**; `NotificationPollStore` now holds only the plaintext opt-in
boolean. iOS never had an equivalent (`IosAppController.currentInboundInboxRefs` returns empty
without an open vault; `pushRegisteredInboxIds`/`lastPushDeviceToken` are in-RAM only), so this was
Android-only.

Two consequences to know:

- **Trade-off.** `RunFcmService.onNewToken` is now a no-op — with no mirror it cannot know which
  inboxes to target, and it must not open the vault. After an FCM token rotation **push wakes lapse
  until the next unlock**, when `RunViewModel.refreshVendorPushRegistration` re-registers every
  inbound text inbox. That is unconditional, not a comparison: `vendorPushToken` and
  `vendorPushRegisteredIds` are session-scoped RAM, so a new session always re-registers under
  whatever token FCM currently holds, and nothing persisted can go stale and suppress it. The
  registration usually lands on the first control-poll cycle rather than at unlock itself (Tor is
  still bootstrapping, so there is no transport yet). Two caveats on that recovery, both worth
  knowing before touching it: it is gated on the plaintext opt-in bit
  (`NotificationPollStore.isEnabled`), so anything that makes that bit unreadable at unlock kills
  re-registration too and not merely the notification gate; and because it needs a live transport, a
  session where Tor never reaches `Connected` re-registers nothing. `vendorPushToken` is therefore
  adopted only *after* the transport check — recording it for a pass that registered nothing is the
  shape of a permanent silent skip, benign today only because the set is emptied in the same breath.
  Do not "optimise" by persisting `vendorPushRegisteredIds`/`vendorPushToken`: their RAM scoping is
  exactly what makes a fresh process re-register unconditionally, and
  `PushRegistration.register` is an idempotent relay upsert, so the redundant calls are free.
- **The READ cap is now ROTATABLE, and rotation is crash-safe (2026-08-01).** Vault-only
  storage bounds who can *copy* the cap; it does nothing about a copy already taken — before this,
  caps were minted once at pairing and never rotated, so one compelled unlock (or an imaged vault
  returned to the user) granted an operator INDEFINITE remote ability to drain the inbound inboxes
  ahead of the app, mint themselves a write cap, rotate the user's own cap away, or register their
  own push token. `MessageManager.resetRelayAccess(contactId)` re-keys **both** inbound inboxes
  (text + `inbound-ctl`; the control inbox's read cap is exactly as powerful) and is surfaced
  per-contact as "Reset relay access" on both platforms. The ordering is the whole design:
  a fresh cap is written to a DURABLE `_meta` marker (`cap-pend/{contactId}/{direction}`) **before
  any network I/O**, the `PUT /inbox/{id}/read-capability` response is treated as a HINT only, and
  the decision is made by probing **`GET /inbox/{id}/peek`** — never a bare `GET /inbox/{id}`, which
  DRAINS. New cap 200 ⇒ commit onto the row + drop the marker; new cap 404 **and** the
  re-read-live current cap 200 ⇒ the rotation never landed, drop the marker only; anything else
  ⇒ keep BOTH and change nothing. The invariant that makes every interruption point safe is
  **union {record cap, pending marker} always contains whatever cap the relay holds**, so no
  failure can leave a user without a capability for their own inbox. The whole rotate+reconcile
  runs under a per-(contact, direction) lock — without it a double-tap starts two rotations, the
  loser resolves neither cap, and the surviving marker wedges the contact on `BUSY` forever, which
  is worse than the original problem. Interrupted rotations self-heal from the top of `pollChannel`, gated
  on a cheap marker read (steady state: one vault lookup, zero network calls). Two couplings:
  the marker holds a live capability, so it is in `ratchetMetaKeysForContact` (ContactMetaPurge.kt; the shared purge
  list both actuals iterate); and a committed rotation does NOT evict a push token already
  registered on that inbox, so it issues `DELETE /inbox/{id}/push` with the just-proven cap and
  hands the inbox id to the platform's session-scoped registered set (`drainRotatedPushInboxIds`)
  so the existing re-sync re-registers OUR token. **Write-cap rotation is deliberately NOT wired**
  (our own inbound write cap is never persisted, so an imaged vault never yields it), and there is
  deliberately no periodic schedule and no auto-rotate after a recovery-code unlock — that would
  announce to a possibly-hostile relay exactly when the user believes they were compromised.
  **A fifth consequence of a one-time vault open — forging an inbox ANNOUNCE to the peer with the
  imaged `sharedSecret` + peer write cap — is NOT closed by read-cap rotation; see the 2026-09-08
  section below for the ratchet-sealed announce rule that closes it.**
- **Deleting a contact now destroys its inboxes on the relay** (`deleteContactAndPurgeRelay`,
  commonMain, used by both platforms). Caps are snapshotted BEFORE the rows go; the LOCAL delete is
  the gate (it is atomic on both platforms, so a throw means the contact is still intact and must
  NOT be relay-deleted — deliberately not a `finally`); the `DELETE /inbox/{id}`s then run
  best-effort, CSPRNG-shuffled with 100–400 ms jitter, and never gate the user's delete on Tor.
  `MessageManager.deleteInbox` has no retry loop by design (a lost DELETE costs only the orphan we
  already had). It is called from exactly two places — that path and `mintInboxPair`'s
  partial-failure branch (the minted-but-unshared main inbox when the ctl mint fails). It must
  **never** be called from a BLOCK path (reversible UI must not fire an irreversible action) or a
  WIPE path (crypto-erase-first forbids network I/O there, and a mass-DELETE burst would broadcast
  a deniable wipe).
- **Not every `_meta` purge target fits the exact-key `ratchetMetaKeysForContact` list — some need a
  PREDICATE instead, and the screenshot-notice residue (2026-08-21,
  `docs/screenshot-notice-persistence-design.md`) is the first new class of it since the ratchet
  keys themselves.** A received "screenshot taken" notice persists as one `_meta` row under
  `ssn:<conversationId>:<senderContactId>:<receivedAtMs>` — the trailing `receivedAtMs` is a
  per-notice, unpredictable suffix (collision-bumped by 1 ms), so there is no fixed key string to
  enumerate the way `ratchetMetaKeysForContact` enumerates a fixed set of `dr-*` suffixes for one
  contact. `isScreenshotNoticeResidueForContact(key, contactId)` /
  `…ForGroup(key, groupId)` (`ContactMetaPurge.kt`, beside `GroupMetaKeys` and `ratchetMetaKeysForContact`) instead PARSE the key and
  match on the `conversationId` OR `senderContactId` segment — the `senderContactId` half matters
  because a group notice is keyed by `groupId`, so deleting the *sender's* 1:1 contact would
  otherwise leave that sender's rows behind inside every group they were ever in. Both
  `DatabaseManager.deleteContact`/`deleteGroup` and `IosVaultDatabase.deleteContact`/`deleteGroup`
  iterate the FULL `_meta` key set through this predicate (not a targeted lookup — the loop both
  actuals already run for the group-meta classifiers, extended one more predicate), and the
  commonTest `InMemoryVault` mirrors the same predicate so `MetaResiduePurgeTest` can pin it without
  a real SQLCipher/Keychain backend. Deliberately NOT added to `ratchetMetaKeysForContact`: mixing a
  variable-suffix predicate into an exact-key list would either miss every row (exact match never
  hits) or require enumerating the vault twice for one contact — one classifier per residue SHAPE,
  not one list for all of them.
- **What a deleted group leaves behind — the retention table (RÚN-06, 2026-11-23).** All rows live
  in the vault's `_meta`. "App expiry" is when the app stops using a row; "physical delete" is the
  next code path that actually deletes it.

  | Record | Group deletion (leave / removed) | Contact deletion | Expiry | Phone move | Full wipe |
  |---|---|---|---|---|---|
  | **Admin record** `group_admin:<G>` → contactId \| `self` \| `gone` | **Kept** (in neither residue classifier) | **Kept, rewritten**: a value naming the deleted contact becomes `gone` inside the delete transaction (`groupAdminTombstoneNamesContact`, both actuals + `InMemoryVault`) | **None** (owner decision: no TTL — a patient attacker would wait it out). Overwritten only by `transferAdmin` / a roster while the group is live | **Carried** (`group_admin:` allow prefix) | Erased |
  | **Screenshot notices** `ssn:<conv>:<sender>:<recvMs>` → `taken\|isGroup\|seen` | **Purged** (`isScreenshotNoticeResidueForGroup`) | **Purged**, both id positions | App expiry 24 h after the LOCAL receive time. Physical delete: that conversation's `record`/`list`/`markSeen`, **every session start** (`GroupManager` init, no transport), and the control sweep | **Not carried** (`ssn:` denied at all four filter sites, older bundles included) | Erased |
  | **Group unread markers** `grp-unread/<C>` → `v1;<G>=ms…;*=ms` | Row kept, this group's units **detached** (`*`) by `leaveGroup` / the removal; the next session's restore detaches what a failed write left | **Purged** (`ratchetMetaKeysForContact`) | App expiry 24 h; physical delete at `record` for that contact and at every session start (`restore`) | **Not carried** (denied) | Erased |
  | **Leave obligations** `grp_ctl_pend:<G>:<C>` (kind `leave`) | **Created** by the leave AFTER the local delete (one per member the leave did not reach), naming the left group and that member | **Purged** (`isGroupMetaResidueForContact`) | Removed on an accepted send, on a send-404 GONE verdict, on re-accepting that group, or at the 7-day ceiling — all through the control sweep, so only in a session with a live transport | **Carried** (`grp_`) | Erased |
  | **Decline tokens** `grp_declined` (singleton, ≤ 128) | Kept | Kept | None; oldest evicted past 128 | **Carried** (`grp_`) | Erased |

  The table is about old-style groups. A relay group writes no admin record, unread marker, leave obligation or
  decline token; a screenshot notice from a member this phone knows as a contact is stored as an `ssn:` row exactly as
  above and purged the same way. The rest of what a relay group keeps, and what deleting it removes, is in "Relay
  groups ("groups v2")" below (Purge lists).

  Decided and pinned (`GroupDeletionResidueTest.kt`, commonTest; `GroupAdminTombstoneParityTest`,
  androidUnitTest source guard over both actuals + the test double):
  - **The admin record is kept as is** (owner decision; a keyed/HMAC record was evaluated and NOT
    built: whoever opens the vault also holds the key, so it buys nothing once any copy of the groupId
    is in hand, and it adds silent-disarm modes — a downgrade, a new→old move, key loss — on a warning
    whose only failure signal is "no warning"). Why `gone` changes no outcome: contact ids are never
    reused, so a deleted contact can never invite again, and every later inviter already compared
    unequal to the dead id with no alias to show — exactly what `gone` gives. It removes the deleted
    contact's id (the referral-derived ids are identical on both peers' phones) and the "the same
    deleted person ran G1 and G2" link.
  - **Old records** (a contact deleted under an older build): `GroupManager.retireTombstonesOfDeletedContacts`
    rewrites them to `gone` once per session at `init`, because nothing ever writes a deleted group's
    record again (migrate-on-write would never reach it). Positive evidence only: the full contact list
    answers NON-EMPTY without the id (a closed vault and an iOS query error both answer empty) AND the
    per-id lookup agrees; each write is re-checked against the value read, in one transaction. A wrong
    rewrite could only add a warning (never remove one); an all-contacts-deleted vault keeps its old
    records until a contact exists again.
  - **Residual exposure, stated plainly.** Whoever opens the vault (compelled credential, AFU capture,
    recovery code) reads, for every group the user ever held, its raw id and which still-paired contact
    ran it (or that the user did), until a wipe — and it follows the user to a new phone. The groupId is
    identical on every member's phone, so records on two seized phones can be matched even after the
    group was deleted on both. Leave obligations name the left group and the members a leave did not
    reach for ≤ 7 days; decline tokens are unkeyed truncated SHA-256 hashes over invite fields, testable
    only by someone holding those exact fields (e.g. from a member's phone where the group is live).
    The leave dialogs on both platforms (`group_info_leave_kept_note`, including the choose-new-admin
    picker, which leaves on tap), `docs/PRIVACY_POLICY.md` "Data Deletion" and
    `docs/SECURITY_OVERVIEW.md` §8 say this in plain words.
- **The data outlives the code.** `NotificationPollStore.purgeLegacyCapabilityMirror`, called
  synchronously from `RunApplication.onCreate`, destroys the Keystore alias `run_manifest_master_key`
  first, then `run_manifest_keyset_prefs`, then the `manifest_enc` entry — unconditionally,
  regardless of whether push was ever enabled, idempotent, and never throwing. It runs there because
  `Application.onCreate` precedes every wipe trigger in the process, so its one write can never land
  after a wipe. The wipe paths still destroy the same legacy names
  (`eraseLegacyManifestKeySurface` + `LEGACY_KEYSET_PREFS_NAME` in `WipeRoutine.PREFS_FILES`) for an
  install that is wiped before it is ever relaunched.

### The inbox ANNOUNCE rides the text ratchet once it is live; a static-key announce is dropped after dr-rxlock (2026-09-08)

- **The gap.** A control-channel `inbox` announce rewrites the PEER's outbound routing (`applyInboxAnnounce`), and the
  control channel is keyed by the static `sha256(sharedSecret)` with no post-compromise security. One vault open
  (compelled PIN, offline CASUAL grind, imaged vault) yields `contacts.shared_secret`, the peer's `outbound-ctl` row
  (= the peer's inbound-ctl inbox id **and our write cap for it**) and the persisted `outboundCtlCounter` — everything a
  valid announce needs. `resetRelayAccess` rotates only OUR read caps and never touched this direction; the ownership
  rule "an unknown inbox id is available" is load-bearing for rotation/404 re-announce (`InboxOwnershipTest`) and
  cannot be the guard. `ForgedAnnounceRedirectTest` reproduces the redirect end-to-end against the pre-fix code.
- **The rule.** From `dr-on` onward, `sendInboxAnnounce` is sealed by the **text ratchet** (`announce = true` →
  `sendOverTextRatchet(postTo = <control row>)`) but still POSTed to the control inbox, so the peer's background control
  sweep applies it promptly and no phantom unread dot lands on the text inbox. The receiver's control poll now routes
  ratchet-magic blobs through `receiveOverTextRatchet(controlChannel = true)`, which applies ONLY `inbox` announces (any
  other ratchet blob on the control inbox is a relay splice and is dropped — the message key is consumed, same outcome
  as a relay drop). Once `dr-rxlock` is armed, a **legacy** announce is dropped without advancing the counter (mirrors
  the text receive lock). `maybeArmRecvLock` now runs on both polls, since an announce decrypted on control advances the same
  ratchet.
- **What it does NOT change.** The chatty control kinds (group activity notices, screenshot notices) stay on the static
  envelope — a chatty kind over the text ratchet would burn `MAX_SKIP` across two inboxes drained at different
  cadences; announces are rare. **The referral handshake and group membership control used to be listed here too;
  since the next section's change they ride the ratchet as well, advert-gated.** For a LEGACY contact the bootstrap window is unchanged: the very first announce (pairing
  completion) and a responder's announce before its first ratchet receive are still legacy and still accepted while the
  peer is un-armed — the known `dr-rxlock` arming limitations apply verbatim. The residual under a vault
  image is therefore the same as for text: usable until the next DH round-trip, not forever. **A v3 contact has no such
  window:** `dr-on` and the lock are set at birth, so its very first announce is ratchet-sealed (the pending side of a
  secret-only scan decrypts it through the receive-side id relaxation, v3 section below) and a legacy announce from
  that peer is dropped from the first drain.
- **Version skew.** A pre-fix peer receiving a ratchet-sealed announce on its control inbox fails AEAD and drops it.
  The only production announce callers are the pairing-time `announceInbox` on both platforms. For a legacy contact
  `dr-on` is never set yet at that point, so it stays legacy; for a v3 contact it is set by the pairing transaction, so
  it is ratchet-sealed — and the peer showed a code with `ek`, i.e. runs a build with v3 (if OUR code's `ek` was
  stripped on the way, that peer saved legacy and cannot read it — the stripped-code case in the v3 section).
  Rotation re-announces to a stale peer are the one path that needs both sides updated.

### The integrity-critical control kinds ride the ratchet too — advert-gated both ways (2026-10-21)

- **The gap.** Every control kind except the announce rode the static
  `sha256(sharedSecret)` envelope and was never receive-locked. With one vault image (sharedSecret, inbox rows +
  write caps, counters, epoch) plus a hostile relay an attacker could forge a `ref-offer` from introducer I to V (V
  sees a consent prompt), READ V's `ref-accept` (static key), forge I's relayed `ref-accept` carrying the attacker's
  X25519 key so V commits contact Z at `TRUST_REFERRED_CONFIRMED`, and — if I administers a group V is in — forge a
  `roster` (authenticated by channel only, epoch jump ≤ `MAX_GROUP_EPOCH_ADVANCE`) binding a slot to Z, so V fans group
  plaintext to Z. A forged huge control counter additionally dropped every genuine control blob forever.
- **The kinds (`MessageManager.isRatchetSealedControlKind` — the ONE predicate both the sender and the receiver
  use).** Direct: `ref-offer`, `ref-accept` (which is also the introducer-relayed accept). Group-scoped (`"g"`
  present): `invite`, `join`, `roster` (which also carries admin transfer — there is no separate kind), `leave`. These
  are every kind that changes WHO receives our messages or who is in our contact list. **Stay legacy, by design:**
  `act` (one per group text a member sends — the chatty one), group and 1:1 `screenshot` notices (frequent,
  integrity-irrelevant). The `inbox` announce keeps its own, older, unconditional rule (previous section).
- **Wire (no new message, no version number).** Every envelope this build sends — legacy and ratchet, text and
  control — carries `"cr":"1"` ("my control inbox accepts sealed integrity kinds"). Every RATCHET envelope sent to a
  peer whose `cr` we hold also carries `"crw":"<n>"`: our outbound CONTROL counter at that send, a commitment that no
  legacy copy of a sealed kind above `n` will ever come from us (we hold `dr-on` and a sending chain — that is what
  produced the blob — and both persist). JSON strings, appended after `di`/before the group fields (legacy) or after
  `t` (ratchet); older parsers read fields by name and ignore them. The size probe includes `cr`; the ratchet envelope
  (which may add the ≤ 27-byte `crw`) drops `e`/`c`/`ch`/`di`, so the legacy probe stays a strict upper bound.
- **Send gate.** `sendGroupControl` / `sendDirectControl` pass `sealedControl = isRatchetSealedControlKind(kind, …)`;
  `sendEnvelopeSerialized` takes the ratchet branch for them iff `dr-on` AND the peer's `cr` is latched
  (`dr-rxseen-ctlcap/<id>`), posting to the control row exactly like the announce. Without the advert the send is the
  plain legacy send, byte-for-byte apart from `cr` — an old peer drops every non-announce ratchet blob on its
  control inbox, so this is what keeps a mixed-version population working. A ratchet `null` (no sending chain) falls through to
  legacy and is deliberately NOT counted in `dr-legacyfb` (that counter arms the TEXT refusal). A landed sealed send
  now arms `armControlConvergence(progress = true)` like the legacy path always did (the ratchet-sealed announce did not —
  it does now too), or a sealed roster/invite would drop the loop to the 60–90 s idle cadence mid-handshake.
- **Receive.** `receiveOverTextRatchet(chan = CTL)` now surfaces sealed kinds (with no UI id); anything else ratchet-sealed
  on the control inbox is still a splice and dropped. (Ratchet UI ids no longer come from a persisted counter at all:
  the per-contact `dr-rxc` lifetime receive count was retired 2026-11-06 — it was exact message volume in an opened vault
  image. `RatchetReceiveIds` is process-wide RAM, so ids never repeat across a rebuilt `MessageManager`; `dr-rxc` is
  never written, a legacy value is deleted on the contact's next ratchet text drain, and the key stays in
  `ratchetMetaKeysForContact` for vaults that never drain again.) The
  legacy loop gains two drops, both WITHOUT advancing the counter (the same shape as the text and announce receive locks):
  1. **The lock**: a legacy sealed kind with `counter > W` is dropped iff `dr-rxlock` is armed AND
     `W = dr-rxlock-ctlwm/<id>` is present. `W` is recorded only from `crw` inside a RATCHET blob decrypted while
     `dr-rxlock` was ALREADY armed at drain start (a bootstrap-window ratchet blob is forgeable from sharedSecret alone,
     and a forged `W` would make us drop a genuinely old peer); the LOWEST value ever proven is kept. A `crw` in a
     legacy envelope is ignored. A genuine pre-commit legacy copy still queued on the relay has `counter ≤ W` and lands.
  2. **The forward-jump cap**: on the CONTROL inbox a counter above `drainStartBaseline + CTL_COUNTER_MAX_FORWARD_JUMP`
     (1 000 000 = 100 × `MoveConstants.COUNTER_JUMP`, saturating) is dropped. Measured from the baseline the drain
     STARTED at, so a stack of blobs in one drain cannot walk it up either. Sized so an honest peer cannot reach it:
     a hundred back-to-back device moves, or ~2 700 control appends to us per day for the 365 idle days after which the
     relay reaps our inbox anyway. A device move's +10 000 passes; text inboxes are not capped (the text receive lock locks them once the
     ratchet matures, and a 1:1 backlog has no comparable bound to size a cap from).
- **Arming, i.e. the compatibility argument.** Both gates need POSITIVE evidence and every ambiguity fails open (a
  missing/unreadable/malformed marker is "no lock" / "send legacy"): a peer that never advertised is never sent a
  sealed blob and never has a legacy blob dropped; a peer that advertised but whose `crw` we have not seen post-maturity
  is sent sealed blobs (it accepts them) but its legacy ones still land. The two levels exist because a peer only
  seals to us once it has seen OUR `cr`; arming our lock on its `cr` alone would drop its legacy `ref-accept` sent before
  it saw ours. Trace on a fresh new↔new pairing (ids as in `SealedControlRatchetTest`): a0 legacy → Bob latches `cr`;
  b0 ratchet with `crw` (Alice not mature, ignored); Alice's lock arms after b1 (2nd receiving DH step); b2's `crw` is
  honoured. Both latch keys (and the three further keys of this change listed below — five in all) are in
  `ratchetMetaKeysForContact` and travel with a move through the existing `dr-rxseen`/`dr-rxlock`/`dr/`
  `MoveMetaPolicy` prefixes (deliberately named under them; `MoveMetaPolicyPinTest` pins it):
  a new phone that lost `dr-rxseen-ctlcap` would send legacy above a watermark the peer holds, and be dropped.
  `onCorruptReinit` clears `dr-rxlock`, which disarms this lock with it.
- **MAX_SKIP / skipped-key impact, verified against `DoubleRatchet` — and what closes each case.** Sealed kinds share
  the ONE `dr/<id>/text` chain but land on the control inbox, which the BACKGROUND sweep drains (60–90 s idle) whatever
  the text inboxes hold, while an open conversation drains text every 1–2 s. Three hazards, none of them acceptable
  as-is (this is NOT the same exposure as the text-then-group drain interleave: that one only arises inside a user-opened conversation poll):
  1. **Control decrypted AHEAD of an undrained text backlog** (the sweep runs in the background): skipping k > 128
     (`MAX_SKIPPED_STORE`) evicts the oldest text keys — those texts are lost; k > 256 (`MAX_SKIP`) refuses the sealed
     blob itself, and its redrives too; and control-only round trips (invite→join→roster, a referral) can drive TWO
     receiving DH steps, whose old-chain flush deletes the skipped keys of undrained 1:1 texts. **Closed by DEFERRAL:**
     `RatchetManager.decryptBatch(deferDamaging = true)` asks the read-only `DoubleRatchet.wouldDamageSkippedKeys(header)`
     before each control-inbox wire and DEFERS it if decrypting would exceed `MAX_SKIP`, push the skipped cache past
     `MAX_SKIPPED_STORE`, or DH-step while skipped keys from a chain older than the current remote one exist. The raw
     wire goes to `dr/<id>/ctl-deferred` (`<stampMs>:<base64>` entries — ratchet ciphertext only; the state that opens it
     is in the same vault; ≤ 32 stored, the newest 16 retried under the guard, older ones and any older than 24 h —
     `CTL_DEFER_MAX_AGE_MS` = the skipped-key / text retention, by which time the texts it protected have expired off
     the relay — processed unconditionally). **Dead keys never park control:** before storing, the text and group
     inboxes are PEEKED (never drained); both positively empty ⇒ the cached keys belong to messages that will never
     arrive (a Tor-dropped send, an expired text) ⇒ decrypt now. The 24 h force age is kept only for a BACKLOG skip
     with unread texts positively waiting; an old-chain flush or an unknown peek is held at most
     `CTL_DEFER_SHORT_AGE_MS` (10 min). **Only sealed-control-sized wires are deferred:** ≤
     `MAX_DEFERRABLE_CTL_WIRE_BYTES` (the 32 KiB padding bucket + overhead — every referral leg, invite, leave, the
     roster of a fully paired 64-member group and the join of a user with several hundred contacts), ≤ 64 KiB stored per contact; anything larger takes the ordinary decrypt-or-reject path,
     so a relay cannot bloat the store or a move bundle with junk (an outsized genuine roster/join ahead of a
     backlog therefore still evicts — known limitation). The control sweep drains a contact whose control inbox peeked
     empty ONLY when a deferral is DUE — a hold expired, or a text drain asked for a retry (it read texts the
     deferral protected) — never merely because one is held, and the "texts waiting" peek answer is cached in RAM
     for 3 min (dropped by any text drain of that contact, scrubbed with the session), so a held deferral adds no
     steady per-sweep request pattern. Known limitation: inside that 3 min a cached "0" can force a decrypt that skips
     past a text which arrived after the peek. **Deliberate trade:** an OLD_CHAIN deferral is held only 10 min even
     when the peek shows unread texts — forcing it then can flush those texts' skipped keys; a day-long delay of a
     passive member's invite/roster/referral was judged worse. Every control drain retries first; a text drain that decrypted
     anything for a contact with deferrals schedules a prompt retry (below). In `ratchetMetaKeysForContact` and, via
     the `dr/` prefix, in a move bundle. A wire that would never decrypt (out-of-range `n` on a new key) is not parked.
  2. **Text decrypted AHEAD of a queued sealed blob**: the blob's key becomes a skipped key and two further reply
     round trips flush it — an ordinary lively chat inside one idle sweep interval. **Closed by the catch-up WAKE:**
     `decryptBatch` reports the skipped-cache size before/after; a TEXT drain that left MORE skipped keys than it
     found, for a peer whose `cr` we hold, marks the contact (RAM, bounded 256, scrubbed with the session); one that
     emptied the cache unmarks it (so the text-then-group drain interleave, consumed within the same conversation poll, wakes
     nothing). A pending mark makes `controlPollIdleWaitShouldEnd` end the platform loop's IDLE wait at the next 1 s
     slice, ONCE per new mark (same IDLE-only rule as the other arms; a FAST wait is never cut), and the ordinary
     background sweep drains the control inbox from the skipped key. Nothing runs in the UI-awaited conversation poll
     and nothing holds the sweep admission; iOS needs no change (its loop already asks the same method each slice).
     Known limitation: if that sweep is itself skipped (another sweep or the connect-time pre-drain in flight), the next
     regular sweep (≤ 90 s) is the fallback.
  3. A forged wire with a "damaging" header can sit in the deferral store until its bound — junk the cap bounds.
  `SealedControlRatchetTest` holds an oracle proving hazard 2 is real on the bare transport, and pins every closure.
- **Fail closed on an unreadable capability marker.** `peerCtlRatchetCapability` is tri-state; a read that THROWS
  fails a sealed send (`false`, before any counter bump) instead of sending legacy above a watermark the peer may
  already hold (where it would be dropped). Every sealed kind has a retry path (roster/leave obligations, the `ref_*`
  offer/accept/relay redrives). Chatty kinds read it as "no" — they are legacy for every peer anyway.
- **A control-armed text lock keeps the text lock's grace.** `maybeArmRecvLock` runs on the control poll too (since the ratchet-sealed announce), and since
  sealed control drives the ratchet, the lock now often arms THERE — which robbed the text channels of the text lock's one-drain
  grace (that grace exists only because a TEXT drain reads the lock at its start). An arm from a control drain now
  first writes `dr-rxlock-grace/<id>` = `m,g` (no grace recorded ⇒ no arm from there); each text channel's next drain
  accepts legacy once and removes its tag. In `ratchetMetaKeysForContact`, cleared by `onCorruptReinit`. Known limitation,
  stated precisely: the grace is ONE DRAIN per text channel, not one blob. In the drain that consumes it the receive
  lock is off for the WHOLE drain, so every legacy blob a sharedSecret + write-cap holder has stacked on that inbox by
  then is accepted (up to `MAX_BLOBS_PER_POLL`), as long as each passes the ordinary epoch / strict-monotonic counter /
  `ch` / `di` checks. On the TEXT (MAIN) inbox that includes legacy CONTROL kinds — referral, roster, invite, leave — which
  is where a pairing without a control inbox legitimately carries them, and the sealed-control watermark (`dr-rxlock-ctlwm`)
  never applies there (it gates the CONTROL inbox only). On the GROUP inbox only group text is accepted. Exactly the same
  window the text lock's own arming drain has always had. Deliberately NOT tightened: a per-drain count cap, or dropping
  legacy control kinds on MAIN when we hold an inbound-ctl row, can both drop genuine mail — a pre-flip legacy backlog is
  exactly what this grace exists to deliver, and our own ctl row does not prove the peer ever learned it. Needs the lock to
  arm AFTER the vault image was taken (new pairing, or `onCorruptReinit`) and a hostile relay or write-cap holder ready at
  that one drain.
- **A vault moved onto an OLDER build (store skew).** The bundle carries both latches, but an older build neither
  seals nor accepts sealed control. Mitigation (no bundle-schema bump, which would block moves during skew): a
  cap-less RATCHET envelope withdraws both latches (`recordPeerCtlAdverts(withdraw = true)`) — but ONLY when it is
  PROVABLY NEWER than the last advert-bearing one: decrypted on the in-order path (never from a cached skipped key —
  a relay can withhold a genuine pre-upgrade blob and serve it alone, and stale pre-upgrade texts legitimately sit
  on the relay for up to 24 h / announces 7 d) AND on a receiving DH step strictly AFTER the newest step at which an
  advert-bearing envelope was decrypted in order. `decryptBatch` reports each decrypted wire's origin
  (`WireOrigin(fromSkippedKey, receivingStep)`, the step being `DoubleRatchet`'s serialized `dhRecvSteps` ordinal);
  the newest advert step is persisted in `dr-rxseen-ctlstep/<id>`. With no recorded step (the advert was only seen in
  legacy envelopes) nothing is provable and nothing is withdrawn; a local `onCorruptReinit` resets the ordinal, which
  clears the step key so detection restarts with the fresh ratchet. The genuine peer's next envelope re-latches.
  Known limitation: if that peer then UPDATES again, its vault still holds the watermark it imported, so until we re-latch its
  `cr` from its next envelope our legacy rosters/referrals above that watermark are dropped there — a short window
  that needs the rare downgrade first. Known limitation: control the older build sent
  before its first new-chain ratchet envelope reached us is dropped if above our watermark — recovered by the roster
  redrive once the pairing reverts, or by updating the app.
- **Five new `_meta` keys, all in `ratchetMetaKeysForContact` and all carried by a move through existing
  `MoveMetaPolicy` prefixes:** `dr-rxseen-ctlcap/<id>` (send gate), `dr-rxlock-ctlwm/<id>` (receive commitment),
  `dr-rxseen-ctlstep/<id>` (downgrade proof), `dr-rxlock-grace/<id>` (text-lock grace after a control-armed lock),
  `dr/<id>/ctl-deferred` (deferred sealed-control wires). Stored deferred wires have the same vault-image exposure as
  cached skipped keys — the ratchet state in the same vault opens them — bounded by their force age (≤ 24 h, ≤ 10 min
  for the short case), 32 entries and 64 KiB per contact.
- **v3 contacts bypass this whole advert machinery** (v3 section below): the sender takes the ratchet branch for a sealed
  kind without consulting `dr-on` or the peer's `cr` (a v3 peer seals control by construction; `dr-rxseen-ctlcap` is
  written "1" at birth anyway), and the receiver uses a watermark of −1 on the control inbox, so EVERY legacy copy of a
  sealed kind from a v3 peer is dropped without advancing. The arming trace and the limitations below are about legacy
  contacts.
- **Known limitations (also in `docs/SECURITY_OVERVIEW.md` §8).** Before `dr-rxlock` arms, or against a peer that never advertised,
  legacy sealed kinds are accepted exactly as before (the `dr-rxlock` bootstrap-window limitation applies verbatim; legacy contacts only). A relay that
  withheld k genuine pre-commit legacy control blobs can substitute ≤ k forgeries in `(baseline, W]`. A vault image also
  holds the current ratchet state, so — as for text — a forger is good until the next DH round trip, not forever. A
  forged legacy CHATTY kind still lands: a fake `act` lights a dot, a fake `screenshot` notice shows, and a forged
  matching `membershipHash` can clear an admin's ack obligation (end-to-end delivery section below) for that member (bounded by the re-roster on the
  member's own next traffic). The forward-jump cap bounds a single forged control blob to ≤ 1 000 000 counters of
  genuine traffic, not to zero, and a control baseline ALREADY pushed near `Long.MAX_VALUE` by a forgery from before this change stays
  stuck until a re-pair (resetting a baseline downward would re-open replay of everything still on the relay).
  A static-key forger who plants `cr` for a peer that has NOT upgraded makes us seal integrity control that peer
  drops — a LOSS/DoS until it upgrades, never an exposure (everything sent that way is ratchet-sealed).
- **Tests.** `SealedControlRatchetTest` (commonTest, 30): capability/commitment exchange by ordinary traffic; honest
  roster / referral accept are ratchet wire and land; `act` stays legacy; every sealed kind forged from a vault image is
  dropped post-commit without burning the counter; a queued genuine pre-commit roster lands; an un-upgraded peer is
  never dropped and never sent sealed control; a legacy-envelope `crw` and a bootstrap-window `crw` never arm; the
  counter cap (incl. `Long.MAX_VALUE`) and the +10 000 move; the catch-up oracle, the one-shot wake and "no mark
  without a skipped key"; a throwing capability read fails the send; deferral ahead of a >128-text backlog; control-
  only round trips never flush undrained text keys; a control-armed lock keeps the text lock's grace; a pairing with no control
  inbox carries sealed control on the text inbox; dead skipped keys (empty inbox peeks) never defer; an oversize
  wire is never deferred; stale and relay-withheld cap-less blobs never withdraw, a cap-less envelope on a NEW chain
  does; the sweep retries a deferral with an empty control inbox; purge + move coupling.

### The Maximum shield: a mandatory, self-reported "I use Maximum" control kind (2026-11-12)

- **Behaviour (owner decisions, final).** A device whose protection level is MAXIMUM tells each 1:1 contact "I use Maximum"
  (mandatory, no toggle — the Maximum tier description says so) and tells them when it stops. A device at MAXIMUM remembers
  which contacts reported it and shows a shield after their name (contact list row + 1:1 conversation title). A device that is
  NOT at Maximum never sends (except the one "off" on leaving), never stores, never shows. The claim is SELF-REPORTED and
  unverified — a shield means "this contact says so", not "this contact is at Maximum".
- **Wire.** `MessageManager.CONTROL_KIND_PLEVEL = "plvl"` (<= `MAX_CONTROL_KIND_CHARS`), a direct (group-less) control message on the
  per-contact control channel, modelled on the screenshot notice: static control envelope (NOT in `isRatchetSealedControlKind` — a
  static-key forger who holds a vault image can plant a fake shield, the same exposure a forged `screenshot` notice has), `X-No-Push`,
  uniform control TTL, after the strict-monotonic counter check, counter advances, blob acked. Body is EXACTLY `{"max":"1"}` or
  `{"max":"0"}` (`MaximumShieldPolicy.parseBody` — equality, not parsing: any other string, extra field, whitespace or null is dropped).
  Listed in `isKnownDirectControlKind` (both receive paths consult it) and dispatched ahead of the generic unknown-kind drop at both
  sites (`applySortedLegacy`, `receiveOverTextRatchet`). On the ratchet CONTROL inbox it is dropped like any unsealable chatty kind.
- **Older builds.** A build that predates the kind classes it as an unknown direct control: `legacyDropReason` returns
  "drop: unknown direct control" (warn log, no throw), the blob is ACKED (a drop is acked), the counter is not adopted, nothing is
  surfaced, nothing is written and no re-pair/404/retry state is touched; the next control blob (any counter above the baseline) is
  accepted normally, and `sequenceGap` — set on the next surfaced control — has no UI consumer. Pinned by
  `DrainCharacterisationTest` ("unknown direct control": acked, counter unmoved), `ScreenshotNoticeTest.unknownDirectKind_isDroppedSilently_atTheTransport`
  and `MaximumShieldTransportTest.anOlderBuild_dropsTheUnknownKindSilently` (same-shaped envelope of a kind this build does not know).
  The ratchet path is irrelevant to old peers: the kind is never ratchet-sealed.
- **Receiver state.** `plvl-peer/<contactId>` = "1" while the contact's claim is stored; a 0 deletes it. Written ONLY while this device
  is at MAXIMUM (`MaximumShield.onAnnouncement` — silent no-op otherwise, "without a trace"); the transport additionally requires the
  contact to exist, so a delete during a poll cannot resurrect the row. Both keys are in `ratchetMetaKeysForContact` (single purge
  list) and in `MoveMetaPolicy.allowedPrefixes`.
- **Sender state / rule.** `plvl-sent/<contactId>` = "1" once an announcement of Maximum was SUCCESSFULLY posted (absent otherwise; a
  successful 0 DELETES it rather than storing "0" — no permanent per-contact "once Maximum" residue). `MaximumShield.reconcile`: at
  MAXIMUM and marker != "1" -> send 1, then set the marker; not at MAXIMUM and marker == "1" -> send 0, then delete the marker.
  Steady state sends and writes NOTHING. It runs from `GroupManager.onControlSweep` (SessionManagers) but is handed to the platform
  background launcher (`groupBackfillLauncher`) so the sweep's drain is never delayed and unlock/connect never waits on it. So the
  cadence is "first sweep after unlock + every 60-90 s" — a tier change or a new pairing is announced on the next sweep, not instantly.
  Bounded: <= 5 attempts per pass, a random 0.8-3 s delay between sends, one pass at a time, a throwing block-list provider skips the
  pass, blocked contacts are skipped, a pass stops if the level changes mid-burst, and a contact deleted mid-send never gets its
  marker re-created. A failed send leaves the marker unset, so it is retried next pass.
- **Convergence for late adopters.** A Maximum device that receives a 1 for a contact it held NO claim for (unknown -> 1 only) stores
  it and clears its own marker, so its own 1 is sent once more. A 1 for an already-stored claim triggers nothing (no write), which is
  what stops two Maximum phones ping-ponging: at most three messages, then silence (`MaximumShieldConvergenceTest`).
- **Leaving Maximum.** `reconcile` deletes every stored peer claim and sends the 0s. The UI reads through `claimedContactIds()` /
  `isClaimed()`, which return nothing unless the level is provably MAXIMUM, so shields vanish the instant the tier changes.
- **"Am I at Maximum".** `VaultSelector.maximumShieldLevel()` over the device-key-AEAD `vlt_lvl` slot — deliberately STRICTER than
  `protectionLevelForEnforcement`, which fails secure to `Present(MAXIMUM)` on an unauthenticated (plantable) value or an
  unrecognized token. For a claim sent to other people that direction is wrong, so only an authenticated, parseable level answers;
  never chosen, unauthenticated, unparseable, damaged and a device-key outage are all AMBIGUOUS and AMBIGUOUS is inert (send nothing,
  store nothing, delete nothing). No destructive path reads it.
- **Privacy.** No identifier, alias or level in any log line (constant strings only). Never shown for groups / unresolved members:
  only resolved 1:1 contacts have a `plvl-peer/` row and the UI ids are filtered to the contact list. The announcement itself tells a
  contact (and a relay observer who can see an append on that inbox) "something changed" — the same visibility any control append has.
- **Tests.** `MaximumShieldTest` (commonTest): wire strictness, level read, receiver, sender, convergence, purge/move coupling, the
  real control-envelope round trip, older-build tolerance.

### Group membership control is durable: 7-day TTL + redrive of refused rosters/leaves (2026-09-08)

- **The gap.** A roster (member removed/added/admin transferred) and a leave were fire-and-forget: `fanOutControl`
  discarded per-target results, the blob carried no `?ttl=` (relay default **24 h**, ceiling 7 d — `docs/RELAY_SPEC.md`),
  it was `noPush` (deliberately — it fans to every member on every epoch change), and nothing ever re-sent it. Because
  the app tears its session down on every background, "did not open the app for a day" is ordinary; and a hostile
  relay could veto a removal deterministically by returning a real 4xx/5xx for ONE append (`postWithTransientRetry`
  treats any real HTTP response as terminal). Either way the un-converged member kept the removed member in its own
  fan-out and kept sending them group plaintext, indefinitely. `removeMember` reported success throughout.
- **The rule.** `KIND_ROSTER` / `KIND_LEAVE` / `KIND_INVITE` now carry `ttlSeconds = 604_800` (`sendGroupControl`
  grew the same `ttlSeconds` affordance `sendDirectControl` already had for referrals). `fanOutControl` returns the
  targets that did NOT get the message — **all of them when there is no transport** — and `broadcastRoster` /
  `leaveGroup` persist one obligation per (group, contact) under `grp_ctl_pend:<groupId>:<contactId>` =
  `<kind>|<epoch>|<hash>|<attempts>|<firstSeenMs>`. `redriveUndeliveredMembershipControl()` rides the control sweep
  (`SessionManagers.onControlSweep`, next to the referral redrives): a roster is re-derived from CURRENT vault state
  (full state, so the latest roster subsumes the missed one; a delivered roster also clears an older miss for that
  target); a leave re-sends the stored hash because the group is already gone locally (its obligation is written AFTER
  `deleteGroup`, so the group-residue purge does not sweep it). Bounds: 12 attempts, 7-day absolute ceiling, 256
  records (oldest evicted); an obligation whose contact is gone, or whose group/admin role is gone (rosters), is
  dropped. The prefix is in both residue classifiers (`isGroupMetaResidueForGroup` / `ForContact`), so contact and
  group deletes purge it on both platforms. `GroupMembershipRedriveTest` covers refused-one-member, Tor-down,
  leave-after-local-delete, the two bounds, and residue classification.
- **What it does NOT change.** `removeMember` still returns true once the LOCAL removal commits (the obligation is
  durable, so the UI is not lying); nothing revokes what a removed member already received; the removed member's own
  device still only stops polling once its final roster lands — which is exactly the copy the redrive now guarantees.
  A 7-day blob on an archiving relay is the same static-envelope exposure the referral path already accepts.

### Delivery is confirmed END TO END, not by the HTTP status; and the `?ttl` is uniform (2026-09-16)

- **The gap.** The section above redrives an append the relay REFUSED. An append the relay ACCEPTS with `201`
  and then discards was recorded as delivered: `fanOutControl` derives one boolean from `HttpResult.isSuccess`
  (`code in 200..299`), the obligation recorder (today `MembershipControlRedrive.record`) DELETED any obligation for those targets, and
  `redriveUndeliveredMembershipControl` therefore had nothing to iterate. A hostile relay could veto one removal —
  permanently, silently, and more cheaply than the 4xx/5xx path the previous section closed — while `removeMember` reported success and
  every un-converged member kept sending the removed member group plaintext. It was also SURGICAL, because `?ttl=604800`
  + `X-No-Push: 1` identified a ROSTER or LEAVE on the wire with no decryption.
- **The rule — two INDEPENDENT mechanisms, either of which converges on its own.** The protocol already carries the
  acknowledgement: every group text and every group control ships the sender's `membershipHash`.
  1. **Ack-gated obligations (ROSTERS).** For a roster, `grp_ctl_pend:<groupId>:<contactId>` is now written on SUCCESS
     too, in state `a` (AWAITING-ACK), and is cleared ONLY by positive evidence — `GroupManager.noteMembershipView`
     seeing a message from that member whose `membershipHash` equals ours. The redrive re-sends an awaiting-ack record
     on a SLOW cadence (`MembershipControlRedrive.CTL_ACK_RESEND_INTERVAL_MS`, 30 min) bounded by
     `MembershipControlRedrive.MAX_CTL_ACK_RESENDS` (4). **A LEAVE is not ack-gated:** `leaveGroup` records ONLY the
     targets the relay refused (or that had no transport), and a redriven leave the relay accepts is closed at once —
     an acknowledgement is impossible once the group is gone locally, so an AWAITING-ACK leave record could only sit in
     `_meta` holding the left group's roster residue. Consequence, accepted: a relay that `2xx`-and-discards a LEAVE is
     not countered (recorded in the maintainer's residuals list). An UNDELIVERED record keeps the previous section's
     every-sweep cadence and its 12-attempt bound. Both keep the 7-day absolute ceiling, measured from the FIRST miss
     (a delivered target inherits the prior record's `firstSeenMs`, so membership churn cannot re-arm the ceiling).
  2. **Hash-mismatch re-roster.** A message whose `membershipHash` is NOT ours is positive evidence that member has not
     converged, whatever the relay claimed about our appends. `GroupManager.rerosterUnconvergedMembers()` (wired into
     the control sweep beside the redrive) re-sends the CURRENT roster to that member ALONE — never a fan-out — at most
     once per `REROSTER_MIN_INTERVAL_MS` (10 min) per member and at most `UnconvergedMembers.MAX_REROSTERS_PER_SWEEP` (4) per sweep. This
     is the half that survives a relay which 2xx-and-discards EVERY copy, because it is driven by the member's own
     inbound traffic. Admin-only: receivers honour a roster only from the admin's channel.
- **Record format + migration.** `<kind>|<epoch>|<hash>|<attempts>|<firstSeenMs>|<state u|a>|<lastSentMs>|<leaverMemberId>`.
  The original five-field record is still READ (state `u`, `lastSentMs = firstSeenMs`, no leaver id) and is migrated on the
  next write; anything else fails toward "no obligation", never toward a send loop. `attempts` counts attempts IN THE
  CURRENT STATE, so `u → a` resets it. `leaverMemberId` exists because a LEAVE obligation outlives the local group row,
  so a redrive cannot re-derive the `"you"` field it needs.
- **Anti-replay is untouched.** Every re-send is an ORDINARY append — a fresh envelope with a new outbound control
  counter — so nothing is ever "held then released" and the strict-monotonic rule is unchanged.
- **One `?ttl` for every control append.** `MessageManager.CONTROL_APPEND_TTL_SECONDS` (7 d) is now passed by
  `GroupManager.membershipControlTtl` (all kinds), `sendInboxAnnounce`, `sendScreenshotNotice` and the referral path
  alike, and it is threaded through the ratchet branch too (the ratchet-sealed announce takes it). The ttl therefore no longer
  classifies the kind. TEXT appends still carry NO ttl, so they are byte-identical to before. Two consequences of the
  longer retention are handled where they land: an activity notice older than `GroupManager.MAX_ACTIVITY_NOTICE_AGE_MS`
  (48 h) is IGNORED, because a group TEXT still expires on the relay's 24 h default and a week-old `act` would light a
  group dot with nothing behind it; a screenshot notice expires on the RECEIVER's clock, so retention cannot resurrect
  one that already aged out.
- **Known limitations, stated plainly.**
  - **A member that never speaks never acks.** Mechanism 1 gives it 4 slow copies and then stops; after that only its
    own traffic (mechanism 2) or the next membership change converges it. There is deliberately no ack control KIND: it
    would be a new relay-visible per-member response to every roster, and a hostile relay could drop it just as easily.
  - **The REMOVED member can never ack** — it is no longer a member, so its `membershipHash` is not compared, and a
    device that correctly applied the final roster goes silent, which is unobservable. Its final copy gets the bounded
    ack-resends plus the 7-day relay retention, and nothing more.
  - **`X-No-Push` remains a cleartext per-kind bit.** It cannot be removed without losing the wake feature. The uniform ttl only
    removes the `?ttl` half of the classifier; the relay still sees which appends are meant to wake a device.
  - **`membershipHash` is sender-controlled.** A malicious member can forge a matching hash to suppress its own
    obligation — it is an honest-drift signal, exactly as the `GroupManager` header already says, and a member that
    wants to stop receiving rosters can simply ignore them.

### A membership fan-out is durable BEFORE its first send (2026-11-21)

- **The gap (seen on the dev relay).** An admin drained a JOIN and fanned the roster to 2 of 4 members before the
  app was closed (whole-session teardown on background). `broadcastRoster` wrote its obligations only AFTER
  `fanOutControl` returned, so the death left none. At the next session the un-ACKed JOIN was re-delivered and hit
  `handleJoin`'s unchanged-tags dedup (the tags were persisted before the fan-out): no roster. And neither heal path
  could see it: a JOIN moves no epoch and no member id, so `membershipHash` is identical before and after the
  joiner's tags — the two members that missed them echoed our hash, which looks converged (no hash-mismatch
  re-roster) and would even have acknowledged an obligation had one existed. They stayed without the joiner's tags
  until an unrelated membership event. The INVITE fan-outs (`createGroup`, `addMember`) and the leaver's own LEAVE
  (`leaveGroup`) had the same shape: obligations written only after the loop, so a death mid-loop left the unreached
  invitees uninvited and the unreached members holding the leaver (`GroupSiblingFanOutDeathTest` reproduced all three).
- **The rule.** Every membership fan-out goes through `GroupManager.fanOutMembership`, which calls
  `MembershipControlRedrive.recordBeforeFanOut` before its first send: each target gets an UNDELIVERED
  `grp_ctl_pend:<groupId>:<contactId>` record of that kind (same key, same 8-field format, invite precedence and
  attempt carry-over exactly as `record`). Each target's record is then settled right after ITS OWN send is accepted
  (`markDelivered`, before the next target's send): a roster becomes AWAITING-ACK as before; an invite / leave — not
  ack-gated, a delivered copy records nothing — is removed (same kind only). The targets that failed keep their record
  (the closing `record(failed)` is also the fallback if the pre-write did not take). The leave records are written after
  the local `deleteGroup` (which would purge them), with `leaverMemberId`. A death mid-loop therefore leaves an
  undelivered record only for the targets that were NOT reached, plus the one whose send was on the wire, and the next
  session's redrive re-sends to exactly those: the CURRENT roster, an invite re-derived from current state
  (`buildInviteForMember`), or the stored leave. The one in-flight target may receive a duplicate, which is harmless on
  the receiver: `handleRoster` re-applies full state; `handleInvite` returns for a group already joined, an
  already-parked invite, or an exactly-declined offer (the re-derived offer is identical while membership is
  unchanged); `handleLeave` returns when the group or the sender's slot is already gone, or the memberId is stale.
  Per-JOIN fan-out is unchanged. (2026-11-22: settling was per fan-out, after the loop, in the first version — a death
  then re-sent to EVERY target, i.e. a second invite and wake-up for invitees who had already answered.)
- **In flight (2026-11-22).** A pre-written record is indistinguishable from "undelivered", and the admin's own
  fan-outs (create / add / remove / transfer / leave) run from the UI, outside the control sweep — so a sweep landing
  mid-fan-out redrove the whole fan-out next to it (two invites and two wake-ups per invitee, two rosters per member)
  and wrote its stale snapshot over the fan-out's bookkeeping. `MembershipControlRedrive.duringFanOut` marks the
  fan-out's records in RAM for its whole duration (pre-write → sends → closing record); `redrive` skips a marked record,
  both when it reads it and again before it writes its own bookkeeping. RAM only by design: a process death clears it,
  and the records are then the next session's to redrive at once. It is the class's only RAM state.
- **A join's tags and its roster debt are one transaction (2026-11-22).** `handleJoin` stored the joiner's tags — the
  dedup key — and only later, inside `broadcastRoster`, wrote the roster records; a teardown between the two (the vault
  closes under a running sweep) reproduced the original gap. Tags, `clearInvite`, the throttle stamp and the roster
  pre-write now sit in one `withTransaction`, under the in-flight mark; `broadcastRoster(preRecorded = true)` then only
  sends. A THROTTLED join (`rosterBroadcastAllowed` false) still stores its tags and records nothing, on purpose: a
  record would make the redrive the fan-out the throttle refuses. Its tags propagate with the next roster.
- **The admin handoff roster (2026-11-22).** `transferAdmin` persists this device out of the admin role and then fans
  the roster that moves the authority; members that have not applied it accept rosters from the EX-admin's channel
  only. `redrive` used to drop every roster record of a non-admin, so a handoff copy that failed or was cut off by a
  death was never re-sent — a permanent split. It now redrives a non-admin's roster record while `ob.epoch` equals the
  group's current epoch: a non-admin can hold such a record only from its own handoff, and with the epoch unchanged
  the re-derived body is that same roster. Once the successor has moved the epoch the record is dropped as before.
- **Acknowledgement.** `acknowledge` no longer deletes an UNDELIVERED **roster** record — a matching hash proves nothing
  about a roster that never left (a JOIN's roster changes neither epoch nor ids) — so it is kept until a send to that
  member is accepted (then AWAITING-ACK, which the hash clears). An undelivered INVITE is still cleared by a matching
  hash: that contact can only hold the group's member set via the invite (a roster for an un-invited group is dropped),
  so the hash does prove the invite arrived. A LEAVE record is never reached (`noteMembershipView` needs the group,
  which is gone; a re-join purges the group's records). An unreadable record is still deleted. Known cost: for a roster
  that DID change the epoch or the member set, a matching hash is real proof, but the record cannot tell the two cases
  apart (no field for it), so a copy whose POST reported failure yet landed costs one more roster before it is cleared.
- **Safety.** No new key (the prefix is already in both residue classifiers), no wire change, no new log identifier.
  `recordBeforeFanOut` / `markDelivered` never throw: a failed write costs this guarantee, never the fan-out. Bounds
  are the existing 12 attempts / 7 days / 256 records (invites keep their growing spacing). A duplicate JOIN with
  unchanged tags still sends nothing when nothing is owed. `_meta` cost per fan-out to N targets: N reads + N writes
  and one key scan before the sends, then one read + one write (or delete) per accepted target; the closing record
  touches only the failed targets.
- **Not covered.** A death in the instant between `leaveGroup`'s local `deleteGroup` and its pre-send record (no send
  has happened yet; covering it needs a record that survives the group purge, i.e. a new key outside
  `isGroupMetaResidueForGroup`, deliberately not added). A death in `addMember` on the invite also skips the roster
  that follows it: the existing members then learn of the newcomer from the roster the newcomer's JOIN triggers after
  the re-sent invite, or from the hash-mismatch re-roster (the epoch moved, so their traffic now mismatches). A handoff
  roster once the successor has moved the epoch, or once the ex-admin has LEFT (handoff-then-leave: `deleteGroup` purges
  the group's records, so a handoff copy that had not landed by then is gone). The post-handoff self-join
  (`sendSelfJoinToNewAdmin`) and `acceptInvite`'s JOIN remain fire-and-forget (as before). A throttled join's tags
  (above). An AWAITING-ACK roster after a JOIN keeps the hash blind spot against a relay that 2xx-and-discards it.
- **Tests.** `GroupRosterFanOutDeathTest`, `GroupSiblingFanOutDeathTest` and `GroupFanOutReviewFollowUpTest` (commonTest,
  in `GroupConvergenceTest.kt`).

### A group invite that did not leave is re-sent (2026-11-18)

- **The gap.** `createGroup` and `addMember` ignored the targets `fanOutControl` reported as not reached. A member
  whose invite was dropped (a Tor drop at that moment, a relay refusal, no transport at all) never got it, never
  joined, and nothing showed it. In `addMember` the roster that follows the invite did record an obligation for the
  newcomer, but a roster for a group the newcomer was never invited to is dropped on arrival, so the redrive could
  not help.
- **The rule.** An undelivered invite becomes a `grp_ctl_pend:<groupId>:<contactId>` obligation of kind `invite`
  in the existing redrive (`MembershipControlRedrive`), state UNDELIVERED only — a delivered invite records nothing,
  exactly like a leave. The redrive re-derives the body from CURRENT state (`GroupManager.buildInviteForMember`: the
  group's current epoch and member set, the member's own memberId, the same field layout as the original invite) and
  sends it with push on, as the original did. It is dropped when the member is gone, has joined (an admin stores a
  member's tags from its join), the group is gone, or we are no longer the admin; it is closed when the relay takes
  it. Bounds: 12 attempts, the 7-day ceiling (the hard bound), the 256-record cap — but unlike a roster the attempts
  are SPACED (`inviteRetryIntervalMs`, measured from the entry's stored `lastSentMs`, no format change): the first
  re-send at the next sweep, then at least 1, 2, 4 … minutes after the previous attempt, capped at 6 h, so the 12
  attempts span about 20 h. The redrive rides the control sweep, which runs every ~2.5 s in the fast cadence, so a
  flat once-per-sweep count spent the whole budget in ~30 s of transport outage — the very drop at invitation time
  this redrive is for. Rosters and leaves keep their every-sweep cadence: a roster also has the ack-gated resends and
  the hash-mismatch re-roster behind it and its fast redrive is part of convergence speed, and changing the leave's
  pinned bound was not needed for this fix (the same burn exists there and is a candidate for the same spacing). An
  invite obligation outranks a roster for the same member (`record` does not replace it); `handleJoin` clears it
  before the join's roster records its own, `removeMember` deletes it at once (a remove followed by a re-add whose
  invite IS delivered must not leave the old entry re-sending an invitation for the new slot), and an `addMember`
  whose invite was delivered clears any older one (`clearInvite`). Same key, so both residue classifiers already
  purge it on a contact or group delete.
- **Combined with the send-404 evidence (next section).** A transport failure retries within those bounds; an invite to
  an inbox the relay keeps answering 404 for ends on the GONE verdict without spending them.
- **Compatibility.** An older build decodes an `invite` record as "no obligation" and deletes it — a downgrade loses a
  pending re-send, nothing else.
- **Known limitations.** Not ack-gated: a relay that answers 2xx and discards the invite is not countered (the same
  accepted residual as a leave). A re-send after later membership changes is a different offer from the original
  (newer epoch/members), so if the original did land and the invitee declined it, the re-send can prompt once more;
  this needs a POST that landed while the client saw a transport failure. The member's JOIN (`acceptInvite`) and the
  post-handoff self-join are still fire-and-forget — a lost join leaves that member unresolved until the next roster.
- **Tests.** `GroupInviteRedriveTest` (commonTest).

### A 404 on a send ends the automatic re-drive of that item (2026-11-18)

- **The gap.** A relay 404 on an append was reported to one caller (the group-text fallback) and was otherwise a
  plain `false`, which cannot tell "the peer deleted us" from "Tor dropped". Every queued item that re-drives on
  failure therefore kept POSTing to a missing inbox for the life of its record. Seen on the dev relay: an introducer
  re-POSTed an introduction offer to a contact who had deleted it (12 `NOT_FOUND`s in one run — one session's
  `MAX_OFFER_SEND_ATTEMPTS` budget); the budget resets per session and each attempt refreshed the session's idle TTL,
  so the offer was retried for up to the 28-day ceiling and the `ref_s` record never ended.
- **The evidence (`PeerInboxGone.kt`).** Fed by the two POST sites (`sendEnvelopeSerialized`,
  `sendOverTextRatchet`), stored per contact in `_meta` as `snd-nf/<contactId>` =
  `v1;<inboxTag>,<count>,<lastCountedMs>[;…]` (≤ 3 entries, one per destination inbox; the tag is a short
  domain-separated hash of the inbox id). Rules:
  1. A 404 counts only if the relay PROVED it holds our state within the last 15 min: an authenticated 2xx on one
     of our existing inboxes (a drain, a control peek, a batch-peek count) or an accepted append (RAM-only, per
     transport). A mint does not count — an emptied relay answers mints too. A relay that restarted with an empty or
     unreadable shell snapshot 404s our own inboxes as well, so it never produces evidence.
  2. Three counted 404s, each at least one hour after the previous counted one (≥ 2 h of continuous 404s from a relay
     that is otherwise answering for us). A burst inside the hour counts once. A correct write capability is never
     locked out (RELAY_SPEC "Lockout"), so a lockout cannot produce these 404s.
  3. Bound to the inbox id: a re-announced inbox starts clean; ANY 2xx on that inbox deletes its entry.
  4. Evidence older than 7 days (since its last counted 404) is ignored, so a wrong verdict re-probes weekly.
  5. A transport failure, any other status, a malformed row, a read error or a backward clock step changes nothing /
     answers SEND.
  Verdict (`MessageManager.peerInboxVerdict` / `controlInboxVerdict`): SEND; HOLD (a counted 404 less than an hour
  ago — skip this automatic attempt without spending its budget or refreshing its record); GONE.
- **What a verdict may do — and may not.** It ends an automatic retry. It never deletes a contact, a row, ratchet
  state or key material, never latches `dr-lost`, never badges, never touches a user-initiated send (a typed message,
  a Retry tap). The row is in `ratchetMetaKeysForContact` (dies with the contact; a send to a contact deleted
  mid-flight writes nothing) and travels with a device move (`MoveMetaPolicy`, prefix `snd-nf/`). Log lines are
  counts only.
- **Per re-drive.**

  | queued item | on GONE | on HOLD |
  |---|---|---|
  | introducer's undelivered offer (`ref_s`) | the introduction ENDS: `ref_s` and its `ref_r` records dropped — the same terminal state as an expired introduction (no screen shows an introducer-side "introducing" state) | skipped |
  | introducer's queued relayed accept (`ref_r`) | the introduction ends (as above) | skipped |
  | introducee's unsent accept (`ref_p` st=0) | not re-sent; the record (its keypair and minted inboxes) is KEPT and not refreshed, so the idle TTL reclaims it | skipped |
  | membership obligations (`grp_ctl_pend`: roster, leave, invite) | obligation dropped | skipped, attempts untouched |
  | v3 channel-lost notice (`chlost`) | not sent; stays owed | not sent |
  | Maximum level notice (`plvl`) | contact skipped without spending a pass attempt; marker left unset | same |

- **Already bounded, unchanged.** 1:1 text (the attempts inside one send call only; see the next bullet); group text
  (one send + the one text-inbox fallback, then the user-visible undelivered mark); `act` and screenshot notices
  (one POST, no retry); the pairing-time inbox announce (3 attempts) and the group-inbox backfill announce
  (`grp-ann/`, 4 attempts ≥ 24 h apart); the hash-mismatch re-roster (driven by the member's own traffic, 10 min per
  member).
- **Known limitations.** A peer that deleted us costs up to three hourly 404s per destination inbox before the verdict,
  plus one re-probe a week for the skip-type items (`chlost`, `plvl`, `ref_p`) while their records live. A user who
  starts a new introduction to such a contact sends its two offers once; the next sweep ends it. A relay that keeps
  answering our own inboxes while answering 404 for one peer inbox for two hours is believed — that is the
  definition of "gone" the relay gives us.
- **Failed 1:1 texts are not re-sent automatically (removed 2026-12-09, owner decision).** A text whose send failed
  (transport or otherwise) is a failed bubble with the manual Retry, nothing more: no ledger, no transport-back
  re-drive. The old RAM ledger kept the plaintext after the user had left the conversation, which contradicts "leave
  the chat and the messages are gone". What remains is the SEND-SESSION epoch (`SendSession`, `sessionEpoch` /
  `beginSession()` / `endSession()`): every send, 1:1 and group, captures it when it starts and checks it before each
  attempt and before it writes back, and every lock / wipe seam ends the session, so a send still in flight when the
  vault locks does nothing afterwards. The SHARED in-call retries are bound as well (2026-12-16, K-03 of the
  re-review of 2.0.15; before it only the platform callers checked). A `MessageManager` is bound to the session it
  was BUILT in (both platforms build it after `beginSession()`), so `postWithTransientRetry` starts no attempt, the
  first included, once `sessionEnded()`, also when the vault has been opened again since. The managers of
  `createSessionManagers` get no transport from the gated provider once their session has ended, the older-group
  fan-out (`GroupManager.sendGroupMessage`) sends no further copy or activity notice, and
  `GroupV2Manager.retrying(ep)` starts no relay-group post after `scrubInMemory()` moved the fence. The attempt
  already on the wire cannot be recalled. On Android every job a tap starts (`RunViewModel.launchInSession`) is
  bound the same way: not started, and nothing reported to the screen, once its session has ended; the iOS
  control sweep reads only its own session's manager (`AppState.sessionGroupManager`). A DRAIN whose session ended
  while its GET was out opens nothing (`finishDrainCoreHoldingSecret`, 2026-12-16): no decrypt, no write, no ack, so
  the relay hands the blobs back after the lease. A closed iOS vault answers "no rows" instead of throwing, so
  before this an older-envelope drain in flight at the lock still decrypted.
  Message text as BYTES goes only through `PlaintextBuffers.kt` (`withPaddedText`, `openPaddedText`), which zeroes
  the encoded and the padded array after their one use, also on errors (K-06); a ratchet drain that cannot save its
  advance zeroes what it opened. Strings (composer, bubbles, envelope JSON), the UI toolkits' text caches, the
  keyboard, the clipboard and the crypto libraries' inner buffers cannot be overwritten by the app. Copy / Cut of a
  draft asks first on both platforms (`DraftCopyWarning.kt`, iOS `ComposerTextField` + `draftCopyWarning`, owner order
  2026-12-16): nothing reaches the clipboard before Continue, and it is then flagged sensitive (Android) / local-only
  (iOS) with NO timed clear, because the clear's alarm carries a hash and a short message can be guessed from its hash.
  Other ways out of the field (the keyboard itself, the system menu's entries for other apps) are not covered. Deleting an
  undelivered bubble cancels its send (Android). A send with no
  transport fails at once on both platforms: Android when there is no manager (`mm == null`), iOS when the path
  monitor's current path is unsatisfied (`AppState.phoneKnownOffline`, read before each attempt of
  `runDirectSendLoop`; unknown is not offline). Without it an iPhone waited out every attempt, about six minutes,
  with Send locked meanwhile.
- **A send cut short by leaving the app is announced once (`InterruptedSend`, owner order 2026-12-10).** Because nothing
  re-sends and no text is kept, a send that was still running when the user left is lost, and the user is told. The
  mark is two vault `_meta` singletons that hold NO content and NO identifier (no contact id, group id, text or
  time): `send_in_flight_v1`, a decimal count of sends in flight, and `send_interrupted_v1`, the flag "1" meaning the
  modal is owed. A 1:1 or group send `begin`s before its first attempt and `end`s only when its outcome is known
  while its own session is still the current one (delivered, or failed with the bubble marked failed); a cancelled
  send (lock / wipe), a moved epoch or a send of an ended session never ends it, so the count survives. At the
  next unlock `settleAtUnlock` (Android `RunViewModel.onVaultOpened`, iOS `IosAppController.adoptOpenedVault`,
  right after `SendSession.beginSession()` and before any manager exists) turns a count above zero into the flag
  (flag written FIRST, then the count reset, so a crash in between shows the modal rather than losing it). The
  contact list shows a non-dismissable modal ("Important!" / "You left the app before a message was sent. Note how
  the message bubble goes from transparent to opaque once the message has gone out.", one OK button,
  ids `send_interrupted_alert` / `send_interrupted_ok`) while the flag is set, and the button deletes it. Neither key
  travels in a device move (no allowed prefix matches; pinned in `MoveMetaPolicyPinTest`) and neither is per-contact
  residue. The user's OWN cancel is a known outcome and clears the mark: on Android deleting a bubble whose send is still
  running (`cancelUndeliveredSend` takes the mark the cancelled job still owes, exactly once; the lock's
  `cancelInFlightSends` does not), on iOS a cancelled send Task (only blocking the contact from the conversation
  cancels one; a lock or a wipe ends the session instead, and `endSendMark` stays behind the session check). Tests: `InterruptedSendTest`,
  `InterruptedSendWiringSourceTest`.
- **Tests.** `PeerInboxGoneTest.kt` (commonTest: policy, referral re-drives, brick-safety — an emptied relay, a
  transport failure, a recovered inbox — and the sibling loops), `GroupInviteRedriveTest`.

### The control-poll fast cadence is armed only by traffic that can converge something (2026-09-16)

`lastControlActivityAtMs` used to be re-armed by `controlPollDelayMs(convergingNow)`, and both platforms pass
`received || hasUnresolvedMembers()` where `received` is true for ANY drained blob — including a control kind that was
dropped as unknown. One paired contact posting one blob a minute therefore held the device in 2.5–5 s sweeps for the
whole foreground session AND kept `isControlConverging()` true, which disables the peek-before-drain for EVERY contact
and turns every sweep into an unconditional drain (multiplying the chance of permanently destroying a third
party's invite/roster/offer on a cold circuit). Three changes, all in `commonMain` so both platforms move together and
neither platform file had to change:

- `controlPollDelayMs(convergingNow)` no longer arms anything. It still returns FAST for that one cycle, which is all
  the window-bounded `hasUnresolvedMembers()` ever needed.
- The persistent window is armed by exactly two things: a successful control SEND (`sendEnvelopeSerialized`, always
  counted as PROGRESS — the bound exists to stop a remote pin, not to throttle work this device started) and
  `GroupManager.ingest` seeing a MEMBERSHIP kind (`roster`/`leave`/`invite`/`join`) from a contact that is a member of
  at least one group this device knows. Direct referral kinds deliberately do not arm it (their handshake is durable,
  redriven on this same sweep, and preceded by a send on one side).
- `CONTROL_FAST_EPISODE_MAX_MS` (10 min, the sibling of `UNRESOLVED_MEMBER_FAST_WINDOW_MS`) is an ABSOLUTE
  ceiling on one fast episode, *regardless of re-arms* — "bounded by a window any arm re-opens" is not a bound. Only a
  genuinely quiet gap (no arm for `CONTROL_CONVERGENCE_WINDOW_MS`) or an arm carrying PROGRESS restarts the episode.
  PROGRESS is decided by a cheap before/after fingerprint of the group row (epoch, admin, member count, resolved-member
  count), so every hop of a real join→roster→resolve chain re-anchors it and only traffic that converges nothing runs
  the clock out. A backward clock step fails toward FAST (the pre-fix behaviour).
- **Fourth arming condition (2026-10-01, deliberate privacy trade-off): a group conversation on screen.**
  `GroupManager.setGroupConversationForeground` (RAM-only, keyed per screen, cleared by `scrubInMemory`) is OR-ed into
  the per-cycle `convergingNow` at both platform loops and passed as `fastWantedNow` to `controlPollIdleWaitShouldEnd`,
  so an idle sleep ends within one 1 s slice of the screen opening — it never arms the persistent window, so
  `isControlConverging()` and the peek-before-drain are untouched, and it ends with the screen (the text channel
  already polls every 1–2 s there). Measured motivation: a passive member saw a kick/handoff only on its next idle
  sweep (device-suite `waitForAdminAffordance` 210 s, `waitForGroupInfoMemberCount` 81 s).

### The steady-state control sweep: 60–90 s, and a bounded-parallel PEEK phase (2026-09-16)

Measured on a real device via a debug-mode upload: `RELAY control poll done: 6-20 contacts in 13.9 / 15.6 / 15.3 /
15.5 s` on a ~34 s cadence — ≈45 % of the foreground session spent inside a sweep — against `1-5 contacts in 0.7 s`
on a phone with fewer contacts. `GroupManager.drainControlInboxes` peeked each contact's control inbox SERIALLY over
Tor (~0.9 s each) with a 100–400 ms jitter sleep between contacts.

- **IDLE cadence 25–45 s → 60–90 s** (`MessageManager.CONTROL_POLL_IDLE_BASE_MS` / `_JITTER_MS`, so both platforms
  move together; each platform's no-transport fallback literal moved with them). The control channel's common case is
  an empty inbox and its payloads tolerate latency — every control append carries `CONTROL_APPEND_TTL_SECONDS` (7 d)
  and membership control is redriven on this same sweep. **The FAST window is untouched**, so a join→roster→resolve
  chain still settles in seconds.
- **Back to the contact list wakes the idle wait (2026-12-06).** Leaving a conversation (1:1 or group: Android's
  conversation `onBack` in `MainActivity`, which the header arrow and system back both reach; iOS's `navPath` going
  empty in `ContentView`, i.e. back button, swipe-back or `dismiss()`) calls `UnreadSweepWake.backToList()`;
  `controlPollIdleWaitShouldEnd` then ends the IDLE wait within one 1 s slice and the ordinary cycle runs — no second
  sweep path, no new wire call: the same per-inbox peeks over every non-blocked contact in CSPRNG order with the usual
  jitter, published through `ContactUnreadSweep.applyTo` (carry rule and read-stamp guard unchanged), so the relay
  learns nothing about which conversation was left. Coalesced to ONE pending Boolean (cleared when
  `contactUnreadSweep` starts; a request made while a sweep runs is served by the next one, because the running one
  may have peeked before the read); floored at `MIN_GAP_AFTER_SWEEP_MS` = 10 s after the previous sweep ENDED, so
  repeated in-and-out cannot run sweeps back to back; only an IDLE wait is cut. Armed by the session's first sweep and
  disarmed by `endProcessReceiveSession` (lock, wipe), so it does nothing during or after teardown; with no transport
  Android has no `MessageManager` to ask and iOS's wait does not consult one; a move freeze cancels the loop and gates
  every peek. The batch `POST /peek` was not used: it exists for the one-shot connect prime, and the steady sweep's
  per-inbox shape is what the relay already sees every 60–90 s. Debug line: `sweep: early (back to list)`, nothing
  else. Tests: `UnreadSweepWakeTest`, `UnreadSweepWakeSourceTest`.
- **Only the PEEK fans out** (`CONTROL_PEEK_CONCURRENCY` = 3, `CONTROL_PEEK_JITTER_MS` = 400). The DRAIN stays strictly
  sequential: `pollControlMessages` reads rows, persists anti-replay counters, applies inbox announces and steps the
  ratchet, and `DatabaseManager`/`IosVaultDatabase` thread-safety under genuinely concurrent access is unproven on both
  platforms. The peek phase is where essentially all of the latency lives, because the common case is an empty inbox.
- **Snapshot-then-fan-out, the same rule the unread prime follows.** `MessageManager.inboundControlPeekTargets` does
  every vault touch of the phase — contact row, the read-cap `maybeReconcileReadCap`, the inbound-ctl row, the cap/inbox-id
  shape checks — on ONE thread before any worker exists; the workers run `peekControlRef`, which is pure HTTP plus the
  two RAM-only side effects the control peek owns (`noteRelayHealthy`, the `hasCompletedRelayRoundTrip` latch) and
  still records NO 404 of its own.
- **Gated to steady state.** Concurrency is 1 while CONVERGING (the peek is skipped entirely then), with fewer than two
  contacts, and until `hasCompletedRelayRoundTrip()` — and the connect-time pre-drain
  (`drainGroupMemberControlsForPrime`) passes `allowConcurrency = false` unconditionally, because that pass shares a
  COLD circuit with the health probe and the 2026-09-11 connect-UX work depends on it staying sequential.
- **Unchanged:** the secure shuffle, the one-`converging`-decision-per-sweep rule, "UNKNOWN (null) DRAINS" (a contact
  simply missing from the answered map drains), the 404 bookkeeping inside `pollControlMessages`, exactly ONE
  `control poll done: N contacts in S s` panel line per pass, and the blocked-contact filter. The
  inter-request jitter is preserved on both paths: in the fan-out each peek starts at a CSPRNG offset, and on the
  serial path only a contact that actually makes a DRAIN request pays the 100–400 ms sleep.
- A relay-side BATCH peek was considered and rejected here without a privacy review. **That decision was reversed for
  the CONNECT-TIME prime only (2026-09-20) — see the next section.** The STEADY-STATE control sweep is
  untouched: it still peeks one inbox per request, three at a time.

### The connect-time prime is ONE round trip: `POST /peek` (2026-09-20)

The connect-time unread prime used to cost one sequential control round trip per group member
(`GroupManager.drainGroupMemberControlsForPrime`) plus a 3-wide `GET /inbox/{id}/peek` fan-out over every contact — all
on the coldest circuit of the session, all inside the wait the user actually sees (the contact list is hidden until the
prime settles; see the `ConnectReveal` paragraph above). `MessageManager.peekInboxesBatch` asks for every one of those
depths in a single request. It supersedes an earlier proposal to make only the pre-drain concurrent.

- **The route.** `POST {relay}/peek`, `Content-Type: application/json`, body `{"v":1,"items":[{"id":…,"rc":…},…]}`,
  at most `BATCH_PEEK_MAX_ITEMS` (64) per body — more inboxes are CHUNKED, never truncated. Answer:
  `{"v":1,"results":[{"id":…,"pending":<int>} | {"id":…,"status":<int>},…]}`. The read cap rides the BODY here (there
  is one cap per item, so there is no `X-Read-Capability` header to put it in); it is still the inbox OWNER capability,
  and the same `isValidInboxId` / `capValidForHeader` gate runs before either value enters the JSON. `"v"` is the JSON
  NUMBER 1 (the relay 400s a string) and the `Content-Type` must be exactly `application/json` (the relay 400s a wrong
  one; an absent one it accepts).
- **Size, stated rather than padded.** The body is **not padded**, on either side: padding is applied to the plaintext
  inside a CIPHERTEXT envelope (`padMessage`), and the one length-bearing fact here — how many inboxes this device
  holds — is precisely what the request tells the relay outright, so padding would buy nothing from the party that
  reads it. Each item is a fixed 92 B (`{"id":"<32>","rc":"<43>"}`) plus one separator, so a full 64-item body is
  ≈ 5.9 KiB, comfortably under the relay's 16 KiB ceiling (it answers **413** above that, or above 64 items). Relay
  responses are not length-padded either.
- **Never batch a cap you would not single-peek.** A wrong read cap inside a batch feeds the SAME per-inbox
  read-strike lockout on the relay as a wrong cap on `GET /inbox/{id}/peek`. Every ref comes from the caller's
  ordinary snapshots (`inboundTextPeekTargets` / `inboundControlPeekTargets`, the latter running the read-cap
  reconcile first), i.e. exactly the caps the single peeks use — no speculative capability is ever batched.
- **What this hands the relay, stated plainly.** The whole set of a device's inbox ids in ONE request, instead of the
  same ids spread over N requests on one rendezvous circuit within a few seconds. The relay already saw that
  correlation; what it loses is the per-request uniformity of the wire shape at connect time. Accepted as a trade-off for
  the connect-time pass only, which is why the steady-state sweep keeps its one-inbox-per-request shape.
- **Three outcomes, and NONE of them may ever read as "empty".** `Counts` (the relay answered — a per-item `status`
  maps to **null = UNKNOWN**, exactly what a null from `peekInboxRef`/`peekControlPending` has always meant),
  `Unsupported` (400/404/405/415/501 — stop asking this relay) and `Failed` (transport error, timeout, any other
  non-2xx including 429 and 413, unreadable body, or a move-frozen device). `Unsupported` and `Failed` both fall back
  to the pre-batch path **unchanged**; an inbox absent from a `Counts` map is identical to a null.
- **Results are matched BY INDEX** — the relay answers one result per item in request order — with the echoed `id` as
  a CROSS-CHECK: a result whose echo is not this position's id is UNKNOWN, never a count attributed to the wrong
  inbox. A results array LONGER than the request fails the whole batch closed; a SHORTER one leaves its tail absent
  (= unknown).
- **The old-relay cost is ONE round trip per TRANSPORT.** `Unsupported` latches `batchPeekUnsupported`, an instance
  field on `MessageManager` — and a `MessageManager` is rebuilt whenever the transport is (Tor self-heal, new SOCKS
  port, new session), which is exactly when a relay could have been upgraded under us. 404/405 is the OLD-relay
  signal; 400 is a current relay refusing OUR body (malformed JSON / `v` not the number 1 / empty items / wrong
  `Content-Type`) — a client defect that re-sending cannot fix, so latching is the fail-safe direction there too.
  429 (rate-limited) and 413 (over-size) deliberately do NOT latch.
- **Side effects are exactly the two single peeks', and no more.** A control ref carries its contactId
  (`PeekRef.controlContactId`) and gets `noteRelayHealthy` on a positive answer, the way `peekControlRef` does; a TEXT
  ref carries none and gets none, which is `peekInboxRef`'s documented safety property. Any 2xx latches
  `hasCompletedRelayRoundTrip` (a `/peek` that answered IS a completed `.onion` round trip). No 404 bookkeeping, no
  vault read and **no vault write** — every id/cap comes from the caller's snapshot.
- **CONTROL-BEFORE-TEXT is a MECHANISM now, not a correctness dependency (superseded 2026-09-24, see the group-inbox
  section below).** Before the third (GROUP) inbox pair, a group text rode the sender's 1:1 TEXT inbox and `/peek`
  returned only a count, so "this is a group text" was knowable only from the `KIND_ACTIVITY` notice on that member's
  CONTROL inbox — an ordering race across independent Tor round-trips (the 2026-09-05 and 2026-09-24 production
  sightings). `primeUnreadCountsBatched` still drains a positive control inbox before it emits a count, and it still
  batches the GROUP inbox depth alongside the TEXT and CONTROL depths in the SAME `POST /peek` — draining/attributing
  it is what still benefits from the pre-drain landing first (precise per-group attribution on the very first frame).
  But the CONTACT dot no longer needs any of this to be correct: it is `peek(inbound[c])` alone, so a slow or lost
  notice degrades only the GROUP row's precision (a presence bump — see below), never the contact row. A control inbox
  the batch reported as a positive 0 is not drained at all; an unknown one drains, via the `peeked != null` branch the
  parallel-peek change already built. While `isControlConverging()` the control refs are left out of the batch entirely and every
  member's control inbox drains unconditionally, which is the pre-existing rule.
- **The panel line reuses `PRIME_PASS`** (`RELAY unread prime batch: N inboxes in X.X s`, counts and seconds only).
  Deliberately NOT a new `ConnectionLog.Code`: the relay allowlists that enum, and a code shipped before the relay
  deploy makes it reject the WHOLE connect report. The fixed phrase is what tells the rung apart, which is the same rule
  the two `NEWNYM` rungs follow.
- **The relay stays UNTRUSTED.** Nothing destructive rides on the answer: a relay lying `pending:0` costs one delayed
  unread dot or one control drain deferred to the next sweep — exactly what it already buys by simply not returning the
  blobs. `BatchPeekPrimeTest` pins the request count, the request BODY (the exact item set), the fallbacks, the
  unknown≠empty rule, the drain-before-emit ordering and the 64-item chunking.

### A THIRD inbox pair carries GROUP texts; the contact dot is correct BY CONSTRUCTION (2026-09-24)

(Old-style groups. A relay group's texts never use this pair: they arrive on that group's own delivery inbox.)

**The product invariant, restated as the acceptance criterion: a group message must NEVER put the unread bubble on the
contact name.** Before this change that was enforced by subtraction (§ above, "CONTROL-BEFORE-TEXT") — a race across
two independent Tor round-trips. The structural fix gives every pairing a THIRD inbox pair, minted and announced
exactly the way the v7 control pair was, so GROUP texts and 1:1 texts land on DIFFERENT relay inboxes and the contact
dot never has to know anything about groups at all. This section is the load-bearing subset for anyone reviewing
vault/relay code.

- **Wire.** `MessageManager.DIR_OUTBOUND_GRP = "outbound-grp"` / `DIR_INBOUND_GRP = "inbound-grp"`, channel tag
  `CHANNEL_TAG_GRP = "g"`. The internal `Chan` enum (`MAIN`/`CTL`/`GRP`, each carrying its own outbound direction,
  inbound direction and `ch` tag) is the single value every one of `sendEnvelopeSerialized`'s four coupled decisions
  (outbound row, counter field, `ch` tag, receive-side `expectedChannel`) now reads — replacing the old two-valued
  `control: Boolean` axis, which was exactly the shape that could desync a `ch`/counter pair. **No version number rides
  the wire**: the capability signal is the PRESENCE of the `outbound-grp` row (`sendGroupTextRouted`) — a peer that
  never announced a group inbox is, by construction, sent group texts on the TEXT inbox, which is today's pre-change
  behaviour, unchanged. `"di"` (destination-inbox id) is unchanged and still binds the append to the specific inbox it
  landed on.
- **The announce is the existing `CONTROL_KIND_INBOX` announce path, extended — not a new kind.** `sendInboxAnnounce`'s body
  gains an OPTIONAL `{"gib":…,"gwc":…}` pair (`gib` = our inbound-grp id, `gwc` = the write cap the peer uses on it),
  appended after `cib`/`cwc` and before `rv`. Reusing `inbox` inherits the ratchet-sealed announce's post-compromise property for free: the
  receiver's `receiveOverTextRatchet(controlChannel = true)` still applies ONLY `inbox` announces, so a new kind would have
  required widening the exact allowlist that closes the forged-announce redirect. **`applyInboxAnnounce` relaxes `ib`/
  `wc` to OPTIONAL, requiring only "at least one complete pair"** — mandatory, not cosmetic, because our own inbound
  WRITE cap is never persisted (see the read-capability section), so a later group-only announce (the backfill, or a group-inbox 404 re-mint)
  physically cannot re-state `wc` for the text inbox; it CAN state `gwc`, straight out of the mint it just performed.
  The `InboxClaim` batch gains `InboxClaim(gib, contactId, DIR_OUTBOUND_GRP)`, so `gib == ib` / `gib == cib` / a
  third-party `gib` is rejected as ONE batch with nothing written, exactly like `cib` today.
- **QR/paste carries it too, with its OWN field names.** `PairingPayload` gains `"gib"`/`"gwcap"` (note: `wcap`-suffixed
  here, matching `wcap`/`cwcap`, vs. the announce body's `gwc` — the same split the control pair already has between
  its QR and announce field names). Both-or-neither, `gib != inbox && gib != cib`. `ReferralManager.acceptBody` gains
  `gib`/`gwc` from the mint, OPTIONAL on the finalize side, with the pairwise-distinctness check extended to all three
  ids. An old build ignores the unknown keys; a new build reading an old code gets `grpInboxId = null` ⇒ the fallback
  above.
- **Minting: eager pair at every pairing + a throttled backfill for existing pairings.** `mintInboxPair` mints a THIRD
  inbox sequentially (same mint-abort deadline check, same all-or-nothing abandonment if it fails). Every pairing that
  predates this change has no group row, so `maybeBackfillGroupInbox(contactId)` runs on the CONTROL SWEEP — never at
  connect time — gated on: not move-frozen (`mintInbox` is deliberately NOT freeze-gated elsewhere, so this check is
  this feature's own), sharing ≥1 group with the contact (or holding a parked invite from them), and
  `hasCompletedRelayRoundTrip()`. Throttled by `grp-ann/<contactId>` (`"<attempts>|<lastMs>"`, ≥24 h apart, 4 attempts
  then permanently parked until a new membership event re-arms it — the unresolved-member fast window's shape, for the same reason: a permanently
  inert contact must never produce a periodic Tor beacon). **During the backfill window the pairing behaves exactly
  like a legacy pairing** — group texts ride the text inbox and the retained legacy subtraction (below) applies; this
  is the one bounded window where the invariant is not structural.
- **Storage.** DB schema 9 → 10 (`DatabaseManager.DATABASE_VERSION`, `IosVaultDatabase`'s idempotent-ALTER list,
  `MigrationBundle.CURRENT_SCHEMA`), purely additive: `Contacts.outbound_grp_counter` / `inbound_grp_counter`, both
  `DEFAULT 0` — a v9 row reads 0 after the ALTER and establishes on the first group blob, same as the v4/v7 counters.
  A v9 `MigrationBundle` still imports (counters absent ⇒ 0); a v10 bundle into a v9 importer answers `SCHEMA_TOO_NEW`,
  non-destructively. `VaultSnapshotIo.import` applies `COUNTER_JUMP` to `outboundGrpCounter` too — omitting that would
  be silent post-move group-message loss (the new phone reusing counters a peer's strict-monotonic check would then
  reject as replays). **`OWNED_READ_DIRECTIONS` becomes `listOf("inbound", DIR_INBOUND_CTL, DIR_INBOUND_GRP)`** — one
  edit that gives cap-pending purge, the relay `DELETE` on contact delete, `resetRelayAccess`'s read-cap rotation and
  the move's post-import read-cap rotation, all four at once; leaving the group inbox out of ANY of them would make it the
  one drain/delete/rotate capability an imaged vault yields forever. `grp-ann/<contactId>` is the one genuinely new
  `_meta` key (`ratchetMetaKeysForContact`'s trailing `OWNED_READ_DIRECTIONS` map already covers the cap-pending
  marker for free) and it is in `MoveMetaPolicy.allowedPrefixes` alongside it. `dr/<contactId>/text` is unchanged —
  see the shared-chain drain rule below, there is still only ONE ratchet chain.
- **Relay: zero code changes, one ops change.** Raise `ServerConfig.maxInboxes` (a global cap, `+50%` on the whole
  table at 3 mints/pairing instead of 2) before any client ships. Everything else already generalizes: `inbox_ids`'
  `direction` column is untyped `TEXT` so a new direction value is data, not schema; the bootstrap→idle TTL promotion
  and `touchInbox` renewal are per-inbox, not per-pairing; `POST /peek` batching and the steady-state sweep's per-inbox
  read bucket are per-inbox too. The steady-state sweep filters the group peek to contacts sharing ≥1 group, so the
  1:1-only majority pays no extra round trip.
- **404 self-heal has ONE deliberate asymmetry.** Inbound-grp is OUR inbox, so a persistent 404 re-mints + re-announces
  in-band (routed through the same throttled backfill) rather than raising the re-pair badge — the one inbox in the
  vault that can legitimately be replaced without user action. Outbound-grp 404 on a send retries that same send once
  on `Chan.MAIN` and mutates no state. A contact with no group row at all never records a group-channel 404 —
  `pollChannel` returns empty before any HTTP when the row is absent, exactly as for a pre-v7 control row.
- **Push.** `allPushableInboxes` becomes `arrayOf("inbound", DIR_INBOUND_CTL, DIR_INBOUND_GRP)`; registration and
  de-registration surfaces stay the same enumeration (`MoveWiringTest` pins that). `sendGroupText` keeps `noPush =
  false` (the text copy is still the one wake per event); `KIND_ACTIVITY` keeps `noPush = true`. iOS background wake
  must peek the group inbox alongside text+control or a group-only wake produces no banner.
- **The publish rules (`GroupTextNeverOnContactTest` / `GroupTextNeverOnContactSourceGuardTest`
  pin this).** `contactUnreadCounts` is `peek(inbound[c]) − legacyGroupPending(c) + unseenScreenshotNotices(c)`
  — **`groupInboxPendingByContact` is not an input to it at any point**, enforced by a source-guard test that fails if
  the symbol appears in the contact path. `legacyGroupPending` (the old `groupPendingByContact` subtraction) SURVIVES
  but is now written ONLY for a `KIND_ACTIVITY` notice WITHOUT the new optional `"gi":"1"` field — i.e. only for a text
  that really did ride the legacy text-inbox path (an un-upgraded peer, or a pairing still in its backfill window). For
  a converged new↔new pairing it is provably dead weight, kept for exactly the two rollout cells that still need it
  (plus any copy a sender's group-inbox 404 fallback put back on the text inbox: that notice carries no `gi` either).
  **Legacy heal on an answered 0 (2026-11-18).** The compensator used to be clamped to the depth only for a contact
  with a NON-ZERO depth, so a unit whose text had already left the relay — a group screen drained the legacy text
  before its notice was applied (the sender posts the text first, the notice one jitter gap later), or a notice
  younger than the 48 h age gate described a text the relay had already expired at 24 h — stood for the whole session
  and hid that contact's next real 1:1 text (no dot, or a count one short) until the 1:1 was opened or the session
  ended. A text-inbox peek that ANSWERED 0 now clears the contact's compensator, and an unknown peek never does.
  Guard: every counted legacy notice steps a RAM generation counter and stamps its contact; the sweep reads the
  counter BEFORE its first peek, and neither the zero heal nor the existing non-zero clamp's write-back touches a
  contact stamped after that read (its text may have landed after the peek). **Lease guard:** a blob OUR drain has
  leased is invisible to `/peek` (retrieve-ack above) and can come back without being deleted — an ack lost over Tor,
  a partially committed screen drain, an abandoned screen poll — so a 0 seen during one of our leases proves nothing.
  `TextLeaseLedger` (process-wide like `PendingLegacyRegistry`, RAM only) takes an IN-FLIGHT mark for a contact's
  TEXT inbox BEFORE the leasing GET (the relay starts the lease when it serves the request, before the client has
  parsed anything) and resolves it with the answer: a clean "nothing leased" (a non-2xx HTTP status, an empty inbox,
  a relay that deleted at fetch) clears it; blobs under a lease token become that lease, settled when any `POST /ack`
  for the token answers 200; an answer the client never saw or could not read (transport failure, unparseable body,
  a token it refused) stays a possible lease. Every unsettled entry is forgotten after `LEASE_GUARD_MS` (120 s, past
  the relay's 60 s lease), and only `MAX_UNSEEN_STREAK` (3) CONSECUTIVE unseen outcomes per contact are recorded.
  Neither heal runs for a contact with an unsettled entry or with a lease taken or settled since the sweep began.
  Without it the heal could remove a unit whose group text was merely leased (or served in a response lost over Tor)
  and light the CONTACT row when it came back. **Session end:** the ledger and the uncommitted-legacy registry are
  cleared by `MessageManager.scrubInMemory` AND, unconditionally, by `MessageManager.endProcessReceiveSession()` at
  lock and at wipe on both platforms (Android `lockSession` / `performEmergencyWipe`, twice each — after the manager
  drop and after the Tor stop; iOS `IosAppController.endSessionRam`), because Android drops the manager without a
  scrub on Tor Failed/Idle; the registry parts are marked settled + discarded exactly as the manager scrub does, so a
  late commit from a stale screen writes and acks nothing. A RECEIVE-SESSION epoch (`TextLeaseLedger.sessionEpoch`,
  bumped by every session end) is captured by each `MessageManager` at CONSTRUCTION — both platforms build a new
  manager per transport inside an unlocked session (Android `RunViewModel.wireRelayTransport`, iOS
  `IosAppController.connectTor` / `connectDirect`) and none survives a lock. Every write a manager makes to EITHER
  registry is refused once its epoch is not the current one: the ledger's in-flight mark (`beginFetch`) and its
  resolution, and the uncommitted-legacy insert (whose part is then settled + discarded, so a late commit writes and
  acks nothing). So a drain in flight across a lock — or a fetch STARTED after it by a manager nobody scrubbed —
  cannot write either back, and a closed manager takes no mark. A same-session reconnect (Tor Failed → Connected)
  builds its manager under the SAME epoch, so the old manager's pending drains and lease records stay valid. Residuals: a 1:1 text that lands between such a drain and the sweep that heals (the same cycle normally; up
  to the 120 s guard after a lost ack or a lost GET response; a drain loop that keeps failing blocks the heal for at
  most ~120 s after its third consecutive unseen outcome, then stops blocking even if it keeps failing — a lease
  served in a FOURTH consecutive lost response is not guarded) is still hidden until the next answered sweep after it
  is read, or the 1:1 is opened; a relay lease configured longer than 120 s outlives the guard; the old Android
  manager's own RAM (its `RatchetManager`'s uncommitted snapshots) is still not zeroed when it was dropped without a
  scrub — the registry clear drops the references, not the bytes. Tests: `LegacyPendingHealTest`,
  `LegacyHealLeaseTest`, `TextLeaseLedgerTest`, `ReceiveSessionEpochTest`, `ProcessReceiveSessionWiringSourceTest`.
  **The CONTACT-dot publish merges, it does not replace (2026-11-18).** Both platforms publish
  `GroupManager.contactUnreadSweep(…).applyTo(shown)` (`ContactUnreadSweep`), merged against the map shown at
  publish time (Android inside the session-epoch check, iOS inside `MainActor.run`). An ANSWERED peek, 0 included,
  replaces the contact's value; an UNKNOWN text peek (transport error, 429, a cap-rotation 404) keeps the value already
  shown for at most `MAX_UNKNOWN_UNREAD_CARRY` (3) consecutive sweeps; a sweep with NO transport (Android's Tor
  Failed/Idle, where the control loop keeps running) keeps every existing, non-blocked contact's shown value and does
  not spend that bound; a move-frozen device keeps nothing. Before this, one failed peek blanked that contact's dot
  for a cycle, and on Android a Tor outage blanked every contact dot until reconnect. Why a carried dot cannot stick:
  only a value still in the shown map is carried, so `markContactRead` (both platforms, on opening the conversation)
  wins for a carried contact; a deleted or blocked contact is not swept and so not carried; and an inbox that never answers again lets go
  after the bound. `UnreadPeek` carries `textAnswered` (every answered depth) and `swept` for this; the group dot
  already kept its last depth on an unknown peek. The connect-time prime stays merge-only. Tests:
  `UnreadSweepCarryTest`; the source guard also scans `contactUnreadSweep` and `ContactUnreadSweep.applyTo`.
  **A peek older than the read cannot bring the dot back (2026-12-06).** The sweep publishes only after its last
  check, so a peek that answered N > 0 BEFORE the user opened and read that conversation used to be written AFTER
  `markContactRead` cleared the dot, and stayed until the next sweep (60–90 s; seen on a phone). `ReadStamps`
  (commonMain, process-wide, RAM only, never persisted or logged, map emptied by `endProcessReceiveSession`; the
  counter never goes back) stamps a contact on `markContactRead` (both platforms, before the clear) and at the start
  and end of `GroupManager.pollDirectPending` / `pollDirectIntoBuffer` (a read without the list tap, and a peek in
  flight during the drain). The sweep reads the counter just before EACH contact's text peek (`UnreadPeek.peekStamps`);
  `applyTo` — which runs where the platform writes its dots (Android inside the dot lock, iOS on main), the same place
  `markContactRead` clears — drops an answered count above 0 whose peek predates that contact's latest read, and the
  contact keeps what is shown. A genuine 0 still clears; a message arriving after the read is counted by a later peek
  (newer stamp) and still lights the dot; the carry rule is unchanged. The connect-time prime reads the counter once
  before its pass and both platforms' per-contact writes pass `ReadStamps.answerStillCurrent`. Per-peek (not
  per-sweep) stamps were chosen so a message arriving between the sweep's start and the read is not hidden for a
  cycle. Group dots are not covered (their read path is `markGroupRead` + `pollGroup`; not changed here). Residual:
  a peek that started after a conversation poll's end stamp but before the screen commits its drain sees the texts
  still leased-hidden (0) — no dot — so nothing stale; a drain that fails still stamps, which can hold back one
  sweep's dot for that contact while its conversation is open. Tests: `UnreadSweepCarryTest` (read-stamp cases, prime guard),
  `UnreadReadStampWiringSourceTest`.
  `groupUnreadCounts` is `max(groupUnread[g], ownUntaken(g)) + unseenScreenshotNotices(g) + presenceBump(g)`
  — `max` not `+` because a buffered text and its own notice describe the SAME message. `ownUntaken(g)` counts only
  the OWN items left in group g's screen buffer (an orphaned poll); PRIVATE / GROUP_ECHO items never count.
  **NO-PARK (2026-10-06):** nothing a screen poll FETCHES is held for another conversation — a 1:1
  text found by a group poll is shown in that group screen as a PRIVATE item (reply goes over the normal 1:1 send),
  a group text found by a 1:1 poll (or another group's poll) is shown there as a GROUP_ECHO item, and showing an echo
  gives its group's `groupUnread` unit back. The old `pendingGroup`/`pendingDirect` cross-conversation buffers lost
  every parked message on lock/relaunch, the relay having burned it at fetch. (Owner decision 2026-11-23, RÚN-07:
  these inline foreign rows STAY, with their full text, on both platforms, and accessibility services can read them;
  the screenshot notice covers them instead — see "A screenshot notice goes to every conversation on the captured
  screen".) What IS still held — texts whose sender is not confirmed yet, and their hand-over — and when it burns:
  "What a conversation buffer holds and when it burns" below.
  **A group we are only INVITED to (2026-11-16)** follows the same rule: a text for a group whose invite is still
  parked, sent by its INVITER, is shown as a GROUP_ECHO (named after the invite, `groupJoined = false`, so the UI offers
  no "Open group") in whichever screen fetched it — the inviter's 1:1, or another group shared with the inviter. (A
  text on the inviter's GROUP inbox is fetched only by a screen that drains that inbox: another shared group's screen,
  or the 1:1 once the two share a group. With no shared group it waits on the relay and is in the group after the join.) Before
  this it was dropped ("text for unknown group") although the drain had already acked it, so an invitee who answered
  "Later" and then opened either screen lost the group's first messages, and the sender saw no "not delivered" mark.
  Only the inviter qualifies (no other member can address us before our join discloses our tags). A group text for a
  group with NO parked invite is held in RAM (`ConversationBuffers.bufferTextAwaitingInvite`, the unresolved-sender
  buffer's caps and 10 min TTL) with the screen that fetched it, and handed to that screen if an invite for exactly that
  group arrives from that sender (`deliverTextsHeldForInvite`) — the case where the text inbox is drained before the
  control sweep brings the invite. A left or declined group never parks an invite again, so its texts expire unseen.
  `presenceBump(g)` is the
  no-notice fallback: `+1` (never `n`, because the true per-group split off an unattributed group-inbox peek is not
  knowable and a bigger number would be a lie) on every group a sender-with-unattributed-group-pending is a resolved
  member of — exact when the sender shares exactly one group (the common case), a bounded over-light across several
  shared groups otherwise, self-correcting the moment that inbox is drained. **It is never, under any circumstance, a
  contact row** — a contact with unattributed group-pending and no shared group lights nothing (the blob simply
  expires off the relay in 24 h; group-inbox peeks never drain, exactly like text-inbox peeks never drain).
- **The presence bump WAITS for the notice it is a fallback for — the NOTICE GRACE (2026-11-13).** Device evidence
  (cross:multi3 step 16, iPhone SE receiver, first session, no relaunch): two shared groups, one text into one of
  them, and within ~9 s BOTH were lit. The sender posts the text, then the `gi` notice one inter-send jitter gap
  (250–2000 ms) later; both platforms' control loop runs `pollAllControls` → `contactUnreadCounts` →
  `groupUnreadCounts` in that order, so a cycle whose control drain ran before the notice landed and whose peek then
  saw the text read `unattributed > 0` and lit every shared group until the next cycle (2.5–5 s fast, 60–90 s idle)
  drained the notice. `GroupUnreadTally.unattributedContacts` now returns only contacts whose fallback is DUE:
  `unattributed(c) && (checkedAfterGrace(c) || now − since(c) ≥ FALLBACK_CEILING_MS)`. `since(c)` is the
  MONOTONIC time c's depth was first seen exceeding its notices (a growing depth does not restart it);
  `checkedAfterGrace(c)` is set by `GroupManager.drainControlInboxes` when a control sweep that STARTED at least
  `NOTICE_LANDING_GRACE_MS` (15 s = the 2 s jitter gap + a ~13 s notice POST on a slow circuit) after `since(c)`
  positively covered c — a peek ANSWERED 0, or a drain came back non-empty (recorded after its ingest, so a notice in
  that batch attributes first). A failed peek/fetch is never credited (`pollChannel` returns an empty list on a failed
  GET, so an empty drain is not evidence), and the connect-time batch prime's pre-peeked zeros are not credited (that
  peek predates the sweep stamp). `FALLBACK_CEILING_MS` (180 s) is only the backstop for a contact whose control drain
  keeps failing. Resets: attribution catching up (`noteActivity`/`restore`), a depth back at or below what is
  attributed, a group-inbox drain, `scrub`. RAM only, no vault, clock read under the tally lock (pure; injectable via
  `GroupManager.noticeGraceClockMs`). **Effective delay for a genuinely notice-less text**: the qualifying check and the
  re-publish are the SAME control cycle on both platforms (no new trigger), so one control cycle after first sight —
  idle ≤ 90 s + one sweep (~16 s on a 16-contact phone), fast ≈ 15 s + one cycle ≈ 20–35 s; with a broken control
  drain, the first `groupUnreadCounts` after 180 s (≤ ~290 s at idle cadence). **Attributed texts never wait**: a live
  `gi` notice or a restored `grp-unread/` unit puts the depth at or below `noticed`, so the prime still lights the
  named group the frame the list is revealed. A NEW session whose notice was genuinely lost (no marker) shows nothing
  at reveal — the prime's pre-drain runs before its peek and cannot qualify — and the fallback on every shared group
  after the first control cycle that starts ≥ 15 s later (normally the loop's second cycle, i.e. ~60–100 s at idle).
  Known residual: a `gi` notice PARKED behind an unresolved roster (`bufferActivityNotice`) does not count as
  attribution, so that sender's text still falls back after the grace until the roster resolves and the replay
  attributes. Tests: `GroupPresenceBumpGraceTest` / `GroupUnreadTallyGraceTest` (commonTest, in
  `GroupUnreadMarkerTest.kt`); the new state is in the source guard's FORBIDDEN list for the contact path.
- **The `gi` attribution is PERSISTED in the vault and survives the session teardown (2026-11-12, owner decision
  "store in vault"; supersedes 964df5b5's "no new persisted field").** The tally maps were RAM-only, and the `gi`
  notice is consumed off the relay when the control inbox drains, so after every background (Android) / lock (iOS)
  the next session saw only the group-inbox depth, `unattributed = depth − noticed > 0`, and the presence bump lit
  EVERY group shared with that sender (prod: one new group message, a dot on all groups). `GroupUnreadMarkerStore`
  now mirrors it: key `grp-unread/<contactId>`, value `v1;<groupId>=<ms>,<ms>;…;*=<ms>` — one minute-rounded stamp
  per still-pending `gi` unit, grouped by the groupId it named; `*` = DETACHED (still accounts for one blob on that
  contact's group inbox, so it still suppresses the bump, but lights no group). ≤ 99 units per contact (the tally's
  per-member ceiling). Contact/group ids, counts and minute stamps only — never content. Rules, all commonMain, both
  platforms through `GroupManager` (the tally itself still touches no vault and its lock is never held across
  SQLCipher):
  - **Write** only for a `gi` notice the tally COUNTED (`noteActivity` returns false when the ceiling ignored it),
    live or replayed from the parked-notice buffer (both go through `applyActivityNotice`). Legacy (no-`gi`) notices
    stay RAM-only. The stamp is the sender's claimed envelope time when positive and not in our future, else our
    clock (`stampFor`).
  - **Restore** once per session in `GroupManager`'s `init` (before anything can publish a count or apply a notice —
    a notice applied first would be counted twice) into `groupUnread[g]` + `grpNoticedByContact[c]`
    (`GroupUnreadTally.restore`, ceiling respected). Per row: undecodable or for a contact that no longer exists ⇒
    deleted; units past the TTL or > 5 min in the future ⇒ dropped; a unit whose group is gone or whose sender is no
    longer a resolved member ⇒ detached. Restored units behave like live ones afterwards.
  - **Clear / shrink in lockstep**: group-inbox drain (`afterGroupInboxDrain`) clears the contact's row; a consumed
    group-inbox text or a GROUP_ECHO removes one unit; opening a group (the background `pollGroupIntoBuffer` /
    `pollGroupPending`, ahead of the transport check — the public `markGroupRead` stays RAM-only because both
    platforms call it on the main thread) DETACHES that group's units, mirroring RAM where `markGroupRead` clears the
    dot but keeps `grpNoticed`; leaving / being removed from a group detaches it for every contact; a removed or
    leaving member's units for that group are detached. Detach rather than delete: the text for a left group is still
    on that sender's group inbox and must keep suppressing the bump on groups we still share. Deleting the contact
    purges the row through `ratchetMetaKeysForContact` (it is per contact, hence NOT a `GroupMetaKeys` key).
  - **TTL + heal (no dot that never clears).** TTL = 24 h (a group text's relay lifetime) from the unit's stamp,
    applied at every write and at restore. A DEFINITE group-inbox depth `d` (any of the three publishers — the
    steady sweep, the per-inbox prime, the batch prime; all through `publishGroupInboxDepths`) heals: the vault row
    keeps only its NEWEST `d` units (`d = 0` deletes it), and RAM retracts the oldest surplus of the RESTORED units
    only (`retractRestored` — live in-session units keep today's drain-is-the-authority semantics; comparing restored
    units against the whole depth can only under-heal). An unanswered peek is absent from the depth map and changes
    nothing (unknown ≠ empty).
  - **Fail soft.** Every store call swallows its own error (class name logged) and degrades to the presence bump —
    the pre-fix behaviour; nothing throws into the control drain; a missing/corrupt row is ignored and deleted; an
    unreadable row at restore is left untouched. A RAM index (contact → grouped groupIds, scrubbed with the session)
    keeps the hot paths (a drain per member per group poll, a detach per group open) at zero vault I/O when no row
    exists; it is UNKNOWN (every call goes to the vault) until the restore's enumeration succeeds.
  - **Device move: NOT exported** — `grp-unread/` is in `MoveMetaPolicy.deniedPrefixes`, the one purge-list key
    `MoveMetaPolicyPinTest` exempts by name. A ≤ 24 h display hint; the new phone re-derives the depth on its first
    peek and falls back to the bump until the first open/drain.
  - **Known residuals.** (a) An opened vault image now yields, per contact, "N group texts in group G, minute T" for the
    last ≤ 24 h — metadata, no content; the same class the `ssn:` rows already hold (which, since RÚN-06,
    do not travel with a move either). (b) Physical removal: both actuals
    run `PRAGMA secure_delete = ON` (Android `DatabaseManager` init; iOS `IosVaultDatabase` init), so a cleared or
    rewritten row's cell is zeroed inside the page at free/overwrite time and does not linger in SQLite free pages;
    the rollback journal (Android DELETE, iOS TRUNCATE since RUN-02) holds the encrypted page pre-image only during
    the writing transaction. What remains is RUN-02 residual (b): freed filesystem / NAND blocks below SQLite may
    still hold earlier (encrypted) journal or page bytes for a chip-level read. (c) A pending (uncommitted) screen
    drain clears the row at decrypt time; if that screen never commits, the relay re-delivers but the next session
    falls back to the bump for those texts (as before). A drain whose GET failed also clears (the RAM tally always
    did). (d) A contact blocked AFTER its unit was written (iOS Block) is not peeked, so no heal reaches it; its unit
    can relight a group for ≤ 24 h (TTL). (e) Races between a concurrent notice record and a drain/heal can lose or
    keep one unit; each degrades to the bump or to a dot the next definite peek/TTL heals. Tests:
    `GroupUnreadMarkerTest` / `GroupUnreadMarkerStoreTest` (commonTest).
- **The shared-chain drain rule: a conversation poll drains BOTH of that contact's text-bearing inboxes, to keep the ONE ratchet chain
  safe.** Splitting texts across two inboxes makes out-of-order ratchet delivery normal rather than exceptional, so
  `pollGroup(groupId)` additionally drains each resolved member's group inbox, and `pollDirect(contactId)` additionally
  drains the group inbox IFF the two devices share ≥1 group (so a 1:1-only conversation pays no extra round trip).
  There is still only ONE ratchet chain per contact (`dr/<contactId>/text`) — group texts ride it exactly as an
  in-band announce already rides it to the control inbox (the ratchet-sealed announce's precedent) — so `dr-on` / `dr-rxlock` / `dr-legacyfb` /
  `dr-refused` are untouched and `MoveMetaPolicy` keeps its existing `dr/` entries verbatim. Receive-side on the GROUP
  inbox (`Chan.GRP`) drops a blob with no `"g"` and a blob carrying a control kind `"k"` (group control stays on the
  control inbox) — mirroring the control-inbox guard (below). Receive-side on the TEXT inbox is UNCHANGED: a group-tagged
  blob arriving there (a legacy peer, or a message sent during the sender's own backfill window) is still accepted and
  routed to `ingest` — dropping it would lose messages, not just misattribute them.
- **What the relay newly learns, stated honestly (trade-off).** An append to a `-grp` inbox is, by
  definition, a group text — a per-message group-vs-1:1 classifier, plus "this pairing exchanges group texts at all"
  and how often. This sharpens an existing inference (the relay could already infer "probably a group text" from a
  text append immediately followed by an `X-No-Push` control append to the same pairing) from probabilistic to
  definitional; it does not reveal which group, group size beyond the already-visible fan-out, membership or content.
  It is not mitigable within this design — anything the receiver can determine from routing before a decrypt, the
  relay can determine too, and that is the price of making the contact dot correct before a decrypt.

### What a conversation buffer holds and when it burns (RÚN-05, 2026-11-23)

The implemented guarantee, in the words the policy uses: an opened message is erased when you leave its chat or the
app locks; a message still waiting (its sender not yet confirmed) stays in memory until it is shown or the app locks,
is never shown more than ten minutes after it was parked, and is lost unseen if the app locks first. The code behind each half (`ConversationBuffers.kt`,
`GroupManager.kt`, both iOS conversation views):

- **Displayed text.** Owner: the screen instance — Android's composition-scoped `remember` list (cleared in
  `onDispose`), iOS's view `@State messages` (cleared in `onDisappear`). End of life: screen close (back, replace,
  Android Group Info — a separate destination, so the group list burns; iOS Group Info is a sheet and does not) or the
  session end. Nothing may append after it: Android's poll is a `LaunchedEffect` whose IO hops cannot resume a
  cancelled coroutine; iOS's poll task captures `appState.conversationPollToken` at loop start and checks
  `isConversationPollCurrent(session)` (cancelled / locked / new session generation) after EVERY `await` before it
  touches the list (`ConversationRefillGuardSourceTest` pins it; before this the screenshot-notice drain's await was
  followed by unchecked appends). A send task deliberately outlives its screen; the group send writes nothing back once
  its row is gone (no "did not reach N" note into a closed screen).
- **Waiting text, sender not confirmed.** `pendingUnresolvedGroupText` (resolution in flight) and
  `pendingUninvitedGroupText` (no invite yet). TTL `PENDING_UNRESOLVED_GROUP_TEXT_TTL_MS` (10 min) from the park:
  enforced on every READ (the flush and the invite take skip an expired entry) and PHYSICALLY pruned
  (`ConversationBuffers.pruneExpired`, also the parked activity notices) at the top of every
  `GroupManager.pollAllControls` (before its transport check) and of `pollDirectPending` / `pollGroupPending`.
  NOT a timer, and the callers do not run all the time: the Android control-poll job runs from
  `wireRelayTransport` until the transport teardown / move quiesce, the iOS loop until move quiesce or lock, the
  screen polls only while a conversation is open. In a gap where none runs, an expired text stays in RAM (every read
  refuses it) until the next of them or the lock scrub.
- **Waiting text, confirmed sender.** A resolved member's parked text (`flushResolvedGroupTexts` →
  `groupScreenItems[gid]`, lights that group's dot through `ownGroupCounts`) and a text handed over when its invite
  arrived (`deliverTextsHeldForInvite` → the screen that fetched it): kept until a screen of that key shows it AND
  commits, or the session ends. No TTL (owner decision: a TTL would add loss for a user who reads on).
- **Session end seals.** `ConversationBuffers.scrub` (from `GroupManager.scrubInMemory`, both platforms' lock / wipe)
  clears every buffer and sets `sealed`: every later write (`toGroupScreen`, `toDirectScreen`, both holds, the
  activity-notice writers, the screenshot-notice buffer) is refused (one count-free log line). This closes the iOS
  path where a detached poll that captured the old `GroupManager` ran `ingest` after the scrub — a closed iOS vault
  reads "no rows", so `acceptGroupText` parked the text "awaiting its invite" in the orphaned instance. Safe because a
  `GroupManager` is built per unlocked session and dropped right after its scrub (Android `lockSession` /
  `performEmergencyWipe`, iOS `endSessionRam`); a same-session Tor reconnect does not rebuild it.
- **A re-delivered blob is held once.** A hold is written at decrypt time, before the screen's drain commits; an
  abandoned drain (screen closed mid-poll, ratchet rules 2/4/5) is not acked, so the relay hands the blob back, and a
  ratchet re-decrypt gets a FRESH `dr-<n>` id — the screens' id dedupe cannot see the second copy. The stable key is
  `ReceivedMessage.blobKey`: ratchet = first 16 bytes of SHA-256 over the wire bytes (`ratchetBlobKey`; a re-delivered
  blob is byte-identical and the relay cannot mint a second valid wire for one message); legacy = channel tag + the
  sender's sealed epoch + counter (`legacyBlobKey`; the epoch is derived from the pairing secret, so even a reused
  contactId after a re-pair could not collide). Carried into `GroupMessage` / `DirectItem` (RAM only, never shown,
  logged or persisted). A hold that already has the (sender, key) is REFRESHED, never skipped: the entry is replaced
  by the new decrypt's — new stamp, and for an awaiting-invite text the newest screen that fetched it — because that
  later decrypt may be the one whose drain commits and acks the relay copy (skipping it once let the abandoned first
  decrypt's stamp expire the only remaining copy, and handed an invited text to a closed screen). And
  `forgetHeldCopies` drops every held copy (holds and screen buffers) the moment the same blob is accepted fresh.
  Loss-safe: a fresh copy exists only while the relay still holds the blob (a committed blob is deleted, and a
  re-served one no longer decrypts), so if the fresh copy is not shown either, the relay hands it out again. Limits:
  an empty key (control items, test/system messages) never dedupes; a legacy key compares only within one sender.
- **Lock.** Every waiting text is discarded; no count is saved (owner decision: a "N messages were lost" marker
  would be new forensic metadata). A waiting text whose drain committed is gone for good (the relay deleted it); one
  whose drain never committed comes back from the relay next session.
- **Dots.** A resolved member's parked text lights its group's dot (`ownGroupCounts`). Not lit: an unconfirmed
  sender's held text (opening the group could not show it, so the dot would stick for up to 10 min), and an
  invited-only group text handed to a closed screen (its group does not exist yet and a group text must never light a
  contact dot) — the invite itself is surfaced by the consent prompt.
- **Still unknown (not measured).** OS-managed copies: Compose / UIKit text layout and drawing caches, the
  accessibility tree (`AccessibilityNodeInfo`, the iOS AX tree), Kotlin/Native → NSString bridge copies, ART / K/N
  garbage-collection timing for a dropped list or an orphaned `GroupManager`, and whether SwiftUI runs `onDisappear`
  while backgrounded or only at the next foreground render. Only a RAM-forensics run can measure how long a synthetic
  marker survives close and lock.
- **Residual: the seal covers the TEXT buffers only.** A poll that finishes after the scrub can still write ids and
  counts into the ended GroupManager's other RAM state — `GroupUnreadTally`, `UnconvergedMembers`, `GroupFastAnchor`,
  the parked-invites map (group name, inviter alias, memberIds). Pre-existing; social-graph metadata, no message text;
  it dies with the orphaned instance at garbage collection.
- **Tests.** `ConversationBufferLifetimeTest` (seal, iOS closed-vault path, close/reopen/lock, expiry by the sweep with
  no transport, expiry on read, re-delivery dedupe for unresolved and invited texts, the newest screen + refreshed TTL
  for an invited text, no cross-sender dedupe), `HeldReDeliveryTest` (leasing relay: a committed re-delivery restarts
  the TTL; a fresh copy in an abandoned drain loses nothing), `ReceivedBlobKeyTest` (the key survives a re-decrypt on
  both paths), `ConversationRefillGuardSourceTest`.

### A screenshot notice goes to every conversation on the captured screen (RÚN-07, 2026-11-23)

Owner decision: the inline rows from other conversations stay (NO-PARK; see the third-inbox-pair section), and a
screenshot taken on iOS notifies EVERY conversation whose text is in the open screen's list — the open conversation
plus the origin of each foreign row. Android sends no notice at all (release builds set FLAG_SECURE; no build has an
observer); it only receives. No wire change: only the two existing notice kinds are sent.

- **Origins** (iOS `screenshotOrigins()` in `ConversationView` / `GroupConversationView`, read from the screen's own
  `messages` at the moment of the screenshot): the open conversation; a PRIVATE row (received, or our own "Reply
  privately") → that 1:1; a GROUP_ECHO row → its group plus the contact it came from (in a 1:1 screen that is always
  the screen's contact). "Visible" = present in the list, NOT "scrolled into view": row-level on-screen state
  (LazyVStack `onAppear`/`onDisappear`) is not reliable, and this errs toward telling a conversation, never toward
  missing one. A sheet over the screen (Group Info, the 1:1 actions sheet) keeps it registered.
- **Routing** (`ScreenshotNoticeRouting.kt` `planScreenshotNotices`, executed by `GroupManager.sendScreenshotNotices`):
  one notice per distinct conversation — 1:1 by contactId → `MessageManager.sendScreenshotNotice`; a group on this
  phone → the `KIND_SCREENSHOT` fan-out to its resolved members; a group NOT on this phone whose invite FROM THAT ROW'S
  SENDER is still parked (an unanswered invite, so only its inviter can have sent the row) → one `KIND_SCREENSHOT`
  group control to that sender, with an EMPTY `"h"`. A group not on this phone with no such invite (left, declined)
  gets nothing.
  On the inviter's phone the group exists and we are a resolved member (createGroup / addMember record the invitee's
  contactId), so `handleScreenshotNotice` stores it under that group; an empty hash makes `noteMembershipView` return
  at once (no false invite ack, no re-roster). B's other members are not told (unaddressable before the join).
  Blocked contacts are excluded from all three (the 1:1 and invited copies are newly filtered). Conversations go out
  in CSPRNG order with the inter-send jitter between them; `noPush` on every copy.
- **Receiver attribution.** Unchanged code: a 1:1 notice is stored under the 1:1, a group notice under the groupId
  it carries — i.e. under the conversation whose text was captured, never under the screen the capturer had open.
  Old receivers handle both kinds exactly as before; a build older than the notice drops the unknown kind silently.
- **Best effort, no re-attribution.** The origins are a by-value snapshot handed to one call; each conversation is
  tried once (the in-call transient retry aside); nothing is queued, retried or persisted. A failed screenshot cannot
  attach to a later one or to another screen.
- **One observer.** `AppState` owns the only `userDidTakeScreenshotNotification` observer; screens register a scope
  provider in `onAppear` and unregister it in `onDisappear` (cleared on lock / wipe; inert while locked). A screenshot
  sends the UNION of the registered scopes in ONE deduplicated call — so the undocumented `onAppear` / `onDisappear`
  order during an "Open group" replace can no longer notify a conversation twice (before: two per-view observers, the
  1:1 sending {C, B} and the new group screen {B}). At most ONE dispatch runs at a time (one can take N conversations
  × M members × 0.25–2 s of jitter); screenshots taken meanwhile are merged into ONE pending follow-up (same session
  only, deduplicated, RAM only, dropped at lock / wipe or if the session changed).
- **Residuals.** Two conversations notified at the same instant let a member of both infer that one's text was shown
  inside the other. An invited group's other members never learn of a capture of the inviter's text. A conversation
  whose row was scrolled off screen is still told.
- **Tests.** `ScreenshotNoticePlanTest` (dedupe, the three mixed views, blocked, gone/unknown, no parked invite),
  `ScreenshotNoticeRoutingE2eTest` (real envelopes over a local relay stub: each receiver stores each notice under the
  captured conversation; a real invite from X → the notice lands in that group on X and leaves X's invite obligation
  and not-in-sync set untouched; a left/declined group gets nothing; a blocked contact gets nothing; a failed
  screenshot is neither retried nor attached to the next one; the old single-group entry point). The Swift
  coalescing has no unit test (no Swift host).

### The two narrowings that turned the slower idle cadence into a convergence stall (2026-09-17)

The slower idle cadence is correct and stays. What it exposed is that **two separate predicates both answer "not converging" in
exactly the state where convergence is pending**, so a group chain that fell out of the fast window then paid the new
60–90 s idle at every remaining hop. Found on a physical `cross:multi3` whose Android seat, after a 3-minute Tor
brownout and the harness's relaunch, ran ≈24 control sweeps in 4.5 min (fast) and then dropped to a single 95 s gap at
exactly `member.addedAt + 10 min`. Both fixes are `commonMain`, so both platforms move; the cadence constants are
untouched.

- **`GroupManager.noteControlConvergence` gated on `isKnownGroupMember(contactId)` alone**, which tests
  `member.contactId == contactId` — **false for the very peer whose member slot is UNRESOLVED** (that slot's
  `contactId` IS `null`), and false for a first group INVITE (parked for consent, so no member row exists yet). A
  device whose whole group was unresolved therefore armed the persistent window on NOTHING. It now also arms on
  `hasUnresolvedMembers()` or a parked invite from that contact. Neither re-opens the remote fast-cadence pin: the first is
  window-bounded and the second is bounded by the user's consent plus the invite caps, so a stranger with no
  group, no unresolved co-member and no parked invite still arms nothing.
- **The unresolved-member fast window was measured from `member.addedAt` alone**, which `handleRoster` deliberately preserves
  (`existing?.addedAt ?: now`) and which is persisted, so it means "how long ago this SLOT was created", not "how long
  this chain has been converging". `hasUnresolvedMembers()` now measures from `max(addedAt, last membership EVENT for
  that group)` via a **RAM-only, session-scoped** `groupId -> clock` map (`noteUnresolvedFastAnchor`, bounded at 64,
  oldest evicted, cleared by `scrubInMemory`), re-anchored when a roster/leave/invite/join is APPLIED and when
  `acceptInvite` commits. The window's bound is untouched and that is why the anchor is per-EVENT and never persisted: a
  never-IRL-paired member produces no membership events, so it never re-anchors, and there is deliberately **no
  session-start anchor** — that would hand every foreground return a fresh 10-minute fast window on a permanently
  inert member, which is the fixed Tor beacon that bound exists to prevent. A fresh session costs at most ONE idle interval
  before the first membership control re-anchors it. **2026-10-17 — the anchor is bounded against a PEER, two
  ways.** `ingest` used to re-anchor on the mere ARRIVAL of a membership kind for a held group, whatever the handler
  did with it, so any paired co-member could hold the device on the 2.5–5 s cadence (and keep an admin's
  `joinPending` (next section) open, vetoing `transferAdmin`) by pinging a no-op roster/invite/join/leave every few minutes — the
  `CONTROL_FAST_EPISODE_MAX_MS` ceiling bounds only the persistent window, not `convergingNow`. Now (1) `ingest`
  re-anchors ONLY when the applied control CHANGED the `convergenceFingerprint` (epoch / admin / member count /
  resolved count — the same before/after probe `noteControlConvergence` already paid for), so a dropped, stale,
  malformed or unchanged re-applied control buys nothing while every applied hop of a real join→roster→resolve chain
  still re-anchors; and (2) anchor-driven fast time is capped per group per episode at
  `GroupManager.UNRESOLVED_FAST_EPISODE_MAX_MS` (= `CONTROL_FAST_EPISODE_MAX_MS`, 10 min) from the episode's FIRST
  anchor — an anchor inside a live episode never extends it, and a new episode needs a genuinely quiet gap of a whole
  `UNRESOLVED_MEMBER_FAST_WINDOW_MS` with no anchor — so an admin flapping the epoch (applied rosters, fingerprint moving
  every time) gets at most 10 min fast per 20 min. Past the cap `GroupFastAnchor.anchor` answers 0 and both predicates
  fall back to the persisted `addedAt` alone (the pre-anchor behaviour); `transferAdmin` reads the same bounded anchor.
  `acceptInvite`'s local anchor is untouched. `GroupFastAnchorPeerBoundTest` pins all of it, including a live oracle
  that pulls the anchor directly to show it is the lever the pings used to reach.

### An admin must not hand the role on while a JOIN is still in flight (2026-09-17)

The 18:24 `cross:multi3` red was root-caused on the dev-relay journal, and it is not a lost drain. Timeline (UTC;
every blob below was appended AND drained with `blobsReturned>0`, so the UNKNOWN-DRAINS path is ruled out here):
`16:49:50` the admin appends the INVITE to the re-added member, `16:49:51/52` its companion rosters; `16:50:52` its
~7 s control drains stop dead — **exactly 60 s after its last control SEND**, i.e. `CONTROL_CONVERGENCE_WINDOW_MS`
expiring — and it drops to the 60–90 s idle cadence; `16:51:12` the member's `KIND_JOIN` lands; `16:51:31/34` the
admin broadcasts the HANDOFF roster *without it*; `16:51:57` it leaves; `16:52:10` it finally drains the join, 38 s
too late, and `handleJoin` dies at `vault.getGroup(groupId) ?: return`. The promoted member was left `members=2/2,
unresolved=1`, permanently.

Two `commonMain` fixes, both bounded by the existing unresolved-member fast window so no new traffic shape is introduced:

- **`GroupManager.joinPending`, folded into `hasUnresolvedMembers`.** A member row that is **resolved but carries no
  tags** on a device that is the group's **ADMIN** is a member we added by contact whose join has not been ingested.
  The old predicate tested `contactId == null` alone, and `addMember` inserts the row WITH a `contactId` — so the
  admin awaiting the join it had just solicited was invisible to its own convergence predicate. It is **admin-gated**
  (a non-admin device stores no tags at all — `GroupMemberRecord.tags` kdoc — so an unguarded "empty tags" test would
  pin every plain member to FAST), never our own row, and expires `UNRESOLVED_MEMBER_FAST_WINDOW_MS` after
  `max(addedAt, last membership event)`. It reads only local state THIS device created, so unlike the remote-traffic arming
  path no peer can reach it.
- **`transferAdmin` REFUSES while any other member's join is pending.** It is the only roster caller whose
  incompleteness is irreversible. `buildRosterBody` redistributes a member's bound tag only when ANOTHER member
  carries the same sym, so one tagless row makes EVERY other entry tagless; every other caller (`addMember`,
  `removeMember`, `handleJoin`, `rerosterUnconvergedMembers`) keeps the admin role here, so the join that lands a
  second later re-rosters with the full set — a HANDOFF moves the only device that can ever redistribute them, and
  `handleRoster`, the single resolution site, never runs on an admin. Returning `false` is safe for both callers: the
  plain "make admin" path is a retryable no-op, and handoff-then-leave is already fail-closed on this boolean
  and does not leave. **Time-bounded on purpose** — an inherited admin's row for its own inviter is also tagless
  (`handleRoster` skips an already-resolved slot), so an unbounded guard would make `transferAdmin` permanently
  impossible for that group; after the window the transfer proceeds with its known incompleteness rather than
  dead-ending the UI. `handleJoin`'s resolved-sender check is **untouched**.

`GroupJoinPendingHandoffTest` pins all of it, including a live oracle that still builds the tagless roster a pre-fix
handoff would have shipped.

`handleJoin`'s resolved-sender check is load-bearing — it is what stops an unresolved/non-member slot from
injecting tags; never loosen it.

### Two smaller group rules that are easy to re-break (2026-09-16)

- **The control-inbox guard drops a bare text whether or not it is GROUP-TAGGED.** It used to require
  `controlKind == null && groupId == null`, so `{"g":…}` with no `"k"` sailed through — and that was the delivery
  vector for a buffer flood: a removed member posting group-tagged, kind-less blobs onto the victim's CONTROL inbox
  reached `GroupManager.acceptGroupText` on the BACKGROUND sweep, with no conversation open, and parked them. Nothing
  legitimate produces one (`sendGroupText` sends with `control = false` and every control sender writes `"k"`), so the
  rule is now simply: **a control-inbox blob with no control kind is dropped.**
- **The unresolved-sender buffer (`ConversationBuffers`) evicts, it does not reject.** It now routes through the same
  `evictForCapacityLocked` every sibling content buffer uses, with a per-(group, sender) sub-cap of 16 inside the global
  64, dropping the OLDEST entry of whichever key holds the most. The old global-only cap REJECTED the incoming message,
  so one flooding sender could hold all 64 slots and every group text from a genuinely not-yet-resolved member was
  dropped off a relay drain and lost for good — the exact loss that buffer exists to prevent. A flooder can now
  only ever destroy its own parked blobs.
- **A LEAVE carries its epoch and the leaver's memberId, and both are OPTIONAL on receive.** A KIND_LEAVE obligation
  can be redriven for up to 7 days, so one recorded before the sender RE-JOINED the same groupId would evict them
  again. Three guards: `acceptInvite` purges every `grp_ctl_pend:<groupId>:*` for the group it just joined; the redrive
  refuses a LEAVE while that group exists locally; and `handleLeave` drops a leave naming a `"you"` memberId the slot no
  longer holds (memberIds are minted per membership instance, so a re-join gets a new one). The `"ep"` field is carried
  and is applied ONLY when `"you"` is absent — **deliberately not on its own.** The epoch advances only at the ADMIN, so
  two members leaving inside one jittered fan-out window make the second leave arrive epoch-stale at an admin that
  already processed the first, and dropping it would strand that member in the roster (and in every later roster)
  forever. The memberId test catches every stale-redrive case the epoch test would, with none of that cost. A peer that
  predates both fields sends `{}` and is accepted exactly as before.

### Relay groups ("groups v2"): the relay holds the group, the phone holds one vault value per group (2026-11-28)

**Scope.** There are now two kinds of group. Every other group section in this file describes **old-style (v1)
groups**: pairwise fan-out over each pairing's group inbox, membership by pairwise `invite`/`join`/`roster`/`leave`, no
group object on the relay. Those groups keep working unchanged and are never converted (there is no upgrade action in
the code). **Relay groups** are the second kind: the relay holds a group object with 64 numbered slots, each bound to
one *delivery inbox* of one member, plus one opaque roster blob, and fans a post out to every other active slot. The
byte-level contract is `docs/relay-groups-wire.md` (section 5 overrides section 4, which overrides sections 2 and 3;
section 5.4 lists what can still be lost); the decisions and accepted costs are in
`docs/plan-relay-groups-2026-11-27.md`; the relay side is `docs/RELAY_SPEC.md` 3.16 to 3.27 (3.27: the limits of 2026-11-28). Code: `GroupV2Wire.kt`
(codecs), `GroupV2Crypto.kt` (keys, roster and message sealing, acceptance), `GroupV2Chains.kt` (sender chains, pure),
`RelayGroupApi.kt` (relay calls, strict answer parsing), `GroupV2Store.kt` (vault records), `GroupV2Manager.kt` (the
stateful client), `GroupV2Hookup.kt` (glue); `GroupManager.kt` stays the one entry point both platforms call and
routes each group id to v1 or v2. Not released and the relay part not deployed as of this section's date.

**Message content is never persisted, sealed or not (owner directive 2026-12-09).** No text of a relay-group
message — plain or sealed, sent or received — is ever written to the vault or anywhere else on disk. A send in
flight is marked in the group record by a COUNT only (`undelivered`, raised in the commit before the post and
lowered in the commit after it); the sealed bytes live in RAM for that one post call and are wiped after it. A
session that ends between the two commits leaves exactly one "A message you sent may not have been delivered."
and nothing is ever posted again. Before 2026-12-09 the record kept the sealed bytes of a send in flight
(`pendingPosts`); such a record still reads, loses the bytes at the first unlock of a newer build, and counts each
of those posts once (below, "Send and receive persistence order").

- **Which kind a new group gets: always a relay group (decided 2026-11-28).** There is no capability advert and
  no per-contact check (the first implementation's `"g2"` envelope field and its `dr-rxseen-g2` / `dr-rxseen-g2step`
  latch were removed before release; every send assembly is again exactly the `cr`-only one). `GroupManager.createGroup(name,
  ids)` makes a relay group whenever relay groups are wired (revision 5: no nickname is asked for or carried).
  `relayGroupPossible` checks only the selection's shape
  (non-empty, distinct, ≤ 64); `canAddToRelayGroup` checks admin, not already a member, size and `contactFullyPaired`.
  A contact on an app without relay groups (≤ 1.6.76) decrypts a `g2inv`, drops it as an unsealable ratchet blob on
  its control inbox, acknowledges it and shows nothing; it sees the group only after updating and being invited again.
  A contact this phone cannot reach on the sealed path (a legacy pairing without `dr-on` + the peer's `cr`, or no
  sending chain yet) gets no static fallback: the create still succeeds, the invite stays reserved (`PENDING`) and is
  re-tried by the admin's sweep until the 7-day reservation lapses.
- **Three sealed control kinds: `g2inv` (admin → invitee), `g2join`, `g2dec` (invitee → admin).** Group-scoped (`"g"`
  = group id), 7-day TTL (`CONTROL_APPEND_TTL_SECONDS`), flat JSON with string values only (`"v":"1"`, ≤ 4 096
  characters). They are in `RATCHET_SEALED_GROUP_CONTROL_KINDS` and also in `GROUP_V2_CONTROL_KINDS`, which adds one
  rule each way: **never sent on the static envelope** (`ratchetOnly`: without the peer's `cr` advert and a live
  sending chain the send fails before any counter is spent; every one of them has a retry path), and a static-envelope
  copy is **dropped on receive whatever the watermark says**, without advancing the counter. `g2inv` wakes the invitee
  (no `X-No-Push`); `g2join`/`g2dec` do not. A received invite is parked for consent in `grp_v2i:<groupId>:<contactId>`
  (7-day TTL, ≤ 64), is not shown when the inviter is blocked, is ignored when this phone already holds that group
  (unless as removed or needing a new invite), and is dropped when an old-style group with that id exists here; v1's per-contact invite rate limit and forced-group
  cap apply to it in the façade. The admin takes a `g2join` only from the contact the slot was reserved for and only
  while that invite is pending, and only with a public key no other member or invite holds.
- **Where the state lives (plan D15: no schema change).** Everything is in `_meta`:

  | Key | Holds |
  |---|---|
  | `grp_v2s:<groupId>` | The whole coupled state of one group (`GroupV2State`): own slot, member key pair, member capability, delivery inbox id + read capability; roster version, members (slot, public key), admin slot and pinned admin key, name, hand-off records; admin capability, its pending replacement and the kept handed value (5.3); the admin's invite records; the write-ahead records (pending roster blob, the admin self-heal; no message bytes: the old "pending posts" slot is written empty, see below); members lost by the relay; contact links; the serialized chain state (bounded at 24 MiB, a theoretical ceiling). **Format 2** (2026-11-28) adds per invite the time its `g2inv` last left, and per group the time of the last `g2join` announce, the admin's **removal intents** (≤ 63 member public keys, S-M3) and the **undelivered count** (≤ 255, S-M4). **Format 3** (2026-11-29) adds the **departed names**: public key + display name of members a roster dropped (since format 4, revision 5, the name the phone shows for them, never a nickname), kept while a held (current or kept superseded) version still lists the key, so their queued messages and leaving notices show that name and member id after the advance (≤ 64; pruned on install and at unlock). Formats 1 and 2 still read (the new fields take their defaults: last send = invite creation, announce 0, no intents, count 0, no departed names) and are rewritten as format 3 on the next commit |
  | `grp_v2i:<groupId>:<contactId>` | A received invite parked for consent, or the tombstone of one the user declined (same key, same 7-day lapse) |
  | `grp_v2c:<opId>` | A create in flight (≤ 8): caps, member key pair and minted inbox chosen before the first request |
  | `grp_v2a:<opId>` | Abandon marker of a create that must not be finished later (`createOrAbandon`) |
  | `grp_v2l:<groupId>` | The relay half of a leave whose local delete is done (finding D02, 2026-12-01; contract 7.2): `GroupV2LeaveObligation` = `kind|n|args…|m|inboxId|readCap|…`: kind `L` (args: own slot, -1 = no relay leave owed, and member capability) or `D` (args: the current admin capability, then a pending rotation value, then the kept handed value, each tried in that order), then the inboxes to delete. Unlock deletes a record still marked `LEAVING`/`DISSOLVING` locally (no transport needed); an accept of the same group first finishes an owed obligation (else `RETRY_LATER`); its inboxes stay on the push surface (`groupV2InboundInboxes`) until it is done. Written before the group's rows and record are deleted, deleted once the relay answered the leave / dissolve. NOT matched by `isGroupV2ResidueForGroup` on purpose (it must survive the group's purge) |
  | `grp_v2nick` | No longer written (revision 5 has no nicknames); a value left by a pre-release build is ignored |
  | `grp_v2tg` | "A contact was gained" (contract 6.3), a fresh random value per gain: the sweep turns it into a per-group owed tag re-send (`tagsOwed`, record format 5; format 4 still reads as not owed) and deletes it only when every group took it (a record that cannot be read just now has not) and only if it still holds the value it read (a gain written meanwhile stays) |
  | `grp_v2lf:<groupId>:<inboxId>` | Until when a lease this phone took on that delivery inbox of a group it is OUT of may still hide blobs at the relay (decimal ms, review 7baa237): a re-accept does not delete the inbox before. Written when the lease is taken, put back / dropped when it is settled, dropped at unlock once passed, purged with the group |
  | `grp_v2ul:<groupId>:<inboxId>` | Until when a lease that an unread look (`absorbSilent`) took on that delivery inbox of a group this phone is IN may still hide blobs from a peek (decimal ms, 2026-12-01). Written BEFORE the leased retrieve (its answer and the release often come after a lock has closed the vault and dropped the transport). One note per inbox, not per look (review of 36a882e, 2026-12-02): a look that begins while an earlier look's note still runs remembers that deadline. Deleted when the relay answered the settlement of a look that left queued a message it opened as one that is shown (the peek, and its loud count, then show it by themselves); any other settled look (it took only tags / asks, was served nothing, or left only blobs it could not open yet, such as a quiet blob behind a newer roster, review of 7cb6f088) puts the earlier deadline back while it runs and deletes the note otherwise; so does a settlement after a failed commit, a failed chain copy or a fetch without blob ids. A look whose lease answer served only blobs it took (tags / asks / next keys / drops, nothing left queued) settles the note in that same way BEFORE its acknowledgement goes out (2026-12-09): that lease hides nothing that is ever shown, whether or not the relay gets the acknowledgement. Kept when an attempt's answer was lost before a later attempt answered, and when blobs came without a usable token. Deleted when a screen drain of the group runs, at unlock once passed, purged with the group. Decides a dot only: while it runs, a peek of 0 on that inbox, and a look that left nothing showable, keep the group's dot |
  | `grp_v2tw` | End of the random 10–60 min gap between two spaced tag posts (contact-gain re-sends and answers to asks, decimal ms), written before the post; deleted once spent with nothing owed. Names no group or contact |
  | `mig_g2rot`, `mig_g2rot_done`, `mig_g2rc:<inboxId>` | Post-move read-capability rotation of the delivery inboxes (below) |

  Values are base64 of a strict binary layout (magic, format byte, explicit lengths, no trailing bytes); decoders never
  throw. **The commit point of every step is ONE `putMeta` of `grp_v2s:<groupId>`** (`GroupV2Store.putGroup`): no
  multi-key transaction is relied upon for `_meta` on either platform, so a kill between two writes can never leave a
  half-applied roster or a chain behind a message already posted. A read is four-valued (`Absent`, `Unreadable`,
  `Corrupt`, `Present`): an unreadable read is never treated as "no group" (`hasGroup` answers true on failure), a
  corrupt record is left untouched. The existing screens see relay groups through ordinary `GroupRecord` /
  `GroupMemberRecord` rows that `syncRows` keeps in step (member id = first 16 hex characters of SHA-256 of the member
  key; `epoch` = roster version). **Order:** a new group is written record first, rows second; a deleted group rows
  first (the vault's `deleteGroup` purges the record in the same transaction), record last. Rows without a record would
  look like an old-style group to the v1 code. The record holds key material exactly as `dr/` does: inside the vault,
  nowhere else, and no log line carries an identifier, capability, key or nickname.
- **Every multi-step relay flow is written ahead and resumable** (`resumePending`, idempotent): create (caps, member key
  and minted inbox before `POST /group`), invite (join token before the reservation), accept (member key, member
  capability and minted inbox before the join, then the `g2join`), roster commit, hand-off, leave (status `LEAVING`, then since 2.0.2 the `grp_v2l:` obligation and the local delete
  BEFORE the relay call: contract 7.2) and dissolve (status `DISSOLVING`, then the same, since 2.0.2; before that
  `LEAVING`/`DISSOLVING` before the relay call), admin self-heal. Capabilities and join tokens are client-chosen
  (plan D14), so every mutating relay call can be repeated after a lost answer. A create the UI reported as failed is
  abandoned, never finished later: the marker exists from before the op is chosen until the call ends, and whatever is
  left at the next sweep is abandoned (record removed, minted inbox deleted at the relay).
- **Key hierarchy (contract 3).** One X25519 **member key** per member per membership (a re-accept after a removal makes
  a new one). **Pair key** of two members: `HKDF(X25519, salt = groupId, info = "run-grp2-pair" ‖ min(pub) ‖ max(pub))`,
  with sub-keys `Kwrap`, `Ktag`, `Kho`; a member's pair key with itself wraps the author's own copy. A fresh 32-byte
  **group secret** per roster version, wrapped (through a per-roster content key) to every member under `Kwrap(admin,
  member)`. Per-sender **chains**: `CK0 = HMAC(GS, "RG2C" ‖ u32(version) ‖ u8(slot))`, `MK(i) = HMAC(CK(i), 0x01)`,
  `CK(i+1) = HMAC(CK(i), 0x02)`; on install every member's `CK0` is derived and the group secret erased. A message is
  AES-GCM under `MK(counter)` plus one 16-byte tag per other member, `HMAC(Ktag(sender, recipient), …)` over the header
  and `SHA-256(ciphertext)`; a receiver checks its own tag in constant time **before** touching chain state (the type
  system enforces it: only the tag check constructs a `GroupV2VerifiedMessage`). Skipped keys: ≤ 256 per chain, 48 h;
  a gap of 257 to 65 536 advances without storing; a larger gap drops the blob. **Window:** superseded versions keep
  their receive chains (the own send chain is erased) for **48 h** after they were replaced, at most **32** of them,
  oldest first (`GroupV2ChainState.PREVIOUS_KEEP_MS` / `MAX_PREVIOUS_VERSIONS`); `unlock()` prunes. No Double Ratchet
  and no member-key refresh in this phase: keys move forward per message, and only the next roster (a membership
  change, or the admin's 7-day renewal, plan D8) starts all chains afresh.
- **Roster acceptance and the stepwise advance (contract 3.1, 5.2).** Acceptance parses strictly, needs a version above
  the held one, opens the own wrap (whose associated data covers `SHA-256` of the body ciphertext, so a member cannot
  swap the body), and accepts the author only if it is the pinned admin or is reached from the pin through hand-off
  records, verifying this phone's own tag on each; the member list must hold the own slot with the own key and the
  author, member keys must be distinct. A rejected roster changes nothing. `advance()` always asks for **held + 1**
  (`GET …/roster?version=`); the relay serves the lowest version it holds at or above it; each accepted version is
  installed **and committed on its own**, even when the next step supersedes it at once, so queued blobs of every
  version in between open and a kill resumes from the last committed version. A rejected step is skipped once by
  trying the newest roster directly; only a rejected newest roster marks the group `NEEDS_INVITE`. A joining member
  (held 0) walks from version 1, passing over served versions it cannot accept (no wrap, or an earlier holder's wrap of
  its slot), until one accepts or the roster is empty (not added yet). **A relay reporting a version below the held one
  is never followed:** a member sets `relayBehind` and its sends answer `WAITING_FOR_ADMIN`; the admin commits a fresh
  roster above both versions for the slots the relay still has and lists the rest as "needs a new invite".
- **The 32-version rule (contract 5.2).** A phone never installs a version that would push a kept version out while
  blobs may still wait in its delivery inbox: peek above zero or unknown, or a lease answer lost (or a lease of ours not
  confirmed settled) within the last 70 s (`LEASE_EVICT_GUARD_MS`, RAM: the relay's default lease plus margin; a relay
  configured with a longer lease, up to RELAY_SPEC 3.3's 3 600 s, can still lose kept keys here when the window is full
  — residual, review 7baa237, because the longest lease would hold every send's roster advance back for an hour). Such a state-driven advance (refresh, a `409` on a post) or admin commit is DEFERRED
  (`DRAIN_FIRST`, `advanceDeferred`), and the façade drains and retries. A drain advances only as far as the blob it is
  opening, so reading in order never waits. A removal and an admin self-heal are not deferred (contract 5.4 lists the
  loss this allows). **The façade never drains a relay group on its own** (review S-M1, 2026-11-28): a drain
  acknowledges, and items held only in a RAM screen buffer burn with the session. A deferred step (`DRAIN_FIRST`,
  `advanceDeferred`) is reported as not done; the conversation screen's own drain (show, persist, acknowledge) makes
  room and the next attempt goes ahead. Only the old `pollGroupIntoBuffer` screen path still drains at once, for the
  screen that takes the items straight away.
- **Admin commit order.** Seal version held + 1 → write it ahead as `pendingRoster` (one commit) → `PUT` the identical
  bytes on every retry → after the `200`, install by **accepting the phone's own blob** (so no chain start is ever
  written ahead) and clear the pending record in the same commit. `409 version` follows the relay's roster; `409 slot`
  drops that slot and seals again; a generic `404` first tries the kept capability (5.3), then decides removed /
  needs-heal. The admin's sweep (`adminRefreshLocked`) adds reported joins whose slot is joined, drops members the relay
  no longer lists, re-rosters on `stale`, renews every 7 days while online, retires lapsed reservations, and repairs a
  relay that is behind. An admin whose own delivery inbox was lost heals itself (mint, reserve, join, commit a roster
  with the new own slot), written ahead step by step in `heal`.
- **A removal is a durable intent (review S-M3, 2026-11-28).** `removeMember` first commits the member's public key
  to `removals`, then seals and PUTs. Every roster this phone builds from then on leaves the member out: the resumed
  PUT, a roster rebuilt after a `409` or a refused PUT, the sweep's re-roster, a heal, a renewal. The intent is dropped
  only when an installed roster no longer lists the member (also when the relay lost the slot and the sweep dropped
  it), or when this phone stops being admin. `OK` = committed now; `PENDING` = the intent is durable and the sweep
  finishes it (the façade reports both as done). The member list (`memberNames`) stops listing the member at once, but the admin's group info shows the member as "Being removed" until the roster is installed (G-01, below); a hand-off first
  finishes every open intent (`RETRY_LATER` until then).
  **No send under a roster that still lists the member (G-01, 2026-12-09).** Until the roster without the member is
  installed, the held roster still wraps for it. The admin's phone knows of the intent, so `sendLocked` first tries to
  finish it (`adminRefreshLocked`) and seals nothing while `removals` is not empty (`RETRY_LATER`: the text is shown as
  not sent, nothing is marked in flight). A text sealed before the removal and cut off by the app closing is never
  posted at all (since 2026-12-09 no bytes are kept to post; it counts as "may not have been delivered"), so the old
  resume-time hold is gone with the re-post. Texts and screenshot notices alike. The limit that stays: the OTHER members' phones do not know of the intent before the
  roster reaches them, so their texts still reach the member until then (`GroupV2PendingRemovalSendTest`).
  The admin's group info lists such a member as "Being removed" (`membersBeingRemoved`, dimmed, no actions) until the roster is installed; `memberNames` and the header counts keep meaning "members who stay".
- **Send and receive persistence order.** *Send:* sealing advances the own chain; the chain state and an
  **in-flight mark** (`undelivered + 1`, a count: no bytes, no length, no time) go in **one commit before the post**,
  so a chain key is never used twice; the sealed bytes stay in RAM for this post call only (wiped after it) and are
  never written anywhere (message content is never persisted, owner directive 2026-12-09). A transport failure
  repeats the same bytes WITHIN the call; a `409` advances and seals again (≤ 3 rounds); a generic `404` is checked
  before anything is decided (state read with the member capability, then the admin capability, then a peek of the
  own inbox: refused ⇒ inbox lost ⇒ `NEEDS_INVITE`, answered ⇒ `REMOVED`). Whatever the outcome, the mark is lowered
  in the commit that follows the post, and the outcome is reported to the sender (refusals and transport failures as
  "not sent"). **No automatic re-post, ever:** a session that ends between the two commits (process death, lock)
  leaves the mark, which IS the durable report — the relay may or may not have taken the post, so the system note is
  "A message you sent may not have been delivered." (`SEND_NOT_DELIVERED`). **The report is durable** (review S-M4):
  every drain shows one `SEND_NOT_DELIVERED` per count, and only that drain's `commit()` lowers the count, so a lock,
  an eviction, a session end or an abandoned drain shows it again later. A post whose mark the vault refused to lower
  (the write after the post failed) is noted in RAM (a count per group, ≤ 64 groups, scrubbed with the session) and
  taken back out of the count by the next send, resume or drain of that group in the same session
  (`settleSendMarks`), so it is never reported; a session end before that is the remaining false-alarm case (it says
  "may not", which stays true). **Legacy records:** a build before 2026-12-09 kept the sealed bytes of a send in
  flight in the record's "pending posts" slot (≤ 8). The slot keeps its place and format numbers (no format change):
  this build always writes it with count 0, so an older build that reads a newer record (device move back, downgrade)
  sees "nothing pending" plus the count, and shows the count as its "not delivered" note — nothing is misparsed. A
  non-empty slot written by an older build still reads (strict layout checks unchanged): the decoder wipes the bytes
  and adds each post to `undelivered` (RAM `legacyPosts`), and `GroupV2Manager.unlock` — run at every unlock for
  every group, whatever its status, without a transport — rewrites the record at once, so the bytes leave the vault
  at the first unlock of the new build. Such a post is never posted. Both platforms open the vault with
  `PRAGMA secure_delete = ON` (`DatabaseManager` init, `IosVaultDatabase` init), so that `INSERT OR REPLACE` of the
  `_meta` row zeroes the old cell and the overflow pages it frees as they are freed; the rollback journal holds the
  old (encrypted) page images only during that commit (Android DELETE journal, iOS TRUNCATE with
  `journal_size_limit=0`, RUN-02). File-system and flash blocks below SQLite are not erased (RUN-02 residual (b)).
  The façade repeats a send only after a deferred advance (nothing was posted); any other retry could duplicate a
  post whose answer was lost. *Receive:* a leased
  retrieve of the delivery inbox is opened against a **copy** of the chain state; on a screen drain the messages are
  shown first, then `commit()` re-applies the processed blobs to the live chain state, persists (one commit), and only
  then acknowledges them (`POST /ack`); `abandon()` releases the lease. A blob of a newer version advances to that
  version and is opened again; if still not held the drain stops and the rest is released, not acknowledged. Dropped
  blobs are acknowledged. **Messages are never written to the vault**; only chain state is.
- **Re-sends (review S-H2, 2026-11-28).** Invite, join and decline are no longer sent once only. The admin re-sends a
  `g2inv` at once when the same contact is added again, and from the sweep while the relay reports the slot reserved
  (back-off: due when the time since the last send is at least the age of that send, clamped to 15 min … 24 h;
  `lastSentAt` per invite). A joiner whose slot reads joined but that no roster lists re-announces its `g2join` on the
  same back-off (`lastAnnounceAt`). Receivers: a repeat of an accepted invite (same join token) is ignored; a declined
  invite becomes a tombstone under its own invite key and a repeat re-sends the decline without prompting; the façade
  lets a repeat past the per-contact invite rate limit uncharged (`isRepeatInvite`).
- **Accepting an invite (review K-L1 / K-L2, 2026-11-28).** The accept takes the card the user tapped
  (`GroupManager.acceptRelayGroupInvite(groupId, inviterContactId)`; a blocked inviter is refused). Only that invite is
  removed: if it was a forgery by a contact who knew the group id, the join is refused and the admin's real invite is
  still there. The one-argument `acceptInvite(groupId)` accepts only when exactly one card for the group is shown
  and otherwise answers false. A group record that reads but does not decode is never written over (accept and create
  refuse and leave the bytes).
- **Hand-off.** A hand-off tag exists only for members of the hand-off roster, so an invitee joining later could not
  follow it: the hand-off first withdraws every unanswered invite and lets the admin's refresh take answered ones into
  a roster (review S-M6); `INVITE_OPEN` now only means that could not be finished yet. The outgoing admin writes one tag per other member
  under `Kho`; later admins copy the newest 8 records. The capability travels inside the body wrapped under
  `Kwrap(old, new)`; the old admin's state drops it on install; the new admin chooses a replacement and rotates it at
  the relay (2.10) **before any other admin call** (`usableAdminCap` / `finishRotation`; a lost rotation answer is
  settled by a state read with the new value), and keeps the handed value until its own next hand-off, to recover
  after a relay roll-back past the rotation (5.3). An admin cannot leave while other members exist
  (`MUST_HAND_OFF`); a sole admin's leave dissolves the group. The hand-off-then-leave path treats a pending hand-off
  as not done and does not leave yet.
- **How v1 code is kept away from relay groups.** Every v1 enumeration and lookup in `GroupManager` goes through
  `GroupV1VaultView`: relay groups are invisible to it (no pairwise roster, unresolved-member polling, buffering, unread
  tally or redrive) and a v1 write of their rows throws `RelayGroupWriteRefused`. `GroupV2Presence` answers "is this a
  relay group?" from the record key, three-valued, caching only positive answers; an unreadable answer routes to
  NEITHER path, and a received item whose group kind cannot be read is held in RAM (bounded, TTL-limited, scrubbed with
  the session) and replayed when the answer comes, because by then its ratchet step is already persisted. An
  old-style control or a pairwise group text naming a relay group is dropped.
- **Purge lists.** `deleteGroup` (both actuals and `InMemoryVault`) purges `grp_v2s:<groupId>` and every
  `grp_v2i:<groupId>:…` in the same loop and transaction as the group-meta classifiers (`isGroupV2ResidueForGroup`).
  `deleteContact` purges the invites that contact sent (`isGroupV2ResidueForContact`); records that merely name the
  contact are rewritten by `GroupManager.forgetContactInRelayGroups` (both platforms, after the local delete): open
  invites to it are withdrawn at the relay, contact links and the inviter reference are dropped, in-flight creates lose
  it. Membership itself does not depend on the pairing and stays. Relay groups write no `group_admin:` record and no
  decline token; a leave or local delete removes the record and rows entirely, while a group the phone was removed from
  stays (status `REMOVED`, keys and history kept) until the user deletes it. Any new relay-group key must be added to
  `isGroupV2MetaKey` and the right classifier.
- **Device move.** `grp_v2*` travels under the existing `grp_` allow prefix of `MoveMetaPolicy`. Delivery inboxes are in
  `allPushableInboxes`, so the old phone deregisters them before the freeze. On the new phone `GroupV2MoveRotation`
  rotates the read capability of every member and healing delivery inbox (they have no `inbox_ids` row, so the
  ordinary pass skips them): seeded once per import, and only from a COMPLETE inventory (review b6d61a4: a failed key
  scan or a record that cannot be read just now writes no `mig_g2rot_done`, the next pass tries again; a record that
  does not decode is accounted for, and is left out of the admin-rotation worklist so it cannot block the others).
  Because the iOS SQLite bridge answers a failed query with an empty or shortened result instead of an error (review
  7baa237), the inventory must also list `mig_imported` (the key just read), every group row whose `grp_v2s:` record
  reads must be in the scan, and two passes must see the same inventory (`mig_g2rot_inv`, a fingerprint) before it
  seeds. A rotation refused with both the old and the new capability is re-probed with the new one (a timed-out PUT
  may land between the probes) and retired only once its PUT is at least 10 minutes old (the marker holds the only
  copy of the new capability); an attempt still unresolved goes to the back of the queue so it never starves the ones
  behind it; new value written to `mig_g2rc:<inboxId>` before the relay call,
  the outcome decided by peeking with the new and the old value, written back compare-and-set
  (`GroupV2Manager.replaceReadCap`), at most 4 per pass, never while frozen. Host and transport answer nothing while the
  vault is move-frozen. **Admin capability (review K-M1, 2026-11-28):** in the same once-per-import seeding, before
  `mig_g2rot_done` is written, every group this phone administers gets a fresh admin capability written ahead
  (`adminCapNew`) and rotated at the relay (2.10) at once or before the next admin call, so the old phone's frozen copy
  can no longer reserve slots or commit rosters. **Residual:** the old copy's member capability and member key stay
  valid. The relay has no call to replace a member capability, and a new member key needs a roster entry the member
  cannot ask for, so whoever extracts the old vault can, with the relay's help, read later rosters and messages, and can
  post as the user (the real phone's next posts are then dropped as repeats) until the user is removed and invited again
  (contract 5.4).
- **Push, peek and background work.** Delivery inboxes are added to `allInboundInboxes` / `allPushableInboxes`
  (`groupV2InboundInboxes`, read straight from the vault), so they get push registration and the wipe-time and
  move-time deregistration. Posts carry no `X-No-Push` (except kinds 4, 5 and 6: contact tags, asks, next keys), so every shown post wakes every recipient with push on. A delivery
  inbox carries only its group's messages, so the unread dot is its peek count: one batch peek of all delivery inboxes
  per unread sweep (single peeks as fallback). The iOS push wake peeks them (`peekRelayGroupInboxesPending`) and,
  within the wake's remaining budget and only when the group's lock is free (`absorbSilentNow`, one lease attempt),
  takes contact tags / asks off a member inbox before counting (the unread step uses the same non-waiting
  `absorbSilentNow` and never waits for a group's lock. Since 2026-12-01 it sets the dots from the peek FIRST and lets
  the absorb only correct them: a member IN the group whose inbox could not be looked at — busy group, no answer, a
  session that ended inside the lease or its release — shows the plain peek count, and a tag / ask counted that way is
  the accepted cost until a look succeeds or the group is opened; a phone OUT of the group still gets no dot for an
  inbox it has not looked at, never the raw peek count. The connect-time prime takes no lease at all — both platforms
  publish the group dots only when the prime has returned — so the first sweep of the session does the absorb.
  **The loud count (2026-12-03, production 2.0.4: a group lit at launch by a friend's tag post alone).** A peek
  answer may carry `"loud"` next to `"pending"` (RELAY_SPEC 3.5 / 3.6): the visible blobs posted WITHOUT
  `X-No-Push`. Kinds 4, 5 and 6 are the only group posts sent with `X-No-Push` (`postSilentLocked`) and exactly the
  kinds `isSilentKind` never shows; kinds 1, 2 and 3 go without it. `MessageManager`
  parses it (`BatchPeekOutcome.Counts.loudByInboxId`, `peekInboxRefCounts`; `byInboxId` / `peekInboxRef` keep their
  meaning): only a JSON integer token (`0` or `[1-9][0-9]*`) with 0 ≤ L ≤ pending counts, anything else (an older
  relay, a string, a fraction, an exponent, a sign, a leading zero, a negative or too large value, a `status` item) is "not known". With L known for a member inbox IN the group
  (`GroupManager.loudDot`), the dot is `min(L, remembered look's showable)` from the first moment, at the prime too,
  no lease; the unsettled-look floor (`heldUpByUnsettledLook`) applies to that result, because a leased blob is in
  neither number. The look still runs on the same trigger as before (it takes tags / asks / next keys off and
  applies them: names get linked that way) and its answer can only lower the dot: `loudAfterLook` = `min(showable,
  L + arrivals)`, arrivals = `queued + taken − pending` (`GroupV2Left.taken`), so a message that came between the
  peek and the lease still counts, and an ask queued behind a shown message (which the look leaves and counted) no
  longer does. OUT of the group L only lowers: with no remembered look, L = 0 is 0 and any other L leaves the last
  dot, so blobs that need a roster this phone can never fetch bring no dot back. A heal inbox or a member inbox
  while joining / leaving takes L instead of the plain peek. The iOS push wake counts L (or `min(L, remembered
  look)`) in the group and takes no lease inside the wake's budget; out of the group it looks as before, and a look that answered in the wake counts
  `loudAfterLook` (L from before the look never caps it again: a message whose lease ran out, or that arrived, after
  the peek still counts; review of 7cb6f088). No `"loud"`: every rule above this paragraph, unchanged (`GroupV2UnreadDotSessionTest` still pins it).
  Residuals: a member that posts a text WITH `X-No-Push` gets no dot for it (a modified client only; the text is
  shown when the group is opened); a quiet blob that leaves the inbox while a loud one arrives inside one look can
  hide that arrival until the next sweep; the relay could already lie about the dot by withholding or forging
  blobs. Tests: `GroupV2LoudPeekTest`, `PeekLoudParserTest`.
  **A peek older than the read cannot bring a group dot back (2026-12-06; the group sibling of the contact-dot
  read-stamp guard above).** `ReadStamps` (renamed from `ContactReadStamps`: one counter, a separate group map) is
  stamped by both platforms' `markGroupRead` BEFORE they clear the dot and by `GroupManager.markGroupRead`, which every
  group poll calls after its drain. `refreshRelayGroupUnread` reads the counter before the round's peek;
  `setRelayGroupUnread` and the look's `correctRelayGroupUnread` (under `v2UnreadLock`, where `markGroupRead` removes
  the entry) do not write a sum above 0 for a group read after that stamp — the read's clear stands, a 0 still
  writes, and the next round (peeked after the read) lights a message that arrived later. The arithmetic (loud count,
  look floor, unsettled-look floor) is untouched: only an out-of-date answer is dropped. Both platforms' whole-map
  group publishes (sweep, in-round peek, prime done, shown elsewhere) read the counter before computing
  `groupUnreadCounts()` and write through `ReadStamps.keepCurrentGroupDots` (Android inside the dot lock, iOS on main
  via `currentGroupDots`): a group read in between keeps what is shown (no dot). That map also holds LOCAL terms
  (buffered own items, unseen screenshot notices, the v1 tally and presence bump); they are not swallowed, only
  deferred: anything still unread is in the next map, computed after the read. Tests: `GroupV2UnreadDotSessionTest`
  (read-stamp cases), `GroupReadStampWiringSourceTest`.
  Production report 2026-12-01: a lock clears every dot, so "keeps its last dot" meant no dot, and a prime cut inside
  the absorb published nothing and left a lease that hid the message from the next session's peek for the relay's
  lease time — a definite 0, and nothing on the phone remembered the lease (the manager and its lease ledger are per
  session, the `grp_v2lf` fence is written only out of the group). So a look in the group is now noted in the vault
  BEFORE its lease (`grp_v2ul:<groupId>:<inboxId>`, a request's timeout plus the relay's DEFAULT lease plus margin,
  `LOOK_NOTE_MS` = 130 s; until 2026-12-02 the longest lease plus a minute): while that note runs, a peek of 0
  keeps the dot in every following session, until a later look settles (the relay shows the blobs again) or a screen
  drain of the group runs (opening the group clears the dot; the hidden blobs come with a later poll or raise the dot
  again through the plain peek). Costs: a dot for a tag / ask the prime counted or a cut look hid, until the next look
  or until the group is opened; up to 130 s when a look that held tags only was cut BEFORE its lease answer arrived (a later
  look that again takes only tags does not end that sooner). Until 2026-12-09 a cut after the answer cost the same:
  production report 2026-12-08, the app was closed while the acknowledgement of tags was under way, the relay's
  answer came 0.16 s after the session had ended, and the unlock 55 s later lit a dot on a group with nothing to
  read. The lease answer already says what the lease can hide, so a look that took every blob it was served now
  settles its note before the acknowledgement is sent (`absorbSilentLocked`; a blob left queued, or an attempt whose
  answer was lost, keeps the old rule). Tests: `GroupV2UnreadDotSessionTest`
  (`aLookCutWhileItsAcknowledgementOfQuietBlobsIsUnderWay_leavesNoDot`,
  `aLookCutWhileItsAcknowledgementIsUnderWay_keepsTheDotOfAMessageItLeftQueued`). That last cost was 61 min while the note ran for the
  longest lease, and the dynamic device run of 2026-12-02 met it on three phones of five in one day (the app closed a
  few seconds after a join, inside a look that held contact tags only): a dot that opened an empty group. The note
  decides a dot and nothing else, so it now runs for the default lease (60 s) plus the 60 s a request may be under
  way before the relay serves it and starts that lease (the note is written before the request; review of 93e7c55)
  plus 10 s. Residual: on a relay configured above 60 s (`RETRIEVE_LEASE_SECONDS`), a message that a
  cut look still hides has no dot from the note's end until that lease lapses and the plain peek counts it again.
  Review of 36a882e (2026-12-02), five rules on top: (1) the note belongs to the inbox, not to one look: a later look
  that settles its own lease but leaves nothing queued — a tag / ask arrived while the cut look's lease still hid the
  message — puts the earlier deadline back instead of deleting the note, and the sweep gives such a look the same
  floor of 1 as a peek of 0; a look that leaves a blob queued still deletes it. (2) On the retrying look
  (`absorbSilent`, the one an accept uses) an attempt whose answer was lost keeps the note whatever a later attempt
  answers: the relay may have leased for the lost one, and the next is then served an empty inbox. (3) Blobs served
  without a usable token (`RelayGroupApi.lease` reports a token that does not parse as none) keep the note: they
  cannot be released, and nothing says the relay holds no lease. (4) Both platforms read the dots only when the sweep
  has returned, so the sweep now tells them when the peek's dots are set and before the first look
  (`GroupManager.onRelayGroupUnreadPeeked`; `RunViewModel.startControlPoll` and `AppState.startControlPoll` publish
  `groupUnreadCounts()` there under their session gate). (5) A look that answers writes its own group's dot only
  (`correctRelayGroupUnread`); the round's peek is not written a second time, so a group the user read while another
  group was being looked at does not get its dot back from the old peek. Pinned in
  `GroupV2UnreadDotSessionTest`); a blob that would be shown is released at once and counted, never
  acknowledged. Every lease this phone holds on a delivery inbox — an absorb's, or a screen drain's while it is open and
  after an abandon whose release went unanswered — is tracked per inbox and token until the relay confirms it settled
  (or the lease lapses): a re-accept that peeks the old inbox answers `DRAIN_FIRST` instead of deleting blobs it never
  saw, and no kept version is evicted for them (reviews 2026-11-30 and b6d61a4). For that destructive re-accept, an
  unconfirmed lease counts for the relay's LONGEST lease plus a minute (`LEASE_UNKNOWN_MS`, 61 min: RELAY_SPEC 3.3
  allows up to 3 600 s and the answer does not say which), and a lease on an inbox of a group this phone is out of is
  also written to the vault (`grp_v2lf:<groupId>:<inboxId>`, the end time), so a lock or app exit before the
  settlement does not forget it (review 7baa237). "Settled" means the matching item of
  the `POST /ack` answer says so (RELAY_SPEC 3.4 answers 200 even when an item failed); out of the group, an absorb that found only never-openable blobs says
  so (`unreadableLeft`), so such a re-accept needs no screen drain. Both count what may still be SHOWN (`GroupV2Left.showable`):
  a phone that is out of the group (removed, needs a new invite) cannot fetch a newer roster, so a blob that needs one
  is never opened; it stays queued until its TTL (released, never acknowledged: review S-H1, "removed" may be a relay
  that lost its groups for a while) and is not counted, or the row would keep a dot that opening the group cannot
  clear (found by the dynamic phone run of 2026-11-30). The last absorb result is reused while the queued count and
  the in / out-of-the-group state are unchanged, keyed by delivery inbox id (a re-accepted group has a new inbox) and
  forgotten when a drain of the group commits. Every kind 4 after a membership's first — contact-gain re-sends and
  answers to an ask — goes out one group per random 10–60 min gap (`serveOwedTags`, contract 6.3; a group whose
  introduction just finished goes first). The gap holds back only the OTHER groups: the group served last (RAM;
  unknown after a restart or lock, when the gap holds every group) may post again during it, and its new gap end is
  never earlier than the running one; kinds 4 and 5 carry time 0 and kind 4 a per-post nonce. A finished group
  introduction links no member key (only a matching contact tag does): the offer's member key is the admin's claim
  (review 2026-11-30). A group offer is taken and kept only from the contact linked to the group's admin, for a group
  this phone holds; a parked invite admits none; the group side is asked again when the user approves, after the
  accept's slow mint, and before a staged accept is re-sent (review b6d61a4). An admin's removal or hand-off names the
  selected member by member id and is resolved to its key under the group's lock, so a slot reused meanwhile never
  turns it onto the replacement (`removeMemberById` / `transferAdminById`; review b6d61a4). Two parked relay invites for
  one group are two cards (`GroupInvite.inviteKey`), and a decline names the inviter. Android's push services post the generic banner without any peek. Resume, admin duties, the move rotation and invite refresh run on their own launcher, single-flight, at most
  once per 45 s, after the v1 control sweep, so a slow relay never holds v1 work.

### Skipped ratchet keys expire; the responder's legacy fallback is counted (2026-09-08)

- **Skipped keys expire.** Skipped Double-Ratchet message keys (out-of-order delivery) used to sit in `dr/<id>/text` for the life of
  the pairing, bounded only by a 1024-entry cap — so a relay withholding blob *k* while delivering *k+1* left `mk_k`
  at rest forever, decryptable from a later vault open. Now: `SER_VERSION` 3 stamps each skipped entry with its
  creation time; entries older than `SKIPPED_KEY_TTL_MS` (24 h) are pruned on every load and every decrypt (a future
  stamp is never treated as expired — fails toward keeping a key, never toward message loss); `dhRatchet` flushes the
  skipped keys of any chain two or more DH steps back (the just-retired chain is kept for the in-flight case);
  `MAX_SKIPPED_STORE` is 128 (legacy blobs up to 1024 are still READ, then trimmed and re-persisted — rejecting them
  would have re-bootstrapped the pairing). v1/v2 blobs deserialize with `loadedAt` as the stamp; migrate-on-write.
  Every evicted/expired/consumed key is `secureWipe`d. A load that dropped entries is persisted immediately by
  `RatchetManager` so dead keys leave the VAULT, not just RAM. **…and a quiet conversation is swept at unlock
  (2026-11-15, plan G1).** That persist only ran on a `loadOrInit` — the read-only probes prune in RAM only — so a
  pairing that went silent kept its expired keys at rest until its next message. `RatchetManager.sweepExpiredSkippedKeys`
  (via `MessageManager.sweepExpiredSkippedKeys`, every contact's `dr/<id>/text`) now runs once per unlock, off Main,
  started by the session's FIRST `MessageManager` (Android `RunViewModel.startSkippedKeySweep` from `wireRelayTransport`,
  armed in `onVaultOpened`; iOS `IosAppController.startSkippedKeySweepOnce` from `connectTor`/`connectDirect`, armed in
  `adoptOpenedVault`) — not on a transport restart, and not before a manager exists, because it must share that
  manager's ratchet lock with the drains and sends. Per contact, under the lock: a live uncommitted advance ⇒ skipped
  (a write would move the store fingerprint and `commitPending`'s compare-and-swap would discard the screen's ticket;
  stale tickets are not expired here); absent blob ⇒ skipped (NEVER `loadOrInit`, which would fresh-init from the pairing
  secret); undecodable blob ⇒ skipped (no write, NEVER `onCorruptReinit`, which clears `dr-rxlock`/`dr-on`); otherwise a
  direct `store.load → deserialize → persist`, written ONLY if the load dropped keys, or if a pre-v3 blob still holds
  unstamped skipped keys (stamped "now" on every load, they would otherwise never age out — migrate-on-write). The write
  is a compare-and-swap against the loaded bytes and re-checks the session first; the transient ratchet and blob are
  wiped in a `finally`; one contact's failure never stops the others; the log line is counts only. Refused on the old
  phone of a move (freeze gate). Teardown: Android cancels the session slot before the vault closes; iOS `lock()` cancels
  the scope first and `emergencyWipe()` cancels the sweep right after the key deletion, before the table wipe and unlink.
  No periodic re-run: a session ends at every background/lock (Android tears the whole session down on `onStop`; both
  platforms auto-lock), so a key that expires mid-session leaves at the next unlock or the next use of that ratchet.
  Known residual: a session that stays unlocked and in the foreground for more than a day keeps a quiet pairing's
  expired keys until it locks. **Downgrade skew:** an older build reading a v3 blob
  hits `onCorruptReinit` and re-bootstraps over legacy — self-healing, same shape as the v1→v2 bump. ("v3 blob" here
  is `DoubleRatchet.SER_VERSION` 3, the serialization format — unrelated to the one-time "v3" bootstrap below, whose
  states serialize in that same format unchanged. For a v3-BOOTSTRAP contact the sweep's "absent/undecodable ⇒
  skipped, never `loadOrInit`, never `onCorruptReinit`" is exactly the no-fresh-init rule.)
- **The legacy fallback is counted (legacy contacts only).** A v3 contact never falls through: a send that cannot use
  the ratchet fails, and `dr-legacyfb` is never written for it. For a legacy contact: a responder with no sending chain falls through to the static envelope silently and without bound, so a
  relay dropping every ratchet blob to it could pin one direction on no-forward-secrecy (cost: a total, permanent
  blackout of the initiator's messages — conspicuous). The fallthrough is now COUNTED:
  `dr-legacyfb/<contactId>` (in `ratchetMetaKeysForContact`) increments per consecutive legacy fallback, clears on the
  first landed ratchet send, and `forwardSecrecyStalled(contactId)` (threshold 8) drives the conversation-screen
  notice on both platforms. A non-constant wire tag was NOT adopted (a per-pairing constant prefix
  is learned from the first repeat and risks a wire-format skew for thin gain).

### Superseded vault state must not survive in the SQLite journal: rollback journal on BOTH platforms (RUN-02, 2026-11-12)

- **The finding (external review RUN-02, High, iOS).** The Double Ratchet state (root key, DH private key, chain keys,
  skipped message keys) is ONE `_meta` row (`dr/<id>/text`) replaced on every step. iOS opened the vault in WAL mode
  (`SwiftDatabaseBridge.open` ran `PRAGMA journal_mode=WAL`) with no `wal_checkpoint`, `journal_size_limit` or
  `wal_autocheckpoint` policy anywhere. In WAL mode every committed version of a page stays in `run.db-wal` until a
  checkpoint RESETS the log — and a reset only rewrites the log from the front, so older frames survive in its tail.
  `secure_delete` does not reach WAL frames. An image of db + wal taken while the vault is open (or after an unclean
  exit, which leaves the WAL in place), plus the CURRENT db key obtained later, lets an attacker truncate the WAL to a
  frame prefix, open that earlier committed view and read a chain key the live ratchet had already deleted — i.e.
  decrypt recorded ciphertext the forward-secrecy claim says is gone. Reproduced by the auditor on SQLCipher 4.19.0;
  `VaultJournalResidueTest`'s oracle re-runs the same prefix rebuild against Android's build of it.
- **The mechanism: a ROLLBACK journal, not WAL + checkpoints.** A rollback journal holds the page PRE-images of the
  transaction IN FLIGHT only — that is the LAST COMMITTED state, never an older one — and is emptied at commit (TRUNCATE:
  truncated to 0 bytes; DELETE: unlinked). After a crash mid-commit the hot journal again holds the last committed
  state, which the next open restores as current. So at no instant does the file set + current key yield a state older
  than the latest committed one. WAL + a `wal_checkpoint(TRUNCATE)` after every ratchet write was the alternative and
  is strictly worse here: between a commit and its checkpoint the MAIN file still holds the superseded state (with the
  new one only in the WAL), a checkpoint can return busy/partial whenever another connection holds a read lock, and a
  coalesced checkpoint keeps several generations. Per-commit I/O is comparable (both add ~2–3 fsyncs over plain WAL).
  `journal_mode` is never OFF or MEMORY (crash safety) and never PERSIST (it only zeroes the header and leaves the
  pre-images readable with the key).
- **iOS.** `SwiftDatabaseBridge.open` — after the key is proven, so the key PROBE (`iosProbeVaultKey`, same function)
  can never flip the file back to WAL — sets `sqlite3_busy_timeout(2500)`, `PRAGMA journal_mode=TRUNCATE` and
  `PRAGMA journal_size_limit=0`. TRUNCATE rather than DELETE because the 0-byte `-journal` keeps its inode, so the
  NSFileProtectionComplete + backup exclusion `protectDbFiles` sets on it persist (V-02: `iosProtectVaultDbFiles`
  reads BOTH back per existing file — the class from the attributes, the exclusion through a fresh NSURL — and
  returns OK / ABSENT / NOT_CONFIRMED per kind; one count-only line `V-02 vault file protection not confirmed:
  class=N backup=N files=N` when anything is not confirmed, never a failed open; a kind that did not read back is re-applied once and the outcome is queryable (stage 2, G3); it re-runs at every open and key
  probe; `VaultFileProtectionReport`); `iosPrecreateProtectedJournal`
  creates it Complete-class before SQLite first does (never over an existing file — that could be a hot journal; a
  0-byte journal is inert). Leaving WAL checkpoints and unlinks a `-wal`/`-shm` left by a pre-RUN-02 build or an
  unclean exit, at that open. `IosVaultDatabase` READS THE MODE BACK in `init` before any write
  (`enforceRollbackJournal`); `truncate`/`delete` is proof. Anything else — `wal` because leaving WAL needs the file to
  itself and got SQLITE_BUSY, an empty answer, a throw — arms `rollbackJournalUnproven`, runs a VERIFIED
  `wal_checkpoint(TRUNCATE)` (proven only on `busy == 0 && log == 0`; busy/partial is not done) and retries both at
  every write boundary: after a top-level `putMeta`/`deleteMeta`, after the OUTERMOST `withTransaction` (a mode switch is
  refused inside a transaction), after `rekey`, and before `close`. Boundary retries run with the busy timeout at 0
  (restored after) so a stuck retry costs a failed PRAGMA, not 2.5 s under the vault lock per ratchet write. Steady
  state (proven at open) issues nothing at the boundaries. Never fails an open. The busy timeout exists because a
  rollback journal makes a reader and the writer's commit mutually exclusive (WAL did not): the probe connection and
  the live one now wait briefly for each other instead of failing on SQLITE_BUSY — a probe that still fails answers
  `false`, which the `vlt_cn` rule ("both or neither ⇒ change nothing") already treats as non-actionable.
- **Android — not affected, with evidence.** `DatabaseManager.SecureDbHelper` passes `enableWriteAheadLogging=false`;
  in sqlcipher-android 4.19.0 `SQLiteConnection.setWalModeFromConfiguration` then applies
  `SQLiteGlobal.getDefaultJournalMode()` = `"delete"` on every connection (read from the AAR's bytecode; the WAL branch
  needs open flag `0x20000000`, which the helper sets only when that argument is true). Nothing in the app calls
  `enableWriteAheadLogging()` or sets `journal_mode`. So Android has always run a rollback DELETE journal; no code change,
  the `false` is now documented as load-bearing.
- **Interaction with the `vlt_cn` re-key.** `sqlite3_rekey_v2` rewrites every page in one write transaction. Under WAL
  the old-key page versions stayed in the log (and the main file) until a checkpoint — readable with the archived
  old key the rotation exists to retire. Under the rollback journal the pre-images (old key) exist only during the
  re-key's own commit. iOS now re-keys in the same journal mode Android always has (`RawKeyAdoptionTest` covers
  re-key on that mode on a real device).
- **Residual, stated plainly.** (a) An image taken DURING a write transaction gets the journal's pre-images = the last
  committed state, plus a partially written next state — never anything older; the window is the commit itself
  (milliseconds; longer only for VACUUM / re-key). (b) Truncation and unlink are not physical erasure: freed APFS/ext4
  blocks and NAND pages below the filesystem may still hold earlier journal or WAL bytes for a chip-level read; this
  change does not and cannot claim otherwise, and nothing revokes an image captured earlier. (c) A pre-RUN-02 iOS
  `-wal` stays on disk until the first unlock under the new build converts the file. (d) In the WAL fallback (switch
  refused) the exposure between boundaries is the old one, bounded by the next successful retry.
- **Performance.** Per committed transaction the rollback journal costs roughly 2–3 more fsyncs than WAL (journal
  write + sync, db write + sync, truncate) — the cost Android has always paid. Not yet measured on iOS hardware; a
  message drain persists the ratchet in a handful of commits.
- **Tests.** `VaultJournalModeSourceGuardTest` (JVM: no WAL/PERSIST on any vault connection of either platform, the
  bridge's mode switch after key verification, the read-back before the first schema write, every boundary present and
  the `withTransaction` one after COMMIT, Android's `false` flag); `IosRollbackJournalTest` (iosTest, scripted bridge:
  read-back ordering, zero cost when proven, refused switch ⇒ verified checkpoint + retry, busy and partial checkpoints
  retried, no retry inside a transaction, rollback path, close and re-key boundaries, non-blocking retry);
  `VaultJournalResidueTest` (Android instrumented, real SQLCipher: the WAL-prefix oracle, no -wal / no non-empty
  journal between commits, and the prefix rebuild against a copy of the live vault's file set recovers only the
  current state). The on-device iOS proof (journal mode of a converted vault, no `-wal` after unlock, the prefix
  rebuild against a copied container) still needs a physical-device run.

### The ratchet ROLE is derived from the pairing SECRETS once both sides prove they run the rule (2026-09-18)

- **The gap.** The role-collision latch (next section) detects and refuses a role collision; it does nothing about the peer CHOOSING the
  victim's role, and nothing about the two honest-path hazards in the same mechanism: the role inputs are MUTABLE
  after pairing (an `inbox` announce rewrites the outbound row at any time) and `RatchetManager.loadOrInit`
  recomputes the role whenever no state is persisted — which is exactly what `onCorruptReinit` produces. An
  announce plus an asymmetric re-init could therefore flip one side's role on a perfectly honest pairing.
- **The rule.** When BOTH sides are known to run it, `selfIsBob = parity(HKDF(sharedSecret, info =
  "run-dr-role-v1", 1 byte)) XOR mineSortsFirst` (`DoubleRatchet.ratchetSelfIsBobFromRoleOrder`), where
  `mineSortsFirst` is fixed at pairing and can never move. `MessageManager.ratchetSelfIsBobOverride` resolves it and
  passes it to `loadOrInit` as `selfIsBobOverride`; `null` means the legacy `ratchetSelfIsBob(myInbound,
  myOutbound)` id comparison, **unchanged**. `loadOrInit` still consults the rule ONLY when no state is persisted,
  so no existing pairing is re-roled, there is no blob-format change and nothing migrates.
- **Two per-contact `_meta` rows, no schema change (both `VaultDatabase` actuals untouched).**
  `dr-roleord/<contactId>` = `"1"`/`"0"`, the ordering bit; `dr-rolerv2/<contactId>` = `"1"`/`"0"`, what the peer's
  build was observed to be AT PAIRING. **Both must be present and the second must be `"1"`** or the id rule
  applies. Both are in `ratchetMetaKeysForContact` AND `MoveMetaPolicy.allowedPrefixes` — a re-pair mints new
  pairing secrets, so an inherited order bit would be computed against the wrong pair; and a move that dropped them
  would leave the new phone on the id rule and able to pick the OPPOSITE role at its first re-init.
- **The two secret HALVES are deliberately NOT persisted.** The only fact the rule reads from them is one bit of
  ordering, and that bit is computable at `PairingVault.savePairedContact` time on BOTH devices (the QR exchange is
  mutual — each side must scan the other to derive `sharedSecret = sha256(sort(a,b))` at all). Storing the bit adds
  **no key material at rest**, is exactly as immutable, and lets the value travel in a move bundle without carrying
  pairing secrets off the device. `ratchetRoleOrderBit` orders by the SHA-256 of each input — the same canonical
  ordering `deriveSharedSecret` uses — and returns **null** for identical inputs, whereupon the caller persists
  NOTHING: answering `false` on both devices would hand them the same role, i.e. manufacture the collision.
- **The referral path** has no symmetric halves (X25519 ECDH), so the order bit comes from the two ephemeral
  **public** keys, written inside the same `withTransaction` that commits the referred contact.
- **`rv` rides three carriers, all OPTIONAL, all appended LAST, all JSON STRINGS** (`"rv":"2"` — every parser here
  reads only string values, so a numeric `2` would read as absent): the QR/paste payload
  (`PairingPayload.buildSecretOnly`/`buildFull` → `PairingScan.roleRuleV2`; an unknown, absent or malformed value
  is never a rejection), the `inbox` announce body (`sendInboxAnnounce` → `applyInboxAnnounce`), and the referral
  **accept** body (`ReferralManager.acceptBody`). The referral OFFER deliberately does NOT carry it: an offer is
  composed by the INTRODUCER, whose build says nothing about which rule the two introducees will apply.
- **A `"0"` is a LATCH and it is load-bearing.** The order bit is only ever written by a build that has this change,
  and such a build always learns the peer's version in the same step, so "order bit present, peer was v1" is a
  COMPLETE observation. If a later announce could upgrade it, a mixed-version pairing whose OLD side merely
  UPDATES THE APP would move the new side to v2 while the old side — whose vault has no order bit and never will —
  stayed on the id rule: a collision produced by nothing but an app update. `notePeerRoleRuleV2` therefore fills an
  ABSENT observation only; it never overwrites `"0"`.
- **Every ambiguity fails toward the id rule**, never toward a refusal or a wipe: no marker, a marker that is not
  exactly `"1"`/`"0"`, a throwing `_meta` read. That is both the brick-safe direction and the only CORRECT one — a
  role rule needs AGREEMENT, and a peer we cannot prove otherwise about is using the id rule.
- **What it does NOT do.** A modified client can still regenerate its own secret half (or its ephemeral keypair)
  and grind the parity in ~2 tries, and can still simply act as the wrong role — by design, the role is a
  private choice on each device and the wire carries no role byte. The role-collision latch (next section) is what catches that. And the benefit
  accrues to NEW pairings only: every pairing made before this, and every pairing with an older build, keeps the
  id-order rule for life, deliberately (re-roling an established pairing IS the collision).
  `RatchetRoleBindingTest` (12 hermetic tests) pins all of it, including a control half that proves the id-order
  rule really does flip across an announce + re-init, so the stability assertion is not vacuous.
- **v3 contacts.** The v3 bootstrap applies this same rule at birth, but over the secret the ROW stores (`ss'` for a
  QR pairing, `ss_ref` for an introduction) with the order bit from the two halves / the two referral public keys, and
  builds the initial state for that role itself (`RatchetBootstrapV3.derive`). The birth transaction writes
  `dr-roleord` and `dr-rolerv2` = "1", so `ratchetSelfIsBobOverride` agrees with the stored state; it is never used to
  INIT a v3 contact (no fresh init exists for one).

### The ratchet ROLE COLLISION is detected on both sides and the downgrade is refused (2026-09-18)

- **The gap.** The Alice/Bob role is `ratchetSelfIsBob(myInbound, myOutbound) = myInbound < myOutbound`, and
  `myOutbound` is the id the PEER declared (QR payload or in-band `inbox` announce), so a peer running modified code
  puts both devices in the same role: **both-Bob** (no side ever holds a sending chain ⇒ every send falls through to
  the static envelope, permanently) or **both-Alice** (both hold sending chains ⇒ every blob fails the peer's AEAD, a
  silent permanent blackout). The legacy-fallback counter sees only the first — `tryEncrypt` never returns null in the second.
- **The rule.** Two consecutive-evidence counters, both per-contact `_meta`, both in `ratchetMetaKeysForContact` AND
  `MoveMetaPolicy`: `dr-legacyfb/<id>` (the legacy-fallback counter, both-Bob) and the new `dr-rat-unacked/<id>` (both-Alice — consecutive
  inbound TEXT drains that carried blobs and produced NO decryptable ratchet blob, counted only once ≥ 4 of our own
  ratchet blobs are unanswered, read off the ratchet's own send counter via `RatchetManager.hasSentAtLeast`). Either
  at 8 latches `dr-refused/<id>`, and from then on a 1:1/group TEXT send FAILS (`false`, the existing shape — a
  thrown type would SIGABRT the Swift bridge) instead of shipping on the static envelope. `ratchetRefused(contactId)`
  is the UI reader beside `forwardSecrecyStalled`.
- **Four rules that are load-bearing.** The latch is read ONCE *before* the ratchet attempt and applied *after* it, so
  a successful ratchet send is never blocked and the send that crosses a threshold still goes out (it is the evidence,
  not the verdict). CONTROL traffic is never gated by this latch — for a LEGACY contact its static envelope is the designed fallback
  (the ratchet-sealed integrity kinds included), so there is no downgrade to refuse, and gating it would break group convergence, the referral handshake and the inbox announce a
  recovery needs. (A v3 contact is different on both counts: its announce and sealed kinds never take the static
  envelope, and they ARE gated — by `dr-lost`, not by this latch, which a v3 contact never arms; v3 section below.) A refusal NEVER touches `dr/<id>/text`: it blocks sends, it does not wipe or re-init a ratchet.
  Absence fails toward NOT refused everywhere (fresh/legacy/unreadable vault, empty drain, no ratchet sends
  outstanding) — the same brick-safety direction as every other marker here.
- **Recovery.** One inbound ratchet blob that DECRYPTS — on either channel, since a ratchet-sealed announce on the control inbox
  advances the same text ratchet — clears both counters and the latch immediately; a re-pair clears them with the
  contact; `onCorruptReinit` clears them too, because that path returns the pairing to the legacy bootstrap the latch
  would otherwise refuse forever (the verdict is re-earned in ≤ 8 sends if the roles really did collide).
  `onCorruptReinit` never runs for a v3 contact, and neither counter is fed for one (`afterRatchetHalf(v3 = true)` skips
  the both-Alice count; the both-Bob count needs a fallthrough v3 never takes): a v3 role mismatch is a key mismatch,
  which key confirmation (`dr-kc`) reports instead.
- **What it does NOT do.** The ≤ 8 sends before the refusal arms still ship at the pairing's bootstrap security
  level. A hostile relay can force a refusal by serving junk blobs — accepted, strictly weaker than blackholing the
  inbox, and inert while the device still holds a working sending chain. (The secret-derived role rule, above, is what stopped the peer
  from choosing the victim's role on an honest pairing; a modified client acting as the wrong role is still this
  latch's case, by construction.)

### The one-time ratchet bootstrap ("v3") for NEW pairings (2026-11-16)

Design and review record: `docs/ratchet-bootstrap-plan.md`, kept with the project's working notes and not part of the public tree (read it as intent; this section states what the code does).
Code: `RatchetBootstrapV3.kt`, `DoubleRatchet.initV3AsAlice` / `initV3AsBob`, `PairingSession.kt` + `PairingPayload.kt`
(`ek`), `PairingVault.savePairedContactV3` + `writeV3RatchetStateInTxn`, `ReferralManager` / `ReferralStore` (`bv`), the
`ratchetBootstrapV3` branches in `MessageManager`, `RatchetManager.loadExistingOrThrow`, `MigrationBundle` /
`VaultSnapshotIo`. **Naming trap:** "v3" here is the bootstrap. It is NOT `DoubleRatchet.SER_VERSION` 3 (the state
serialization, unchanged — it already serializes both v3 initial states) and NOT `KDF_VERSION_3`.

- **The gap (still true of every LEGACY contact).** The legacy bootstrap (`DoubleRatchet.initAsAlice` / `initAsBob`)
  derives `rk0` and Bob's first ratchet private key from the stored `contact.sharedSecret`; the static envelope key is
  `sha256(sharedSecret)`; and `sharedSecret = sha256(sort(halfA, halfB))` with both halves shown in clear in the two QR
  codes. So from an opened vault of either phone, a move bundle, or a camera that saw both codes, plus recorded relay
  traffic, an attacker opens: every text sent before `dr-on`; the responder's static texts before its first ratchet
  receive; and the initiator's first ratchet chain until it decrypts the responder's first ratchet blob (the
  responder's first chain too, from its own vault, until its next receiving DH step). `RatchetBootstrapRecoverabilityTest`
  + `support/LegacyBootstrapAttacker` keep this as a must-SUCCEED control, so the v3 tests below are not vacuous.
- **What a v3 contact is and where the flag lives.** `ContactRecord.ratchetBootstrapV3`, a contact-ROW column since DB
  v11, read in the same decode as `sharedSecret`. Android: `DATABASE_VERSION` 11, column `ratchetV3`, one additive
  `ALTER TABLE … DEFAULT 0` in `onUpgrade`, strict `getColumnIndexOrThrow` read. iOS: column `ratchet_v3`, the same
  idempotent `ALTER` loop as the earlier columns; the INSERT names the column only for a v3 row; the row reader treats
  a missing column as legacy, `0`/`1` as such, and any other value as an unreadable row (dropped — never "legacy").
  Deliberately NOT a `_meta` marker: iOS `getMeta` answers null on a read error, which would fail toward legacy, i.e.
  toward the static envelope. Every row written before v11 reads false: **an existing contact keeps the legacy rules
  for as long as it exists** — nothing migrates, no existing ratchet blob changes, re-pairing is the only way to move a
  contact to v3; and since the older-pairing sunset (section "Older pairings: sunset", below) an older contact that is
  not paired again is deleted 30 days after this phone first saw it under a build with the sunset.
- **What the UI shows (RÚN-03, owner decision 2026-11-23; replaces the earlier "no screen shows the flag", D3).**
  Both contact menus show "Current" / "Older pairing" with one line of explanation, and "How to pair again" (a generic
  guide) for an older one; the contact list shows ONE dismissible banner while at least one listed contact is older;
  no per-row marker. The label is a projection of the record the list already loaded, through the shared rule
  `ContactPairing.kindOf` (`ContactPairingKind.kt`) into `ContactListItem.pairingKind` (Android) / `ContactItem
  .olderPairing` (iOS) — NOT `MessageManager.isRatchetBootstrapV3`, which needs a live transport on Android and
  answers false on a read error (a current contact would read "older"). The banner's dismissal is the vault
  singleton `older_pairing_banner_v1` (`OlderPairingBanner`): no contact/group id, so no purge classifier matches it;
  explicitly denied by `MoveMetaPolicy` (a new phone shows the banner again); erased by the wipe. Re-pairing is
  **"Pair again"** (owner order 2026-12-05; no crypto, schema or wire change): press and hold a contact → "Pair again" →
  a confirmation naming it → the normal Add-contact screen in a "replacing <contactId>" mode (Android route
  `add_contact/replace/{contactId}` + `AddContactScreen(replacingContactId)`, iOS `AddContactView(replacingContactId:)`).
  The pairing runs exactly as for a new contact: `PairingSession.save` with a NEW random contact id. **Order is
  load-bearing: the new contact is saved FIRST and its pairing COMPLETE, the old one deleted AFTER** — only when the
  shared rule `PairAgain.retireDue` holds: a save outcome `PairAgain.replacesOld` accepts (`SAVED_V3` only since the sunset),
  the screen at its Done step, NOT waiting for the other phone's scan-back (`addContactDoneState` /
  `scanBackNeeded`), and NOT `announcePending`: the phone that scanned the other one's FULL code hands its own inboxes
  over in the inbox announce, and until the relay has accepted that announce the other phone cannot complete the
  pairing, so the old contact stays (`pairAgainAnnouncePending`; all three announce attempts failing leaves both
  contacts, never neither). That phone's delete is issued from the announce's delivered callback
  (`announceInbox(onDelivered)`, ViewModel / AppState scope), so it also runs when the user has already left the
  screen; the waiting phone's delete runs from the screen's state when the announce lands. "Relay accepted" is not
  "the other phone applied it": a person who cancels on the waiting phone in that instant keeps the old contact while
  the other phone has only the new one — pair again. A cancel question left open while the pairing completes deletes
  nothing (`cancelPairingAndLeave` returns unless `scanBackNeeded`; the question is closed when the state ends), and
  with no name and note carried over (the old record was unreadable) the old contact is kept. The saves only record
  their outcome (`pairAgainSavedOutcome`); the delete goes through the shared `PairAgain.retire` (Android
  `RunViewModel.retireReplacedContactInBackground`, iOS `AppState.retireReplacedContact` →
  `IosAppController.retireReplacedContact`): the platform's ordinary full delete (`deleteContactAndPurgeRelay` — local
  delete, best-effort relay purge of both inbound inboxes — then `forgetContactInRelayGroups`), except that the old
  contact is KEPT while a relay-group invite with it is unfinished (below). INVALID_CODE / INBOX_IN_USE / START_AGAIN or leaving the
  screen leave the old contact untouched. **What carries over is the alias and the memory note only**
  (`PairAgain.carryOver`, passed straight into `save` — aliases are not unique in the vault or the generator, so both
  contacts may briefly share one); NOT the trust level, vouch provenance, counters or block state, and nothing keyed
  by the old id survives (a contact re-using the id must not inherit it; the new id is random, and the old id's
  `dr-*` meta, inboxes and group links go through the existing purge lists). Unopened messages of the old contact are
  lost with it (the confirmation says so). While this phone waits for the scan-back, "Cancel pairing" and a key-confirmation
  failure + "Start again" delete the half-made NEW contact as in a plain Add contact; the old contact is still
  there (it is not retired before the pairing is complete), and "Start again" clears the recorded outcome. The
  carry-over stays on the screen so the next attempt gets the name and note. **Never a weaker pairing — and since
  the sunset never an older one at all:** `PairingSession.save` refuses EVERY peer code without a one-time key
  BEFORE anything is decoded, written or spent (`OLDER_REFUSED`: nothing saved, the old contact untouched, the
  session still usable; a plain Add contact and "Pair again" alike). D-02 (2026-12-09, same day) first refused it
  only when the contact being paired again was current (`requireCurrent` / `PairAgain.requiresCurrent`); the sunset
  removed that parameter (it would always be true). `PairingSaveOutcome.SAVED_LEGACY` and
  `ContactPairing.savedAsOlder` remain, deprecated and never returned / always false, only so screens still
  switching over them compile. Second guard at the delete: `PairAgain.retire` keeps a current contact when the new
  one's row says older (a new older row can now only come from a device-move import). Groups: in relay groups
  (2.0.1+) the membership is untouched — it does not depend on a pairing, and nothing is sent to the group;
  `PairingSession.save` marks the contact gain (`GroupV2ContactGain`), the old contact's delete drops its links and
  the contact tags re-prove the link to the new contact later (the person may show unnamed for a while, over an hour;
  links are deliberately not moved, because a link is the authority for the admin link, renewal answers and group
  introductions). **Relay-group invite guard:** `GroupManager.pairAgainBlockedByGroupInvite` /
  `PairAgain.blockedByGroupInvite` (`relayGroupInviteUnfinished`, `RelayGroupInviteGuard.kt`, read from the store) is
  true while an invite this phone sent the contact is open (any stage but withdrawing — also one already answered and
  not yet in a roster), an invite from the contact is parked for an answer, or this phone's own join through the
  contact is still JOINING; an unreadable group record counts as unfinished. `forgetContact` would withdraw such an
  invite (taking someone who answered it back out) or strand the join, so the "Pair again" menu row shows "A group
  invitation between you and … is not finished yet" (`pair_again_blocked_alert` / `pair_again_blocked_ok`) instead of
  the confirmation, and `PairAgain.retire` re-checks it after the save and keeps the old contact if it turned true
  meanwhile (the user deletes it by hand once the invite is finished). The guard scans the keys through
  `VaultDatabase.metaKeysOrNull` (null = the scan could not be made = unfinished): `metaKeys` throws on a closed
  database on Android but answers an EMPTY list on iOS (the bridge returns no rows for a closed handle or a failed
  statement), so `IosVaultDatabase` overrides it with a `count(*)` probe that always yields one row from a working
  database, and checks the listed keys against that count (the bridge also returns the rows it had when a step failed
  part-way; fewer keys than counted = null). **Old contact kept → said once:** whenever a saved Pair again leaves the old contact in the list (retire
  returned false: invite unfinished or delete failed; the announce failed all its attempts (`announceInbox(onFailed)`);
  no name and note were carried), `RunViewModel.pairAgainOldKept` / `AppState.pairAgainOldKept` (the old contact's
  id, RAM only, never logged, cleared at lock; a result that arrives after a lock or wipe is dropped by the session
  token) opens a one-button dialog on the contact list (`pair_again_kept_dialog` / `pair_again_kept_ok`, "The old
  contact is still there"), ahead of the relay notice, only while that old contact is still listed and no other
  prompt (group invitation, introduction offer, push prompt, update nudge) is up. Its text tells the user to finish
  any group invitation between the two BEFORE deleting the old contact by hand: the manual delete has no invite
  guard. The texts ask BOTH people to choose Pair again.
  In old-style groups the re-paired person stays unresolved (join tags were bound to the old secret and nothing re-sends
  a join) until the admin removes and re-adds them; if they were the admin, a re-invite to the same group id meets the
  `group_admin:` tombstone (rewritten to "gone" by the delete) and shows the different-admin warning. Pinned by
  `ContactPairingKindTest`, `PairAgainTest`, `PairAgainFlowTest` (replace flow, cancelled / completed / older peer / lost state / member-side
  group drop-out), `PairAgainGuardTest` (the guard in each invite state, retire keeping the old contact),
  `IosContactV3FlagTest`, the instrumented `ContactPairingKindUpgradeTest` and the move pins
  (`MoveMetaPolicyPinTest`, `MigrationBundleTest`). The group consequence is not device-tested.
- **The derivation** (one private function, `RatchetBootstrapV3.derive`, used by both entry points):

  ```
  T        = "run-dr-boot-v3" ‖ min(pubA, pubB) ‖ max(pubA, pubB)       (unsigned byte order)
  rk0      = HKDF(ikm = S, salt, info = T ‖ "root")
  rB_seed  = HKDF(ikm = S, salt, info = T ‖ "bob-key")      Bob's first ratchet private key
  CK_pre   = HKDF(ikm = S, salt, info = T ‖ "pre-chain")    Bob's first sending chain
  stored   = HKDF(ikm = S, salt, info = T ‖ "pairing-secret")   QR only (ss'); an introduction stores salt (= ss_ref)
  ```

  Independent HKDF expansions: the stored secret reveals none of the others. **Role** = role rule v2
  (`ratchetSelfIsBobFromRoleOrder`) over the STORED secret with the order bit — a parity bit of a value neither side
  chooses alone, complementary on the two phones; it is NOT "who scanned first". **Alice**: fresh `a1`,
  `(rk1, CKs) = KDF_RK(rk0, X25519(a1, rB_pub))`, state `{root rk1, self a1, remote rB_pub, send CKs, recv CK_pre}`;
  `rk0` and `rB_seed` wiped. **Bob**: state `{root rk0, self rB_seed/rB_pub, remote null, send CK_pre, recv null}` —
  the **pre-chain**: Bob sends at once (headers `(rB_pub, pn = 0, n)`), Alice receives on `CK_pre` with no DH step, and
  Bob's first receive is an ordinary `dhRatchet` that overwrites `rk0`, `rB_seed` and the pre-chain key. Refusals are
  VALUES (`RatchetBootstrapV3.Refusal`, never thrown — an uncaught exception SIGABRTs iOS): malformed input, an
  all-zero ("spent") own key, a reflected peer key (bit 255 masked), a low-order peer key (the 7-point table in
  `isLowOrderPublicKey`, plus the all-zero DH output), a platform key-agreement failure. A refusal writes nothing and
  never falls back to the legacy bootstrap.
- **QR / paste: who does what.** `PairingSession` (commonMain; Android owns it in `AddContactSessionViewModel`, iOS in
  the add-contact view) holds the secret half and a `PairingKeyHolder` — one fresh X25519 keypair per session. Both
  code shapes carry `"ek"` (43-char canonical base64url, 32 bytes), appended after `rv` (`buildSecretOnlyV3` /
  `buildFullV3`); presence IS the capability, there is no version field. `PairingPayload.parse` rejects the whole code
  (the existing "invalid code") for an `ek` that is present but malformed, low-order, or equal to our own; absence is
  never a rejection. `PairingSession.save` calls `savePairedContactV3` iff the PEER's parsed code carries `ek`; a code
  without it is refused (`OLDER_REFUSED`, nothing written or spent) since the older-pairing sunset — before it, the
  legacy `savePairedContact` ran, which no production path calls any more — so each side decides from the other
  side's code, at its own save, and computes `S = X25519(e_mine, e_peer)` there. `ss_halves` (what a legacy row stores) is here only the HKDF salt and the
  order-bit input; the row stores `ss'`. **Ephemeral material:** the private key exists only in Kotlin memory, never on
  disk; `takePrivateKeyForSave` hands it to `bootstrap` once, which wipes it on every path; a v3 save consumes it on
  every outcome (also `InboxInUse` / `WriteFailed`), so a second save in the session answers `START_AGAIN`, never a
  zero scalar; `end()` / `wipe()` zero it and leave the holder answering null. `S` is wiped in `bootstrap`'s `finally`;
  the `Ready` (state + `ss'`) is wiped after the transaction. On iOS the X25519 runs in CryptoKit through
  `X25519BridgeHolder` (`SwiftX25519.swift`); copies inside CryptoKit are outside these wipes. The in-RAM wipes are
  reasoned from the code, not measured.
- **Introductions: who does what.** Each introducee stages `bv = "3"` in its `ref_p` record at `stageAccept`
  (`StoredAccept.bootstrapV3`, written only when set); every send of its accept — the first, a Retry, a sweep redrive —
  is built from that stored record (`acceptBodyOf`), so the bytes never change across restarts or app updates. **v3
  iff our stored `bv` AND the peer's accept carries `"bv":"3"`**; anything else (an older peer, or a `ref_p` an older
  build staged without `bv`) is REFUSED at finalize since the older-pairing sunset — no legacy contact (section "Older
  pairings: sunset"). An older introducee ignores the extra field (by-name parser); an introducer of any version relays the body
  verbatim. At finalize: `ecdh = x25519EcdhChecked(our ephemeral priv, peer pk)`, `ss_ref = HKDF(ecdh,
  "run-referral-v1|" + introId)` (unchanged, stored on the row), `S_ref = HKDF(ecdh, "run-referral-drboot-v3|" +
  introId)` (never stored), then `derive(ikm = S_ref, salt = ss_ref, T over the two accept pks)`; no `ss'` — the row
  keeps `ss_ref`; the order bit is `ratchetRoleOrderBit(ourPub, peerPub)` (identical keys ⇒ refused).
  `commitReferredContactLocked` writes the row (flag set), the inbox rows, the birth markers and DELETES `ref_p` in ONE
  transaction; an abort leaves `ref_p` for a retry and nothing half-born. **Window, unlike QR:** the introduction's
  one-time private key IS stored, in `ref_p`, until that side finalizes (bounded by `REFERRAL_RECORD_MAX_LIFETIME_MS`,
  28 days). An image of a side's vault taken before it committed opens Bob's pre-chain and Alice's first sending chain
  and stops helping at Bob's first receiving DH step; after both commits nothing stored on either phone or on the
  introducer opens anything (oracle controls in `ReferralBootstrapV3Test` / `ReferralBootstrapV3CoverageTest`).
- **Birth markers (`PairingVault.writeV3RatchetStateInTxn`, shared by the QR save and the introduction commit).** In
  the SAME transaction as the row: `dr/<id>/text` (the initial state), `dr-roleord`, `dr-rolerv2` = "1", `dr-intent`,
  `dr-on`, `dr-rxlock`, `dr-rxseen-ctlcap` = "1". FAIL-CLOSED: every `putMeta` throws on failure and rolls the whole
  birth back (unlike `markRatchetCapable`, which swallows). `savePairedContactV3` returns `V3SaveResult` (`Saved`,
  `Refused`, `IdenticalSecretHalves`, `InboxInUse`, `WriteFailed`) and never throws.
- **Send rules** (`sendEnvelopeSerialized`; keyed off the ROW flag and the REQUESTED channel):

  | | legacy contact | v3 contact |
  |---|---|---|
  | text, 1:1 and group | static until `dr-on` (first inbound + both inboxes); then ratchet; a responder with no sending chain falls through to static, counted (`dr-legacyfb`), refused at 8 (`dr-refused`) | ratchet only, from birth, both roles; any failure returns `false`; never static, never counted |
  | inbox announce | static before `dr-on`, ratchet after | ratchet only |
  | sealed control (`ref-offer`, `ref-accept`; group `invite`/`join`/`roster`/`leave`) | ratchet iff `dr-on` + peer `cr` + a sending chain, else static | ratchet only, no advert consulted |
  | chatty control (`act`, `screenshot`, `plvl`, `chlost`) | static | static, key = `sha256(ss')` / `sha256(ss_ref)` |
  | `dr-lost` set | — | text, announce and sealed control refused (`false`); chatty kinds still go |

  `channelLostBlocksSend` fails closed on Android (a throwing read refuses the send); on iOS a failed `_meta` read
  answers null, so the send proceeds — if the channel really is lost that is one ratchet message the peer cannot read
  (lost, not exposed); a tri-state read would be needed to close it.
- **Receive rules.** `lockArmed = v3 || dr-rxlock == "1"` — from the row, so a `_meta` read error can never let legacy
  text through: legacy blobs on the text and group inboxes are dropped from the first drain, with NO grace
  (`textGrace` requires `!v3`); a legacy announce is dropped; on the control inbox the sealed-control watermark is −1,
  so every legacy copy of a sealed kind is dropped without advancing; chatty legacy kinds (including `chlost`) are
  accepted as for any contact. `maybeArmRecvLock` and the both-Alice counter are skipped. **Receive-side id
  relaxation:** for v3 only, `receiveOverTextRatchet` proceeds with empty role ids when the text inbox pair is
  incomplete (the pending side of a secret-only scan has no outbound row yet), so it can open the ratchet-sealed first
  announce — safe only because the decrypt runs with `noFreshInit`, which refuses when no stored state exists. The
  send side has the same relaxation (a missing outbound row is `false`, not the legacy "not ready" `null`).
- **No fresh init, ever** (`MessageManager` passes `noFreshInit = v3` to `tryEncrypt` and `decryptBatch`; the
  parameter also exists on `decrypt` and `isBootstrapped` → `RatchetManager.loadExistingOrThrow`). A re-init from the stored secret would put text back on keys an opened vault
  derives, and `onCorruptReinit` would delete `dr-rxlock` / `dr-on`; neither ever runs for a v3 contact.
  - Absent, or the read threw (an iOS read error looks like absent) ⇒ `RatchetStateUnavailableException`: nothing
    written, the send fails, a drain marks every wire `NOT_PROCESSED` (never acked — the relay keeps them; log
    "ratchet drain: state unavailable — N blob(s) left for the next drain"), the next operation retries. Never latched.
  - Present but undecodable (not base64 ⇒ `RatchetStoreUndecodableException`, or `deserialize` fails) ⇒ re-read; only
    `CORRUPT_PROOF_READS` = 3 byte-identical reads failing the same way in ONE operation prove it corrupt ⇒ the
    `onStateLost` hook latches `dr-lost` (notice owed) and `RatchetStateLostException` is thrown. A read that differs,
    fails or comes back absent in between ⇒ unavailable, not proof. Nothing is reset, re-initialised or deleted.
  - `isBootstrapped(noFreshInit = true)` (a probe; no production caller at the time of writing) answers false
    instead of throwing.
- **`dr-lost/<id>` — "secure channel lost, pair again".** Values: `1` our state proven corrupt, notice owed; `2` same,
  notice sent; `p` the peer told us. First cause wins (never overwritten); never written for a legacy contact;
  never written for a deleted one (`latchChannelLost` re-checks); cleared ONLY by deleting the contact. Not
  `dr-refused` (text-only, self-clearing, "role collision"). The notice is `CONTROL_KIND_CHANNEL_LOST` = `"chlost"`,
  body `{}`, a static chatty kind by necessity (the state that would seal it is what is gone), sent by
  `redriveChannelLostNotices` from the control sweep (`SessionManagers`) and retried every sweep until an append
  lands. A receiver applies it only to a v3 contact (a legacy contact logs and drops it; an older build drops it as an
  unknown direct kind). Forgery bound: whoever holds the stored secret (an opened vault image); the effect is "pair
  again" on that one contact. Group effect: a lost pair's group fan-out is refused too (existing per-group
  undelivered state). UI: `secureChannelLost(contactId)` — a display hint, false on a read failure; Android reads it
  through the live `MessageManager`, so it is not shown while the transport is down.
- **Key confirmation, `dr-kc/<id>`.** `"ok"` (sticky) once any ratchet wire from the peer decrypts; otherwise the first
  ratchet wire that was refused (not deferred, not left unprocessed) stamps the time. `contactPairingFailed` /
  `pairingKeyConfirmationFailed` = v3 AND a stamp at least `KEY_CONFIRM_GRACE_MS` (2 min) old; the add-contact wait
  shows "pairing didn't work — start again" without deleting anything, and a later decrypt flips it back. A relay, or
  anyone who photographed the full code (it carries the write cap), can provoke the stamp with junk — a nuisance that
  the genuine message clears. A static wire counts in one case only: a static blob on the
  CONTROL inbox that the v3 row’s key cannot open, while the side is still pending (no outbound text row) and the
  marker is absent (`noteUnopenedStaticWhilePending`); authentic static chatty kinds open and never count, and a side
  holding the peer’s rows or an "ok" is never stamped. This covers `ek` stripped from ONE code with the v3 side
  pending: the legacy announcer seals its announce under the halves secret, which a v3 row does not hold, so it fails
  to decrypt (it never reaches the announce lock); the v3 side shows "pairing didn’t work" after the grace. The
  legacy side is never told (the pending v3 side has no route to it) and its texts are dropped. If the legacy side is
  the pending one it cannot open the v3 side’s ratchet announce and keeps waiting (no verdict exists for a legacy
  contact). Since the older-pairing sunset the "legacy side" here can only be a phone on a build before it (this
  build refuses the stripped code at its save), so on a phone with this build the split ends with the stripped side
  holding nothing. Introductions have no screen that reads `dr-kc`.
- **A relay 404 on a v3 send.** `sendOverTextRatchet` encrypts and PERSISTS the chain advance before the POST, so a
  404 leaves the chain advanced (the peer will see one skipped key); it sets `SendStatus.inboxGone` and returns
  `false`, and the v3 branch returns `false` (the send fails visibly) and logs that the ratchet send did not land (relay refused it
  or transport failed); the "no ratchet send for a v3 contact" line is kept for a missing sending chain only
  (`v3RatchetSendFailureLine`). A group
  text that 404s on the peer's group inbox gets the existing one retry on the text inbox (`sendGroupTextRouted`),
  still over the ratchet. A 404 on a send does NOT: fall back to the static envelope, latch `dr-lost`, re-init, touch
  `dr-kc`, or feed the relay-lost 404 streak (`noteRelay404` is called only from the drain path). It DOES feed the
  send-404 evidence (the section "A 404 on a send ends the automatic re-drive of that item", above), exactly like a static-path
  404, so an introduction offer to a contact who deleted you is no longer retried without end. A retry is a fresh
  encrypt.
- **Retrieve-ack interaction: "ratchet drop … failed to decrypt" is not necessarily a key-exchange failure.** A
  session that persisted a ratchet advance (a background drain, or a screen's `commit()`) and ended before its
  `POST /ack` landed (teardown sets `acksClosed`; the ack is fire-and-forget) leaves the blob leased, not deleted; the
  relay hands it out again after the lease, its message key is already consumed and wiped, and the decrypt fails ⇒
  `REJECTED` ⇒ acked. The "likely re-delivery after a lost ack" label needs the RAM-only `ackUnconfirmed` entry, which
  a new session does not have, so the line reads "ratchet drop: N of M blob(s) on the … inbox failed to decrypt
  (tamper / replay / chain desync)". The proof is in the relay journal: the earlier hand-out with no receipt. It does
  not move `dr-kc` (already `"ok"` from the first decrypt). Contrast the v3 state-unavailable case above: those wires
  are left unacked, with their own log line.
- **Purge coupling.** `ratchetMetaKeysForContact` (`ContactMetaPurge.kt`) gains `drLostKey` and `drKeyConfirmKey`;
  `DatabaseManager.deleteContact` and `IosVaultDatabase.deleteContact` both iterate it. `dr-lost` MUST die with the
  contact (re-pair is the only exit, and a contact re-using the id must not inherit it). Every other birth key was
  already listed. `MoveMetaPolicy` gains `dr-lost/` and `dr-kc/` (a moved contact must not lose its "lost" verdict or
  restart a pending confirmation). The `bv` decision lives inside the referral mirror (`ref_p`) and dies with it.
- **Device move.** There is no bootstrap secret to export; `dr/<id>/text` IS the v3 contact's channel. The flag
  travels as `"ratchetV3":1` (emitted only when true; absent = legacy; any other value = malformed bundle).
  `MigrationBundleCodec.CURRENT_SCHEMA` = 11; `exportSchemaFor` writes 11 iff `needsCurrentSchema` (a v3 contact, or a
  `ref_p` with `bv` — its accept may already have left with `bv`, and an older importer would finalize it legacy
  against a v3 peer), else `LEGACY_EXPORT_SCHEMA` 10, byte-identical. An older importer answers `SCHEMA_TOO_NEW` to 11;
  `encode` refuses a schema below 11 carrying v3. A v3 contact without its state is refused at export
  (`IncompleteSnapshotException` — e.g. an iOS null read), at encode, at decode and at import, so no bundle can create
  a v3 contact that is dead on arrival. The new phone continues the same chain; the old phone is frozen exactly as for
  a legacy contact (two live copies remain the fork hazard; the static counter jump does not touch the ratchet).
- **Compatibility matrix.**

  | | new ↔ new | new ↔ older build | older ↔ older |
  |---|---|---|---|
  | QR pairing | v3 on both | REFUSED on the new side since the sunset (`OLDER_REFUSED`); the older build may save a contact that never hears back | legacy |
  | Introduction | v3 iff both stored `bv` and both accepts carry it | REFUSED on the new side since the sunset (terminal handshake failure); the older side may commit | legacy |
  | Contact made before the update | legacy until paired again; deleted by the sunset after 30 days | same | legacy (older builds have no sunset) |
  | Move to an older build | `SCHEMA_TOO_NEW` once a v3 contact (or a `bv` `ref_p`) exists; else works | — | unchanged |
  | Lost / corrupt ratchet state | `dr-lost` → pair again, peer told via `chlost` | legacy `onCorruptReinit` (unchanged) | unchanged |

  Groups mix v3 and legacy pairs freely: group text rides each pair's own channel.
- **Residuals, stated plainly.** (a) An opened vault exposes a v3 contact's CURRENT ratchet state: in-flight messages
  (sent, not yet committed by the recipient), and impersonation in both directions until the next DH round trip;
  Bob's stored `rk0` + `rB_seed` (until his first receive) open only Alice's messages he has not committed, never his
  own pre-chain. (b) A one-directional v3 conversation gets hash-chain forward secrecy and no post-compromise
  recovery. (c) Chatty control kinds stay static under the stored secret: readable from recorded traffic plus an
  opened vault, forgeable with it — but not derivable from a photo of the codes. (d) iOS only: an OLDER build installed
  in place over this one (development/TestFlight, not an App Store path) rewrites contact rows with its 15-column
  `INSERT OR REPLACE`, resetting the flag to the column default; Android's open helper has no `onDowngrade` override.
  (e) The relay can tell a new↔new pairing (the first control-inbox blob is a ratchet blob) and may see the referral
  accept's extra bytes cross a padding bucket; the introducer sees `bv`. (f) Introductions: a stripped `bv` on ONE
  side shows nothing until the legacy side sends a text; then the v3 side, if it is introduction-born
  (`vouchedByContactId`), checks the static text blobs its lock dropped on the message inbox
  (`referralPeerProvablyLegacy`: authenticates under `ss_ref` and passes every legacy-drain check) and latches
  `dr-lost` — positive evidence; the plaintext is never surfaced, stored or notified. The legacy side is never told.
  Stripped on both sides ⇒ two legacy contacts, no warning. **Since the older-pairing sunset** the side that loses
  `bv` refuses the finalize when it runs this build (no contact, nothing static ever sent), so (f) remains only
  against a peer on a build before it; stripped on both sides between two phones with this build ⇒ no contact on
  either side. (g) Not established: chip-level remanence of superseded
  states, the iOS SQLCipher binary (manifest only), an on-device iOS residue run for a vault upgraded from WAL.
- **Tests.** `RatchetBootstrapV3Test`, `RatchetBootstrapForwardSecrecyTest` (derivation oracle,
  `support/V3BootstrapOracle`), `RatchetV3MessageRulesTest`, `RatchetV3NoInitTest`, `PairingPayloadV3Test`,
  `PairingSessionTest`, `ReferralBootstrapV3Test`, `ReferralBootstrapV3CoverageTest`, `RatchetMetaCleanupTest`,
  `MoveManagerTest`, `MigrationSchemaPinTest`, `IosContactV3FlagTest` (iosTest), and the legacy control
  `RatchetBootstrapRecoverabilityTest`.

### Older pairings: sunset (owner order 2026-12-09)

Owner order, verbatim: "Alla gamla parningar som är osäkra ska bli deprecated och raderas om de inte har parats om
inom 30 dagar" — every older pairing is deprecated and is DELETED unless it has been paired again within 30 days.
Code: `OlderPairingSunset.kt` (commonMain); the refusals in `PairingSession.save` and
`ReferralManager.finalizeFromPeerAcceptInner`. This closes review finding **D-01** (an older contact may ship a
first message over the static envelope, no forward secrecy): after the sunset no older contact is left, and none can
be made.

- **What is older.** `ContactRecord.ratchetBootstrapV3 == false` (`ContactPairing.kindOf`) — the persisted row flag,
  never a `_meta` marker and never `MessageManager.isRatchetBootstrapV3`.
- **No new older pairing, anywhere.** `PairingSession.save` refuses every peer code without the one-time key
  (`ephemeralPubB64 == null`) → `OLDER_REFUSED`, before anything is decoded, written or spent; the session stays
  usable. This covers both scan orders: the pending side and the scan-back side each save from the OTHER phone's
  code, and the inbox announce only completes a contact that a save already made (it never creates one). An
  introduction that does not come out v3 on this side (the peer's accept has no `bv`, or our `ref_p` was staged by a
  build without it) ends through the handshake's existing TERMINAL failure (`settleIntroLocked(dropVaultRecords =
  true)`, the same exit as INBOX_IN_USE): no contact, no inbox row, no ratchet marker, `ref_p` (with the one-time
  private key) / `ref_a` / `ref_o` deleted, the introId tombstoned so a re-delivered accept is dropped. Group
  introductions use the same finalize. The peer is not told (an older build would ignore anything sent); an older
  peer may hold a contact on its side that never hears back. The only remaining production insert of an older row is
  the device-move import (`MigrationBundle` / `VaultSnapshotIo` carry the flag unchanged); `PairingVault
  .savePairedContact` has no production caller any more (tests model older builds with it). Debug-only exception: the
  iOS `--test-seed-contacts` launch argument (DEBUG builds) inserts fake older rows, which the sunset then deletes.
- **The clock: ONE deadline per vault.** `older_pairing_sunset_v1` = decimal epoch-ms, established on read (by
  `OlderPairingSunset.state` or `.sweep`) the first time an unlocked session of a build with the sunset finds at least
  one older contact: now + 30 days. Per phone, not per contact; a contact made older later (move import) shares it,
  and once no older contact is left the key is deleted, so a later one gets its own 30 days. `state` gives the screens
  `(olderCount, daysLeft)` (ceil days, never below 0; null when there is no older contact or the deadline is unknown).
- **The sweep = the manual delete.** Once `now >= deadline`, `OlderPairingSunset.sweep` deletes each older contact
  exactly as "Delete contact" / `PairAgain.retire` do: `deleteContactAndPurgeRelay` (local delete first — the gate —
  through the shared purge lists, then a best-effort relay DELETE of its inbound inboxes) and then
  `forgetContactInRelayGroups`. With no transport (`messageManager == null`) only the local delete runs and the relay
  inboxes are left to expire — as for a manual delete without Tor; with no `GroupManager` the relay-group links are not
  touched — as on the manual path. Like the manual delete (and unlike Pair again's retire), an unfinished relay-group
  invite with the contact does NOT block it: the user was told for 30 days; `forgetContact` withdraws that invite (a
  person who already answered it is taken back out of the group) and a join this phone made through the contact loses
  its inviter link. `older_pairing_removed_v1` is incremented by the number deleted (best effort, after the deletes)
  for a one-time "removed" notice; `acknowledgeRemoved` deletes it.
- **Brick-safety / never delete on doubt.** The sweep deletes only when (a) the deadline was READ and parses (digits
  only, no sign, no leading zero), (b) `now >= deadline`, (c) the contact's record was re-read just before its delete
  and says older. An unreadable or unparsable deadline, an unreadable contact list, or a failed record read ⇒ that
  contact (or the whole sweep) is skipped and nothing is written; a skipped contact keeps the deadline for the next
  sweep. An ABSENT deadline is never due: it is established and the sweep returns 0 — and "absent" needs positive
  evidence, because iOS `getMeta` answers null on a read error: the key scan (`metaKeysOrNull`, a `count(*)`-checked
  scan on iOS) must have answered and not list the key. A deadline further than 30 days + 1 day ahead (the clock was
  set back after it was stored, or garbage) is neither acted on nor rewritten. Only contacts are ever deleted: the
  sweep never touches the vault, its keys or the wipe path. Concurrency: one process-wide lock guards the deadline and
  count writes and a "sweep running" flag; it is never held across a delete or a relay call. A second sweep while one
  runs (unlock + contact-list load) returns 0, and `state` only reads then, so nothing is deleted or counted twice.
- **Keys.** Both are vault singletons with no contact id: no purge classifier matches them (pinned), a contact delete
  does not reset them, the vault wipe erases them with every `_meta` row. Neither travels in a device move (no
  `MoveMetaPolicy` allowed prefix matches them; `MoveMetaPolicyPinTest`): the new phone starts its own 30 days for the
  older contacts it imported.
- **Accepted limits.** (1) The phone's clock is the only clock: a user who moves it FORWARD makes the sweep due early
  (the contacts are deleted; nothing else). Moving it back delays it, and a stored deadline more than 31 days ahead is
  ignored until the clock catches up. (2) iOS reads a failed contact-list read as an empty list, which drops the
  deadline (no older contact seen); the next good read establishes a fresh 30 days — later, never earlier. (3) A peer
  that never updates keeps a dead contact on its side: this phone refuses to pair with it and, after the sunset, has
  deleted its side. (4) No restore: a deleted contact (and its unopened messages) is gone; the person must be paired
  again in person. (5) The "removed" count is written after the deletes; a crash between them loses the notice, not a
  contact.
- **Tests.** `OlderPairingSunsetTest` (establish-on-read, the countdown, due / not due, every doubt case, the
  reentrant second sweep, keys vs classifiers / move / wipe), `PairingSessionTest` + `PairAgainFlowTest` (the QR
  refusal, nothing written or spent), `ReferralBootstrapV3Test` + `ReferralBootstrapV3CoverageTest` (introduction
  refusal, stripped `bv`), `MoveMetaPolicyPinTest`. The general referral suites written before the sunset drive the
  handshake with hand-built accepts without `bv`; they run through `support/preSunsetReferralManager` (the
  `ReferralManager` test-seam constructor), which finalizes as a build before the sunset did.

### The Android crypto-erase is verified and double-killed; the Tink keyset is classified by its bytes (2026-09-08)

- **Keyset classification.** `AndroidKeysetManager.isUsingKeystore()` in tink-android 1.21.0 is `masterAead != null`, and the Builder's
  SECOND cleartext fallback (`parseEncryptedKeyset` throws → `readKeysetInCleartext`) leaves `masterAead` set — so a
  CLEARTEXT keyset on disk with a healthy Keystore reported "wrapped" and was never repaired, and the repair's own
  `verified.isUsingKeystore()` check was vacuous. `KeysetWrapProbe` now decides from the persisted bytes:
  hex-decode the pref, `LegacyKeysetSerialization.parseKeyset(…, InsecureSecretKeyAccess.get())` succeeding ==
  cleartext (an `EncryptedKeyset` provably fails that parse — `KeysetWrapProbeTest` runs it against the real jar).
  The re-wrap is verified the same way in reverse. Absent pref before the write = first provision (never rewrite the
  only copy); absent after = the write did not land → `KeyUnavailableException` (defer). A cleartext-state install
  on a LOCKED device now defers instead of succeeding insecurely; it self-repairs on the next unlocked launch.
- **Verified erase.** `eraseMasterKey` was one unverified `deleteEntry` in a bare `catch {}` plus an unchecked
  `deleteSharedPreferences` — the single irreversible step of the wipe. It now reads back `containsAlias` with
  retries AND, independently, overwrites the wrapped-keyset ciphertext in place with random hex of equal length
  (synchronous `commit()`) before deleting the file, returns whether at least one half is proven, and
  `run_keyset_prefs` is also in `WipeRoutine.PREFS_FILES`. Known limitation, stated honestly: with the master key
  surviving, `vlt_c`'s INNER layer is still the PIN-derived Argon2id KEK, so the exposure is the documented CR-1
  offline grind on a CASUAL PIN (unthrottled, since the counters are wiped), not the vault outright.

### Android device key: two slots, the old one is moved once (V-03, 2026-12-16)

Installs set up before 2026-05-23 have the master key `run_master_key` WITHOUT `setUnlockedDeviceRequired(true)`
(usable on a locked after-first-unlock phone), and `CryptoManager` reused any existing alias without looking.
KeyInfo reports that flag only from SDK 36.1, so the decision is made by NAME, never by asking the key:

- **Two slots in `run_keyset_prefs`.** LEGACY = alias `run_master_key` + entry `run_aead_keyset`; CURRENT = alias
  `run_master_key_v2` + entry `run_aead_keyset_v2`, always made with today's spec (StrongBox → TEE fallback,
  unlocked-device-required). Load plan (`MasterKeyMigrationPolicy.loadPlan`): legacy entry present → load it (it
  stays the source until removed; if it fails and a current entry exists, load that); else current entry → load it;
  else mint the CURRENT slot (fresh installs never touch the legacy names).
- **An alias is generated only when nothing on disk is wrapped by it** (`mayGenerateAlias`: entry absent, or a
  cleartext entry under repair). Before this, `containsAlias == false` always generated a key — and Keystore2
  answers false on a daemon error too, which would have replaced the key wrapping the only keyset. A wrapped entry
  whose alias is not visible now throws `KeyUnavailableException` (defer).
- **The move** (`CryptoManager.migrateLegacyMasterKey`, pure order in `MasterKeyMigrationPolicy.run`, one caller:
  `RunViewModel.recordUnlockBookkeeping`, in the session's scope). Gate, re-asked before EVERY step: this session
  is still current, no wipe this process, `WipeErasePolicy.mayMintDeviceKey()`, `KeyguardManager.isDeviceLocked`
  false. The whole run holds the same lock as every load and the erase's proving pass. Steps and what a crash leaves:
  1. read the legacy entry (unreadable → defer) — nothing changed;
  2. load the keyset via the legacy alias — nothing changed;
  3. delete + generate a fresh `run_master_key_v2` — an orphan alias, unused (the next run or mint regenerates it);
  4. write the same keyset wrapped by it into `run_aead_keyset_v2` (`commit()`) — both entries; the legacy one loads;
  5. verify: the bytes are not cleartext, decrypt under the v2 alias, same primary key id, and an AEAD round trip
     both ways against the loaded keyset (`KeysetSameness`) — as 4;
  6. remove the legacy entry (`commit()`, read back: legacy absent, current present) — the verified v2 entry loads;
     a failed commit puts the entry back in the process-wide map, so the next run does not read it as removed;
  7. delete the legacy alias, read back — if unproven, retried at every later unlock (`ALIAS_PENDING`).
  A failure at any step before 6 leaves the legacy slot untouched. The data key is never re-created.
  `MasterKeyMigrationPolicyTest` injects a throw before/after, a false answer and a closed gate at every step.
- **The wipe covers both slots.** `eraseMasterKeyBothHalves` deletes and reads back BOTH aliases
  (`combineAliasOutcomes`: UNRESOLVED while either may live, so the DEVICE_KEY item stays latched) and junks both
  entries in one `commit()` before deleting the file. It strikes TWICE: first without the key lock (a migration step
  can hold it for seconds while StrongBox makes a key, and an emergency erase must not wait), then under the lock,
  which removes what that step still wrote and gives the verdict.
- **Limits.** A copy of the data key or a phone image taken before the move is not revoked (the keyset is moved,
  not replaced; replacing it is the separate V-01 decision). After the move the device key cannot load on a locked
  phone — the same as every install since May. Downgrade is unsupported: an older build finds no legacy entry,
  makes a new keyset and cannot read the vault (its fail-safe path follows); before step 6 a downgrade still works.

### The Android wipe's non-key residue is a checked item (2026-12-16)

`WipeItem.KV_SWEEP` on Android (`WipeRoutine.deleteResidue`) runs last, after the kept Tor is discarded and the
`tor_direct` trees are deleted, and is DELETED only when every part read back gone
(`AndroidWipeResiduePolicy.verdict`): the plain prefs files of `PREFS_FILES` (now including `secure_prefs`, XML and
`.bak`), the attempt-token key-store entries (`AttemptTokens.eraseAll()`'s result, no longer discarded), both
UnifiedPush key-store aliases (`UnifiedPushSupport.keySurfaceGone`), and the Tor residue (both `tor_direct` trees +
the legacy warm blob, proven at most once per wipe). Unproven → the wipe stays unresolved and is retried like any
key item (on resume, the Retry button, and once more in the panic wipe right after its Tor is stopped). Like a key
item it holds the RAM latch, so no new key or setup happens until a retry proves it; every part is a delete plus a
read-back that a later pass can finish, and the latch dies with the process. Log lines carry flags and class names
only.

### `vlt_abk` reads three ways; the re-harden nudge is wired (2026-09-08)

- `isAuthBoundKeyStrict()` used to `catch (Exception) { true }`, collapsing a transient device-key OUTAGE and a
  blob-shaped AEAD FAILURE into "already strict" — one zero-crypto write of ≥28 base64 bytes into `vlt_abk`
  (prefs XML on Android; the iOS Keychain item is `WhenPasscodeSetThisDeviceOnly` and not forgeable from a locked
  image, so the write primitive is Android-realistic only) permanently suppressed `maybeReconcileLegacyAuthBoundKey`,
  pinning a PRIVATE vault on the legacy device-credential-openable Lever B key. Now: `KeyUnavailableException` → true
  (outage, do not rotate), `SelectorMetaDamagedException` → false (tamper evidence; the reconcile is separately gated
  on `supportsAuthBinding` + a present recovery blob, non-fatal, and rewrites the slot on success, so damage
  self-heals). `needsLeverBReharden()` finally has consumers: both protection-level settings screens show a compact
  notice (`lever_b_reharden_notice`) pointing at the existing disable→enable flow.

### Move to new device: logical bundle, freeze gate, counter jump, read-cap rotation (2026-09-09)

Design: `docs/device-move.md`. Contract: `MoveContracts.kt`. What every future reader must keep true:

- **The vault FILE never moves.** Android created its vaults in SQLCipher passphrase mode (now
  usually opened raw with the ADOPTED K' — see "Android adopts SQLCipher's raw-key mode") and
  iOS keys raw with the dbKey itself, so the file is not portable even with the key. The bundle is a logical export
  (`VaultSnapshotIo.export`): contacts, every inbox row, groups, members, and `_meta` rows that
  pass `MoveMetaPolicy.isAllowedKey`. `MoveMetaPolicyPinTest` fails if any key in
  `ratchetMetaKeysForContact` is not carried (found the hard way: `ib-bound-seen/`). No `vlt_*`,
  KDF params, verifier, attempt counters or inactivity anchors ever travel; the new phone
  provisions a fresh vault through the untouched `provisionCredentialAndVault` and imports after
  its first unlock.
- **`mig_frozen` is the durable authority on the old phone**, written before anything else in
  `beginExport`. It is enforced INSIDE `MessageManager` (`moveFrozen(op)`): every contact-facing
  send/poll/peek/mint-pair/rotate and `allPushableInboxes` refuse with their existing failure
  shape and make zero HTTP calls. The provider gate in `SessionManagers` is belt-and-braces, not
  the guarantee. Only the transfer primitives (`mintInbox`, `postMoveChunk`, `peekMoveInbox`,
  `drainMoveInbox`, `deleteInbox`, `rotateOwnedInboxReadCap`) stay open — a transfer inbox has no
  contact, counter, epoch or chain. `quiesce()` stops loops but keeps Tor and the MessageManager
  alive; a relaunch over a frozen vault is frozen without any MoveManager involvement.
- **There is no epoch to bump.** `messageEpoch` derives from `sharedSecret`. Import adds
  `MoveConstants.COUNTER_JUMP` (10 000) to `outboundCounter` and `outboundCtlCounter` once
  (guarded by `mig_imported == bundleId`, written LAST in the import transaction). Peers accept
  gaps, never reuse.
- **Sealing:** 20-byte CSPRNG code (Base32, never persisted, `scrubInMemory` on background/lock),
  `HKDF(code, salt = inboxId, info = run:migrate:v1)`, AES-GCM per chunk with
  `inboxId‖bundleId‖index‖count‖label` as AAD. Every chunk is exactly 60 028 bytes on the wire
  and is POSTed RAW — never through `padMessage`/the envelope (that lands 28 bytes over the
  relay's 64 KiB `maxBlobBytes`). `?ttl=1800`, `X-No-Push`, drained by a bare `GET`, then
  `DELETE` under the read cap.
- **Plaintext buffer lifetimes (RÚN-04 part a, 2026-11-23).** `MoveManager.uploadBundle` draws the code before the
  encode and zeroes the serialized bundle (`plaintext`) in a `finally` around `MigrationSeal.seal`, so it is zero
  before the first upload and before any failure-path inbox `DELETE`, handle write or `Ready`. `importFromHandle`
  zeroes the transfer code and the drained chunks in a `finally` around `MigrationSeal.open`, and the opened
  plaintext in a `finally` around `MigrationBundleCodec.decode`, before the import transaction, the transfer
  `DELETE` and the read-cap rotations. `encode`/`seal`/`open`/`decode` do not suspend, so a cancel cannot land
  between a buffer's creation and its wipe; the function-level `finally` wipes stay as backstops. The snapshot's
  `sharedSecret` arrays are still not wiped (rows read from the live vault; undecided). `MoveTransferBufferLifetimeTest`
  observes the owned arrays through the internal `bundleEncoder`/`bundleOpener` constructor seams; it proves
  the lifetime of those arrays only, not of GC/JIT copies, Strings, platform crypto or HTTP buffers, or swap.
- **Byte-oriented bundle codec (RÚN-04 part b, 2026-11-23).** `MigrationBundleCodec.encode` writes the document
  piece by piece into a `WipingByteSink` (growth doubles; every outgrown backing array and the final working
  array are zeroed; a throw mid-encode zeroes the partial document), and `decode` scans the bytes
  (`MigJson.parseBundleDocument(ByteArray)`), decoding each string token on its own. Neither side builds a
  `String` or `StringBuilder` of the whole bundle any more. **Wire format unchanged, byte for byte**, and so are
  the accept/reject decisions, values and `FormatException` messages: `MigrationBundleGoldenTest` pins the bytes
  the String-based codec wrote (generated from it before the rewrite and passing against it: schema 8/9/10/11
  layouts, v3 contacts and `ref_p` with `bv`, control chars, quotes/backslashes, `/`, U+2028, non-BMP text,
  empty and long fields, empty collections, optional fields present/absent, an 11.9 MB bundle with 8192 rows in
  every array, the 8192 / 200 000 limits, and 86 hand-made decode documents incl. Unicode whitespace,
  duplicates, unknown fields, escapes, malformed input); `MigrationBundleDifferentialTest` compares 3000 seeded
  random bundles + ~4700 byte mutations against a frozen copy of the old codec (`LegacyMigrationBundleCodec`,
  commonTest), on the JVM and on Kotlin/Native. Kept as it was, deliberately (D4): each platform's own UTF-8
  replacement — a lone surrogate encodes as `?` on the JVM and EF BF BD on Kotlin/Native, malformed UTF-8 decodes
  to each platform's U+FFFD sequence — and its own `Char.isWhitespace()` between tokens. Also kept, as found:
  `Long.MIN_VALUE` encodes but does not decode (`strictLong`), trailing bytes after the closing `}` are ignored, and
  an empty identity field encodes but is refused on decode. **What remains (D2, by design):** the per-field Strings
  — the `VaultSnapshot` model is String-typed, so capabilities, ratchet state (`dr/*`), aliases, meta values and
  the base64 of each `sharedSecret` exist as immutable Strings on both sides, plus the escaped copy of each value
  on export (`jsonEscapeString`; its UTF-8 temporary is zeroed). Removing those needs a byte-typed snapshot and
  `VaultDatabase` changes. Proof limits: `MigrationBundleBufferHygieneTest` observes the sink's retired arrays
  through its `onRetired` seam; "no whole-document String" is a SOURCE guard (`MigrationBundleSourceGuardTest`),
  because an unreachable String cannot be observed; GC/JIT copies (ART's moving collector), allocator reuse,
  platform buffers and swap are outside what any test here can show. `encodeToString`/`decodeFromString` remain
  as test-only text wrappers over the byte paths; production never calls them (also source-guarded).
- **`Moved` is a hint, not proof**: an expired transfer inbox also answers 404. The UI tells the
  user to confirm the new phone shows contacts before wiping; the keep button never disappears.
  `cancelExport` needs `peek >= chunkCount` and refuses on an unreachable relay (no unfreeze
  without proof: two live copies is the fork hazard).
- **Read-cap rotation on the new phone (RÚN-01, 2026-11-23)** goes through the crash-safe
  `rotateReadCap`/`cap-pend` path, unchanged (`MessageManager.rotateOwnedInboxReadCap`); its
  `onRotationCommitted` also evicts whatever push token the old phone left. What changed is how the
  OBLIGATION survives. Code: `MoveRotationObligations.kt`.
  - **Committed with the import.** `moveRotationObligations(snapshot)` is a pure function of the
    bundle: every inbox row in `OWNED_READ_DIRECTIONS` (superseded rows included, classified later)
    plus the main/control/group inboxes every pending introduction (`ref_p`) minted — those have no
    `inbox_ids` row until the introduction finalizes, so before this they were never rotated and the
    old vault copy kept working caps for them. `VaultSnapshotIo.import` writes the list
    (`mig_rotate_pending`) and the marker `mig_rot_v` = `"2"` INSIDE the import transaction, before
    `mig_imported`. Reopening the store therefore shows either no committed import or a committed import
    with every obligation; a failed obligation write rolls the whole import back (`IMPORT_FAILED` —
    the bundle is already drained, so the old phone re-issues, as for any import failure).
  - **No cap on the list; bounded work instead.** The old writer kept only 256 entries (≈ 85 contacts),
    silently losing the tail on any interruption. The list is now uncapped (bounded by the bundle) and
    keeps the old comma grammar, so a list an older build left reads unchanged. The background pass
    right after the import works through the WHOLE list in batches of `IMPORT_BUDGET` (16), trying
    each entry once, and stops when only unconfirmed / deferred / ambiguous entries remain (so the old
    copy's caps die during that session, as before this change, not over tens of minutes of sweeps);
    each control sweep then spends at most `SWEEP_BUDGET` (4) rotations and looks at no more than
    `MAX_CLASSIFY_PER_PASS` (64) entries. An unconfirmed entry, a referral-deferred one and an
    ambiguous one go to the BACK, so a failing head never starves the tail.
  - **One writer view.** At most one pass runs per process (`MoveRotation.tryBeginPass`; the sweep skips
    while the import-side pass runs), and every list mutation is a re-read-modify-write under a
    process lock held only for that read and one write (never across relay I/O), so neither can
    overwrite the other's copy.
  - **Never across an export (review 2026-11-23).** The rotation primitive is deliberately not
    freeze-gated (it is the new phone's step), so a phone that imported and then starts its OWN move
    could otherwise rotate during or after that export: a PUT landing between the snapshot's `_meta`
    and inbox reads ships the old cap while the relay holds the new one, and a pass still running
    after the next phone imported rotates caps that phone now owns — a dead inbox, pair again. So
    `runExport` calls `MoveRotation.claimForExport` before it writes `mig_frozen`: it asks the running
    pass to stop, waits for the rotation in flight (≤ 300 s, else the export fails retryably with
    nothing frozen), holds the pass slot across the freeze write, and every pass (background and
    sweep) re-checks that request and `mig_frozen` before EACH rotation. `persistRotatedCap` is
    compare-and-set (it writes only over the cap the rotation started from).
  - **Verdicts, each counted separately (`MoveRotationVerdict`).** `ROTATE`; `DEFER_REFERRAL` (named by
    any live `ref_*` value — kept, rotated once the record resolves; the old sweep DROPPED these);
    `KEEP_UNKNOWN` (an ambiguous read — kept); and the documented exclusions `DROP_INVALID`,
    `DROP_NOT_OWNED` (outbound rows hold the peer's write cap), `DROP_NO_CAP`, `DROP_SUPERSEDED`
    (an older row of the same contact and direction: the rotation path can only rotate the operational
    row; whether such an inbox is still alive on the relay is not established) and `DROP_NO_ROW` (the
    contact was deleted, or a referral expired before finalize). An absent row is dropped only on
    positive evidence: a second read agrees, the vault is open, it still answers `mig_imported`, AND a
    different query agrees (the full row set answers and lacks the id; for a vault with no row at all,
    the contact table answers empty too) — a closed iOS vault reads as "no rows" and the iOS bridge
    answers an EMPTY result on a query error. A null operational lookup falls back to the shared
    chooser over the full row set. A failed referral scan rotates nothing that pass.
    **Superseded owned rows**, from the code: our own inbound rows are superseded only by the
    group-inbox self-heal (`backfillMintAndAnnounce`), which replaces an inbox the relay answered 404
    for, under our own cap, for the whole streak, and then DELETEs it best effort. The old copy holds
    that same cap, so in the code's model it is not a usable inbox; but the relay collapses
    NOT_FOUND / UNAUTHORIZED / LOCKED into one 404, so a lockout that later lifts (or a relay restored
    from older state) is not excluded by code. Hence the UI wording claims only what is done.
  - **The import does not hold the screen.** `importFromHandle` returns `Success` once committed (it
    no longer reports `SECURING`); the platform then starts `MoveManager.secureImportedInboxes` in the
    background on the session scope (Android `RunViewModel.startMoveSecuring`, iOS
    `IosAppController.moveImportFromHandle` after `onDone`), and the control sweep
    (`retryPendingMoveRotations`) finishes the rest. A lock/wipe cancels the pass; an entry in flight
    stays listed (a second rotation of a cap this device owns is harmless).
  - **Securing state + UI.** `moveSecuringState(db)`: `NotMoved` / `Pending(n)` / `Complete` / `Unknown`.
    `Complete` needs `mig_imported`, the marker AND an empty list, and a missing list counts as empty
    only when the key is positively absent (the key scan answers and does not list it) — a null read
    of an existing key is `Unknown`. Both settings menus show a non-interactive row
    (`move_securing_status`): "Switching your inboxes to new access keys…" while pending, "Your
    inboxes now use new access keys" only after THIS session saw it pending and then finish
    (`MoveSecuringRowLatch`); nothing otherwise. Android reads it on IO; iOS off the main thread,
    re-read every 5 s while the settings sheet is open. The old phone's own copy (wipe it once the new phone
    works) stays the primary instruction: rotation revokes the old copy's OWNER capabilities on our
    inboxes (drain, delete, rotate, push), not its `sharedSecret`s or the peers' write caps.
  - **Phones that imported on an older build** get ONE re-rotation of every owned inbox
    (`MoveRotation.maybeReseedPreFixImport`, run at the top of the sweep): when `mig_imported` is
    present and `mig_rot_v` absent, one transaction writes list := (whatever the old build left listed)
    ∪ every owned inbox row ∪ the inboxes named by live `ref_p` records, plus the marker. Idempotent
    (marker-gated, re-checked inside the transaction), nothing lands on a death before the commit, any
    ambiguous read does nothing that sweep — because the marker makes it one-time, every input must be
    believable: the key scan must list `mig_imported`, an existing list or `ref_p` record must not read
    empty, two owned-row reads must agree, and no owned row while contacts exist defers — never on a
    frozen vault; the same bounded sweep drains it,
    and nothing records "done" — `Complete` is derived from the empty list. It covers every phone that
    ran an import on a build before this change and is now on this build, whatever its old list held
    (lost at the post-commit window, truncated at 256, or emptied by a lock): all their operational
    owned inboxes are re-rotated, including ones the old build already rotated (indistinguishable), and
    an introduction pending at the old move that has since finalized is now an ordinary owned row and
    is covered. What it cannot repair: anything an old-vault copy did before the rotation lands
    (messages it drained, a push token it registered until eviction, an inbox it rotated away from us —
    that entry can then never be confirmed and keeps the row on "revoking", retried within the sweep
    budget), and superseded rows (excluded, as above). Until the re-rotation drains, such a phone shows
    the "switching" line, never the "done" one. Residual: a vault whose inbox AND contact tables both
    answer empty from errors at the same sweep would seed a short list once.
  - **Residual — downgrade then upgrade (Android sideload; the stores offer no downgrade).** A vault
    imported on this build carries `mig_rot_v`. If an OLDER build then runs, its sweep rewrites
    `mig_rotate_pending` truncated to 256, drops referral-referenced entries and never knew the
    referral-minted ones; upgrading again finds the marker present, so the one-time re-rotation does
    NOT re-run and those lost obligations stay lost (the state may read `Complete`). Not handled in
    code.
  - Full re-mint + announce is still deliberately deferred (phase 3). Tests: `MoveRotationBoundaryTest`
    (rollback-capable vault on each side of the commit, > 256 inboxes, a realistic pending
    introduction, the pre-fix re-rotation, transient failure), `MoveRotationObligationsTest`
    (verdicts, closed-vault absence, bounded pass, concurrent pass + sweep, state + row latch, seed
    atomicity), `MoveRotationReviewTest` (an export started mid-rotation waits and ships the relay's
    caps, a freeze mid-pass stops further rotations, the pass drains the list, EMPTY-answer reads,
    compare-and-set cap persist), `MoveManagerTest`.
- **Residue:** every `mig_*` key lives in `_meta`, survives `deleteContact`/`deleteGroup`
  (a contact delete must never unfreeze a mid-move phone) and dies with `wipeAllTables`.
  `mig_handle` holds `inboxId|readCap|bundleId|chunkCount`; the code is RAM-only.
- **Bundle schema 11 and v3 contacts (2026-11-16).** `CURRENT_SCHEMA` is 11 (what this build READS); what it WRITES is
  `exportSchemaFor`: 11 only when the vault holds a v3 contact or a `ref_p` staged with `bv`, else 10, byte-identical to
  before (owner decision D4 — a move to an older build keeps working until the first v3 pairing). A v3 contact can only
  move together with its `dr/<id>/text`: export, encode, decode and import all refuse a snapshot that lacks it. Details
  in the v3 section, "Device move".

### The connection log is a release-visible surface: fixed phrases only, RAM-only, cleared on lock/wipe (2026-09-11)

`ConnectionLog` (commonMain) feeds the panel behind a triple tap on the connecting caption, in
release builds too. Rules: every `append` builds its text from fixed phrases and numbers — never
an identifier (no inbox id, cap, onion host, URL, contact/group name, token); `redact()` strips
URL/`.onion`/base64url≥32 shapes as defence in depth, not as the guarantee. The phrases are
IDENTICAL word for word on both platforms, and where two rungs share a `Code` the phrase must
still tell them apart with fixed words only — the cold connect-time `NEWNYM` rung renders
`(NEWNYM n/2)` and the stall-watch rung `(NEWNYM n, stall watch)` (2026-09-15; they used to be
byte-identical, and the wire vocabulary is unchanged — the timeline still carries only `NEWNYM`).
**Warm NEWNYM rung (2026-10-07, no new code):** the cold rung retires at the first answer, so a
session that answered and then went dark waited for the heavy ladders — Android's stall watch
starts its 100 s clock only after the 3-miss hysteresis flip (~60–90 s into a warm outage, first
NEWNYM ~140 s in; A13 field timeline), iOS's sustained rung needs 64 s of counted misses (~110 s
in). The shared `MessageManager.shouldFireWarmNewnym` (warm transport only — the exact complement
of the cold rung's `coldTransport`; first fire on ≥ 3 consecutive full-budget probe timeouts
spanning ≥ 28 s, repeat on ≥ 2 fresh ones ≥ 40 s later) with budgets in the shared
`WarmNewnymLedger` (≤ 2 per dark run, ≤ 6 per rolling hour — NEWNYM keeps the guards, but every
fire is one more HSDir fetch, fresh intro/rendezvous circuits and a circuit-build burst at the
guard, so repetition is the anonymity cost) is asked by Android `RunViewModel.maybeFireWarmNewnym`
and iOS `AppState.maybeFireWarmNewnym`; phrase `(NEWNYM n/2, warm)`, code `NEWNYM`. The stall
watch / sustained rung / `.stalled` / `relaunchRequired` backstops are unchanged.
The end of the user's wait is its own code: `REVEAL` (the frame the contact list appears in) and
`PRIME_CAP` (the backstop that reveals without the unread prime).
**The 2026-09-15 change widened the vocabulary from 55 to 69 codes, all produced at the producer:**
the bootstrap ladder is coded by PHASE GROUP (`TOR_BOOT_STARTING` / `_CONN` / `_HANDSHAKE` /
`_ONEHOP` / `_DESCRIPTORS` / `_DIRINFO` / `_AP_CONN` / `_CIRCUIT` / `_DONE`) through the one
shared lookup `TorBootstrapPhase.codeFor` (commonMain — Android reads the tag out of the NOTICE
log line, iOS out of the control port's `STATUS_CLIENT BOOTSTRAP` arguments, and an unrecognised
tag still falls back to `TOR_BOOTSTRAP_TAG`, so a code is never derived from a string); the
consensus-age line splits into the three OUTCOMES `CONSENSUS_FRESH` / `CONSENSUS_STALE` (3 h, a
consensus's own validity window) / `CONSENSUS_UNKNOWN` — the retired `CONSENSUS_AGE` stays on the
RELAY allowlist so older clients are not rejected; HS `CIRC … LAUNCHED` gets
`INTRO_CIRC_LAUNCHED` / `REND_CIRC_LAUNCHED` (LAUNCHED-without-BUILT is the stall signature, the
onion twin of `ORCONN_LAUNCHED`); and the FAST probe failure, previously uncoded, is
`PROBE_FAILED` (sheddable — `PROBE_TIMEOUT` is not). iOS also subscribes ORCONN 0.75 s after the
bootstrap observers are registered instead of only at `.connected`, so the guard-channel phase is
visible during the bootstrap the way it always was on Android.
**CIRC_MINOR (2026-10-06, no new codes):** Tor reports the onion handshake's HS_STATE transitions
ONLY as `CIRC_MINOR … PURPOSE_CHANGED` (`circuit_change_purpose()` never re-emits a plain CIRC), so
until both platforms subscribed to it (Android's event socket `TOR_SETEVENTS_COMMAND`; iOS
`controlEventsFull`, which still carries `STATUS_CLIENT`) `INTRO_SENT` / `INTRO_DONE` /
`REND_JOINED` were never produced (0 of 3677 timelines). Mapping, identical phrases on both:
→`HSCI_INTRO_SENT` "introduction sent" (`INTRO_SENT`); `HSCI_INTRO_SENT`→`HSCI_DONE` "introduction
complete" (`INTRO_DONE`, the ack); `HSCI_INTRO_SENT`→`HSCI_CONNECTING` "introduction refused"
(`INTRO_CIRC_FAILED`, the intro point's NACK); `HSCI_CONNECTING`→`HSCI_DONE` (the give-up after a
NACK) no line; →`HSCR_JOINED` "rendezvous joined" (`REND_JOINED`). Same day: an intro circuit
`CLOSED` with `REASON=FINISHED` or `HS_STATE=HSCI_DONE` is Tor's ordinary post-ack close and no
longer codes `INTRO_CIRC_FAILED` (it did in ~70 % of fast, healthy timelines); `FAILED`, and a
`CLOSED` with any other reason before the ack, still do. Only the event keyword, `PURPOSE`,
`HS_STATE`, `OLD_HS_STATE` and `REASON` are read — never the circuit id, path or `REND_QUERY`.
**Descriptor-fetch re-requests = the earlier bounded HSDir hedge (2026-10-12, no new codes; replaces
the 2026-10-06 4 s watchdog and its per-NEWNYM `DescriptorRefetchLedger`):** a v3 descriptor fetch stuck
on one HSDir is reaped by Tor only after `TestingDirConnectionMaxStall` (5 min) and blocks any second
fetch ("Already a pending directory request"); a control-port `HSFETCH` launches one anyway. Both
platforms parse every event with the shared `RelayDescriptorWatchdog.parseEvent` (compares the
`HS_DESC` HSAddress with the relay's address; only the action leaves it) and feed the SESSION-scoped
shared `DescriptorHedge` (commonMain, lock-guarded, owned by `RunViewModel` / `IosAppController`,
handed to every TorManager). The first `REQUESTED` with no `RECEIVED` (cache miss) opens an episode;
`HSDESC_HEDGE_MS` = 1 s later, if no descriptor yet, ONE BARE `HSFETCH <address>` (no `SERVER=` — Tor
keeps its responsible-HSDir selection and its 15-min recently-asked filter, which `SERVER=` would
bypass) overlaps the pending fetch; `HSDESC_SECOND_HEDGE_MS` = 4 s after that one more re-request may go
out — the only one that uses the `HsDirLedger` pin below. Bounds: ≤ `HSDESC_MAX_IN_FLIGHT` = 2 fetches
in flight, counted from `REQUESTED`-without-outcome EVENTS (a 250 only acknowledges the command) plus
hedges sent < `HSDESC_HEDGE_CONFIRM_MS` = 1 s ago whose REQUESTED has not shown (after that a hedge stops
counting and the panel says "descriptor hedge not started by Tor"); a due hedge blocked by the cap is
deferred until an outcome frees a slot — and since 2026-10-13 (device A/B run: original + 1 s hedge both hung,
the cap held the re-request 24 s) a request older than `HSDESC_PRESUMED_DEAD_MS` = 4 s with no outcome
stops counting toward the cap, so the 4 s re-request always fires when the budget allows;
DESCRIPTOR-STAGE EARLY RECOVERY: an episode still open `HSDESC_STAGE_DEADLINE_MS` = 10 s after its first
request with the budget spent or ≥ 2 requests outcome-less asks the session owner (once per episode) for
ONE NEWNYM through the warm-up rotation's shared gate and budget (`shouldFireWarmupNewnym`, cap 2 shared
with the cold rung; Android `RunViewModel.fireDescriptorStageNewnym`, iOS
`AppState.fireDescriptorStageNewnym`), panel "descriptor stage stalled - requesting fresh circuits" (uncoded)
followed by the usual coded NEWNYM line; it REPLACES the warm-up's own 25 s NEWNYM for that stall (the
warm-up then retries its GET without one); the control arm suppresses it too; ≤ `HSDESC_FETCH_BUDGET` = 4 hedge `HSFETCH`es per SESSION,
charged for every one handed to the control channel (incl. the plain retry after a rejected pin and one
Tor never started), NEVER replenished by an accepted NEWNYM or a Tor restart within the session (a
renewable bound is not a bound; the old "descriptor refetch budget reset after NEWNYM" line is gone) —
only a new session starts a new budget; only before the session's first relay answer. NEWNYM / a new Tor
process reset the in-flight count and the episode (Tor purged its HS state), not the budget. Late
losers: once one fetch is `RECEIVED`, later RECEIVED/FAILED only decrement the count — nothing fires,
and nothing anywhere reacts to `HS_DESC FAILED` but the panel line, so no NEWNYM can retire the winner's
circuits. A REQUESTED matching a hedge we sent never opens a new episode. Android's pre-unlock warm-up
`HSFETCH` is the PRIMARY fetch, not a hedge, and is not charged (its REQUESTED does count in flight).
Commands go out on the COMMAND connection (Android `TorManager.requestHsDescriptorFetchCode` — the event
socket stays events-only; iOS `TorManager.requestHsDescriptorFetch`, whose observer passes `650`s
through to the persistent tap). Panel lines (uncoded, platform log + ConnectionLog, identical text from
`DescriptorHedge.Companion`): "descriptor fetch hedged after 1s (n/4)", "descriptor fetch re-requested
after 4s more (n/4)", "descriptor hedge not started by Tor", "descriptor hedge budget spent" (once per
session), "descriptor hedge off (control arm)" (once per session). The coded trace is Tor's own extra
`HSDESC_REQUESTED`. NO-HEDGE CONTROL (device A/B run, debug builds only — `setNoHedgeControl` refuses in
release): `WDIO_DESCRIPTOR_HEDGE=off` makes the multi-device harness pass iOS `--test-descriptor-hedge-off`
/ Android `--ez TEST_DESCRIPTOR_HEDGE_OFF true` (persisted by the debug TestHooks until the next TEST_WIPE
launch without it). Tests: `DescriptorHedgeTest`.
**HSDir pin for descriptor re-fetches (2026-10-08, no new codes):** the two worst prod connects
(Android 110 s, iOS 215 s) both had an `HS_DESC RECEIVED` from a healthy HSDir before a NEWNYM; the
post-NEWNYM re-fetch then hung on a dead HSDir again, because NEWNYM purges Tor's recently-asked-HSDir
memory (`hs_client_purge_state`). Measured from a desktop client: of the onion's 6 HSDirs that period 3
dead / NOT_FOUND, 1 slow, 2 answering in ~0.5 s — stable for the whole HS time period. The shared
`RelayDescriptorWatchdog.parseEvent` now also reduces the `HS_DESC` HsDir token (`$FP~nick` /
`$FP=nick` / `$FP`) to its strict 40-hex fingerprint plus the allowlisted `REASON=` of a FAILED, and
the per-Tor-process `HsDirLedger` (commonMain, lock-guarded, RAM only) keeps `goodHsDir` = the HSDir of
the latest RECEIVED (unless already bad) and `badHsDirs` = every FAILED HSDir (any reason) plus every
HSDir whose REQUESTED was unanswered when the hedge's SECOND re-request fired. That re-request (never
the 1 s bare hedge) first books the stall, then goes out as `HSFETCH <addr> SERVER=$<good>` when a good,
non-bad HSDir is known, else plain; a `551`/`552` to the pinned form drops the pin and retries plain at
once, charged as one more hedge `HSFETCH` (skipped if the session budget is spent). NEWNYM does NOT clear the ledger (only its pending REQUESTEDs, which Tor
cancelled); a new Tor process does (Android: per `startAttempt`; iOS: a process-wide static, tor_main
runs once). Feeds: Android's event socket (`TorControlEventReader` → `TorManager.onRelayDescriptorEvent`);
iOS's raw-650 tap feeds the ledger on Tor's queue, so the fingerprint never becomes a Swift value. The
fingerprint is SENSITIVE: written into the `SERVER=` argument only (validated `SERVER=\$[0-9A-F]{40}` on
both platforms before it reaches the authenticated socket), never logged; the only lines are the fixed,
uncoded "descriptor refetch pinned to the last good directory" / "descriptor directory pin dropped"
(`HsDirPinParitySourceTest` scans every log call site for fingerprint-bearing interpolations). First-fetch
capture: Android holds `Connected` until the event socket's SETEVENTS is live (≤ 1.5 s,
`EVENTS_SUBSCRIBE_HOLD_MS`; normally already true — it subscribes right after SOCKS detection); iOS now
carries `HS_DESC` in its FIRST SETEVENTS (`controlEventsCore`, still with `STATUS_CLIENT`) — no onion
request can exist before the SOCKS readback at `.connected`, so it adds no pre-connect event traffic.
Known limitations: before the first RECEIVED of a process there is no candidate and Tor picks (computing the
HSDir ring from `GETINFO sr/current` + the consensus is out of scope); the pin applies only to the
watchdog's re-fetch, after its 4 s window, never to Tor's own post-NEWNYM fetch. Planned later step: a
persisted "last good HSDir" (vault-scoped, expiring with the HS time period) so a fresh process can pin
its first re-fetch too.
**Several onion addresses for the same relay — the descriptor race (2026-10-23, no new codes):** cold
clients to the dev relay stalled 50–120 s in the DESCRIPTOR phase (control-port trace: `HS_DESC
REQUESTED` with no `RECEIVED` for 60–120 s at that onion's current responsible HSDirs; once `RECEIVED`,
intro + rendezvous took ~1 s), while the same cold clients reached other onions in 1–6 s. The
responsible HSDir set is derived from the onion key + SRV / time period, so a SECOND address of the
SAME relay backend lands on an independent HSDir set; the relay app is address-agnostic (capabilities
and inboxes never depend on `Host`). Config (one way only, 2026-10-23): the existing
keys take a COMMA-SEPARATED list of up to three addresses of the same relay — `relayOnionUrl=a,b,c` /
`relayDevOnionUrl=a,b,c` in `relay.properties`, `RELAY_ONION_URL` / `RELAY_DEV_ONION_URL` in the
environment; list order = slot order, entries trimmed, empty items ignored; a non-empty env var replaces
the file's WHOLE list (never mixed per entry); a single entry is exactly the old configuration. There
are no numbered keys. `generateRelayUrl` emits `RELAY_URLS_FROM_PROPERTIES` /
`RELAY_DEV_URLS_FROM_PROPERTIES` (slot 1 first, slot 1 == the unchanged scalar constant) and refuses
the build when ANY dev entry equals ANY prod entry (case-insensitive, trailing slash ignored), when a
list has more than 3 entries, or when a list of ≥ 2 entries has any entry that is not a v3 `.onion`
URL; the release scrub empties the WHOLE dev list; `scripts/verify-release-artifact.sh` greps the
artifact for every dev entry, and the maintainer-only device check probes every entry (pass = each answers; it
names entries by position only, never by address). The
`RelayConfig` actuals expose `CANDIDATE_URLS` (release-first `when{}`, gated exactly like before —
`verify-release-clean.sh` asserts the new shape) and `BASE_URL` is now the SESSION's address:
`RelayEndpoints.race.currentBaseUrl()`. The decision is the shared `RelayAddressRace` (commonMain,
process-wide — it describes Tor's descriptor cache, which a kept-warm Android daemon carries into the
next session): once per Tor HS state (Android: at `Connected` or at control-channel-up, whichever is
later, plus the warm-up's own call; iOS: right BEFORE `.connected` is published — `HS_DESC` is in the
first SETEVENTS; both: again after every accepted app-fired NEWNYM, and Android per Tor child) one bare
`HSFETCH <addr>` per address goes out at once on the COMMAND connection. Both platforms parse every
`HS_DESC` against all addresses (`RelayAddressRace.parseDescriptorEvent` → `RelayDescriptorWatchdog.
parseEvent(line, list)`, only the slot INDEX leaves it); the FIRST `RECEIVED` of the race wins and its
URL becomes `BASE_URL`; a `FAILED` of one address never ends the race. The winner is STICKY across a
NEWNYM / new Tor process until the re-race decides (never back to a slower slot 1 meanwhile).
DEMOTION (2026-11-15; prod incident that morning: three in-process Tor restarts + NEWNYMs failed, a
fresh process worked — the race is process-wide and decides on the DESCRIPTOR, so an address whose
descriptor is fetchable but whose intro/rendezvous is dead kept winning until the process died):
`RelayAddressRace.demoteUnansweredWinner` (via `RelayEndpoints`) runs where a stall ladder GIVES UP —
Android `RunViewModel.restartTor` (the auto restart after the stall watch's two NEWNYMs AND the manual
Reconnect, after the internal-retry deferral, before the transport is torn down), iOS
`AppState.maybeLatchStalled` (the `.stalled` latch — iOS cannot restart Tor) and `reconnectRelay`
(before its NEWNYM). Never in external SOCKS proxy mode, never pre-unlock (speculative start, warm-up,
keep-alive adoption never call it). Rule: no-op with ONE address; refused when the winner had a real
relay answer since the current Tor HS state began (`noteRelayAnswered`, fed by every
`MessageManager.markRelayRoundTripCompleted` and an answered warm-up; cleared by
`noteTorHsStateReset`); refused when the current winner only inherited the session from a demotion and
has not had a Tor HS state of its own yet (so iOS's `.stalled` latch + Reconnect cannot burn two slots
without a race in between). Effect: the demoted slot leaves `BASE_URL` AT ONCE (first non-demoted slot
in list order; the switch hook aborts the stuck probe); its `RECEIVED` cannot decide a race while a
non-demoted address is still in it (held, and it wins after all if every other address `FAILED`); the
hedge targets non-demoted addresses first. At most N-1 slots are demoted (demoting the last eligible
one clears the set first — it rotates, never deadlocks). Lifetime: until the first real relay answer
anywhere in the process (clears the whole set), RAM only. Panel line (uncoded, both platforms from
`RelayAddressRace.demotedPhrase`): "address K of N set aside after no answer - using address M" — slot
numbers only. Tests: `RelayAddressRaceDemotionTest`, `RelayAddressRaceParitySourceTest
.bothLaddersDemoteWhereTheyGiveUp_andAnswersFeedTheRace`. A winner
CHANGE calls the session's hook (`RunViewModel` / `IosAppController` bind
`MessageManager.noteRelayAddressSwitched`): the probe / batch peek in flight is queued on the loser's
descriptor, so it is aborted and re-run at once exactly like the NEWNYM abort below (unbooked; panel
"probe #N: abandoned for a faster relay address in X s - re-probing", uncoded). `MessageManager`
resolves its captured base URL at USE time (`RelayEndpoints.resolve`), so an instance built before the
race decided follows the winner; push registration, bug reports, debug mode and telemetry read
`BASE_URL` at use time too. The pre-unlock warm-up waits for a BEGUN race (≤
`RelayAddressRace.WARMUP_WAIT_MAX_MS` = 15 s, inside its own 25 s attempt budget; the GET keeps ≥
`RACE_MIN_GET_SECONDS` = 10 s), then sends its one `GET /` to the winner — so the full-budget
classification is unchanged; a race that was never begun (no control channel) is never waited for.
THE HEDGE ACROSS ADDRESSES: one `DescriptorHedge` per session as before — the budget of 4 is NOT
multiplied by the address count. While a race is open, the hedge sees the addresses as ONE logical
descriptor (every racing REQUESTED counts in flight; the first RECEIVED of any address closes the
episode), so with ≥ 2 addresses the racing fetches already fill `HSDESC_MAX_IN_FLIGHT` = 2 and the 1 s
hedge is deferred until they are presumed dead at 4 s — the race IS the early overlap. Each hedge then
targets the next address not `FAILED` in this race, round robin in slot order
(`RelayAddressRace.hedgeTargetSlot`); the SECOND stage pins via THAT address's own ledger
(`HsDirLedgerSet`, one `HsDirLedger` per address — each has its own HSDir set). Once decided, only the
winner is hedged, a loser's later REQUESTED is not fed to the hedge (it is not the relay's descriptor
miss) and a loser's outcome is fed only to retire a request the hedge counted. The 10 s descriptor-stage
NEWNYM therefore fires only when NO address produced a descriptor. The race's own HSFETCHes are primary
fetches, not hedges, and are not charged. `HsCircuitWatchdog` matches circuits / streams to ANY
address. Panel lines (uncoded, platform log + ConnectionLog, identical text from
`RelayAddressRace.Companion`): "descriptor race started (N addresses)", "descriptor race won by address
K of N" — the address count and slot number only, never an address. ONE ADDRESS = TODAY, EXACTLY: no
race, no extra HSFETCH (Android's warm-up keeps its single `HSFETCH` of slot 1), every event feeds the
hedge, `BASE_URL` = slot 1, no wait. Tests: `RelayAddressRaceTest`, `RelayUrlListGenerationTest` (on the
compiled constants), `RelayAddressSwitchTest`, `RelayAddressRaceParitySourceTest`. Follow-up (NOT done,
needs the relay first): a coded "winning slot" for the connect telemetry — the relay's
`/telemetry/connect` allowlist rejects a whole report with an unknown code, so the allowlist must ship
before any app sends it.
**Rendezvous hedge + session SOCKS isolation class (2026-10-25, no new codes yet):** with the
descriptor race the descriptor phase is ~1 s; the slow tail of a first connect is the RENDEZVOUS (prod
1.6.48: iOS 20 s = two `REND_CIRC_FAILED`, `REND_JOINED` ~15 s after `HSDESC_RECEIVED`; Android 15 s =
`INTRO_DONE` 5 s, `REND_JOINED` 15 s). `RendezvousHedge.decide` (commonMain, pure): while a COLD probe
attempt is in flight on a transport that can isolate, `RendezvousHedge.HEDGE_DELAY_MS` (3 s) after the
LATER of the first cold probe start and the session address's `HS_DESC RECEIVED`
(`RelayAddressRace.descriptorReceivedAtMs`, cleared with Tor's HS state), `MessageManager` sends ONE
extra bare `GET /` under a fresh CSPRNG SOCKS5 username (RFC 1929, password `SocksIsolation.PASSWORD`;
method 0x02 ONLY) — Tor's default `IsolateSOCKSAuth` (neither torrc disables it) builds an independent
intro + rendezvous pair for it. First answer wins. **The winner's credential becomes the process's
class** (`SocksIsolation.adopt`) because Tor never attaches a stream to a circuit of another
isolation class, rendezvous circuits included — measured on a Mac Tor 0.4.9 client: after an auth-X
GET joined rend 14, a NO-AUTH GET built rend 16 + intro 17, auth-X again reused 14, no-auth again
reused 16. So every Tor-proxied request (session, push, telemetry, bug report, the next warm-up) reads
`SocksIsolation.current()` per request, like `SocksPortRedirect`; null = today's handshake byte for
byte. Sticky until a new Tor process (`SocksIsolation.reset`, Android `TorManager.startAttempt`; iOS
`tor_main` dies only with the process). A hedge win hands its real answer to the blocked probe attempt
(booked `PROBE_OK`, phrase suffix `(rendezvous hedge)`), then bumps the NEWNYM-abort epoch and aborts the
opted-in requests so a parked `POST /peek` re-sends at once under the new class. Bounds: ≤ 1 per
`MessageManager`, never once the transport answered, never after an accepted NEWNYM (the in-flight
hedge opts into the NEWNYM abort), never without a known descriptor, never on the external-proxy or
direct transports (`RelayHttp.supportsSocksIsolation`; SwiftTorHttp also ignores any credential in
external mode). Android does the handshake itself (`Socks5IsolatedSocket` behind `Proxy.NO_PROXY` +
`OnionLoopbackDns`, which resolves nothing and keeps ATYP DOMAINNAME) because java.net's SOCKS client
only takes credentials from the global `Authenticator`; iOS adds method 0x02 to SwiftTorHttp. The
credential never leaves the loopback and is never logged; the hedge lines are uncoded fixed phrases.
A/B: `WDIO_REND_HEDGE=off` (debug-only control arm, phrase `rendezvous hedge off (control arm)`).
Telemetry codes `REND_HEDGE_FIRED` / `REND_HEDGE_WON` need the relay allowlist FIRST.

**NEWNYM aborts the in-flight probe (2026-10-08, no new codes):** after ANY app-fired `SIGNAL NEWNYM`
Tor accepted (`250`; both TorManagers call one hook, so every rung is covered), the session owner calls
`MessageManager.noteNewCircuitRequested`: requests opted in with `cancelOnNewCircuit` — ONLY the health
probe `GET /` and the unread prime's batch `POST /peek` (read-only) — are aborted (Android OkHttp
`Call.cancel()`; iOS `SwiftTorHttp.cancelNewCircuitSensitive` cancels the NWConnection) and an epoch is
bumped. A probe attempt that started under the old epoch and got no answer is
`ProbeAttemptOutcome.ABANDONED_BY_NEWNYM`: no bookkeeping (not a timeout, not a fast failure — the
NEWNYM rungs' evidence is untouched), uncoded panel line "probe #N: abandoned after NEWNYM in X s -
re-probing", re-run at once without consuming one of the `RELAY_HEALTH_ATTEMPTS` (≤ 2 extra per call);
a NEWNYM no booked attempt has started after yet gives `relayHealthDelayMs` one fast (1–2 s) cycle even
warm, without spending a cold credit. An abandoned batch peek is re-sent once (Failed would drop the
prime onto the slow pre-batch path). Never aborted: sends, mints, cap rotations, push (un)registration
(a failed push-toggle registration is reverted in the UI). Known limitation: a NEWNYM fired while the health
loop is SLEEPING (no probe in flight) waits out that sleep (≤ 12 s warm).
**Hung onion-circuit rung (2026-10-08, no new codes):** evidence — prod Android connects 1 + 7 and
one iOS device run (cycle 4) had descriptor received, rendezvous circuit built, `introduction circuit launched`
and NEVER `built` for 22–30 s (healthy intro circuits build in 0.4–1.0 s on every device measured);
the only rescue was the warm-up's 25 s budget → NEWNYM or the 40 s cold rung, after which a fresh intro
circuit built in 0.5 s. Mirror (another iOS device, cycle 9): `introduction complete`, no `rendezvous joined`
for 26 s (that rendezvous circuit later `failed: TIMEOUT`). The shared `HsCircuitWatchdog` (commonMain,
lock-guarded, per Tor process; `HsCircuitWatchdogTest`) reads `CIRC` / `CIRC_MINOR`: an
`HS_CLIENT_INTRO` **or `HS_CLIENT_REND`** circuit seen LAUNCHED / EXTENDED / CANNIBALIZED and not
BUILT (for rendezvous: nor `HSCR_ESTABLISHED_*`) within `HS_CIRCUIT_BUILD_STALL_MS` (6 s) — rev b, after
an iOS device run, cycle 3 (17.9 s): intro built in 0.4 s, the RENDEZVOUS circuit launched and never built for
23 s; Tor cannot send INTRODUCE1 without the rendezvous cookie, so `introduction sent` never came and the
join rule never armed (both kinds stall in the build phase; the prod cases were the intro side) — or an
intro `HSCI_DONE` (after `HSCI_INTRO_SENT`) with no
`HSCR_JOINED` within `HS_REND_JOIN_STALL_MS` (8 s), gets `CLOSECIRCUIT <id>` on the COMMAND connection
(build rule: that circuit; join rule: the rendezvous circuit in `HSCR_ESTABLISHED_WAITING`, else the
newest one; one circuit is never closed twice in one decision, and the rendezvous build case reuses the
"rendezvous circuit stalled" phrase). Tor's retry circuit is a new id with its own 6 s clock. Only before the session's
first relay answer (after it, tracking is dropped and the post-answer ladder owns stalls); ≤ 3 closes
per Tor process (`MAX_CLOSES_PER_TOR`, the first refused one logs "circuit close budget spent" once) — renewed ONCE by the guard-channel kick, which starts a new channel epoch (2026-10-13, A20e: the
post-kick rendezvous never built while the budget was spent; uncoded "circuit close budget renewed after network
reopen"; bounded at 2 × `MAX_CLOSES_PER_TOR` since `CHANNEL_KICK_MAX_PER_TOR` = 1);
never within 2 s of an accepted NEWNYM (which killed every circuit — the NEWNYM hook also clears the
tracking); Tor's `552 Unknown circuit` = already gone, never retried. **Why `CLOSECIRCUIT` and not
NEWNYM:** closing the one hung circuit makes Tor's own HS client logic retry it — the next introduction
point or a fresh rendezvous point — while the descriptor, every other circuit and the identity stay put;
it spends none of the NEWNYM budgets, and the NEWNYM rungs remain the backstop. Our-onion matching: Tor
adds `REND_QUERY=<onion>` only once the circuit has its HS identity (not on LAUNCHED); a circuit naming
another service is dropped, one without REND_QUERY yet is accepted (pre-first-answer the app dials no
other onion); the address is compared, never copied out. Identifiers: the circuit id lives only in
`HsCircuitWatchdog.Closure` (validated 1–10 digits on both platforms before the authenticated socket)
and is never logged; the only lines are the fixed, uncoded "introduction circuit stalled - closing it
so Tor retries" / "rendezvous circuit stalled - closing it so Tor retries" / "circuit close budget
spent" (the relay allowlist has no generic slot, so no telemetry code; `HsCircuitRungParitySourceTest`
scans the log call sites). Feeds: Android's event socket (`TorControlEventReader.onControlEvent` →
`TorManager.onHsCircuitEvent`, subscribed before `Connected` — see the HSDir pin); iOS's raw-650 tap
(`TorManager.hsCircuitWatchdog`, a process-wide static). Known limitation (iOS): `CIRC`/`CIRC_MINOR` are in the
FULL event set armed at `.connected` (chatty pre-connect GENERAL circuits would disturb the vendored
controller's GETINFO observers), so an HS circuit launched in the few ms before that SETEVENTS is applied
is not seen; intro / rendezvous circuits are launched only after the descriptor fetch (≥ 0.5 s later), so
in practice none is missed.
**Bootstrap-stall rung (2026-10-06, codes `TOR_BOOT_KICK` / `TOR_BOOT_KICK_SKIP` — 71 codes):** a
bootstrap whose percent stands still for `TorBootstrapStall.STALL_MS` (20 s) inside the ladder
(5 % ≤ p < 100 %) gets `SETCONF DisableNetwork=1` + `SETCONF DisableNetwork=0` on the COMMAND connection (Android
`TorManager.kickStalledBootstrap`: both lines in ONE write under `controlMutex`; iOS
`TorManager.kickStalledBootstrap`: two sequential `sendCommand`s from one main-actor turn, each with a
single-reply handler — TORController may hand them each other's reply, so ANY refused reply triggers
one idempotent `DisableNetwork=0` retry). Shared
decision `TorBootstrapStall.msUntilKick` (commonMain, `TorBootstrapStallTest`): highest percent
only (a lower re-report is not progress), clock from the later of the last increase and the last
kick, ≤ `MAX_KICKS` = 2 per Tor process (Android: per start attempt), never within
`NEWNYM_SPACING_MS` (10 s) of a NEWNYM written to that Tor (both `requestNewCircuit`s stamp it). A
skip (channel down, write failed, first SETCONF refused) costs no budget and is not retried until
the percent moves. Progress feeds: iOS the `STATUS_CLIENT BOOTSTRAP` observer; Android the NOTICE
tail (every 5th percent) AND the event socket via `TorBootstrapStall.progressFromControlEvent`
(PROGRESS integer only). Tor semantics (0.4.9 source): Tor runs every complete control line of one
read in order (on iOS the two writes may land one main-loop turn apart — the network is then
disabled for that turn, harmless);
`connection_mark_all_noncontrol_connections` closes OR channels (an OPEN one normally — no guard
blame), directory connections and streams; an unfinished directory fetch goes through
`connection_dir_client_request_failed` — the SAME path as Tor's 5-min stall reaper — so its dir
guard is noted failed (prop271 primary retry 10 min; the sample is untouched) and the fetch is
relaunched; consensus, microdescriptors, state and the monotone bootstrap percent are kept. **The
SOCKS listener is closed and `SocksPort auto` re-binds on a NEW port**, so: no kick once the port
has been handed out (Android: after `Connected` is published, both serialised under
`bootStallLock`; iOS: after `readBackSocksPort` starts — iOS reads the port only at
CIRCUIT_ESTABLISHED, after any kick, and Tor answers commands in order); Android holds `Connected`
while a kick's move is pending and adopts the port from Tor's NEW `Socks listener listening on port`
notice line (one at or past the log length captured before the write) — the old port is never handed
out again, and a lost line fails closed into the unchanged 90 s / 100 s ladder. Panel phrases (built
in `TorBootstrapStall`, identical on both): "bootstrap stalled 20 s at NN% - network re-kicked
(n/2)" and "bootstrap stalled 20 s at NN% - network re-kick unavailable". **Relay first:** the
relay allowlist must carry both codes before a client emitting them ships.
**Network-restore kick (2026-10-25, uncoded — no telemetry change):** the phone's default network
coming back (Android `ConnectivityManager.registerDefaultNetworkCallback` in `RunViewModel`,
unregistered in `onCleared`, needs `ACCESS_NETWORK_STATE`; iOS `NWPathMonitor` in `AppState`,
process-lifetime) drives ONE `DisableNetwork=1`/`=0` toggle through the existing paths, chosen by state
(`TorManager.kickForNetworkRestore` on both: Connected → the guard-channel kick body with its SOCKS-move
follow-up and new-circuit abort; bootstrapping before the port hand-out → the bootstrap re-kick's
commands, progress clock restarted). It spends neither rung's budget and bypasses their gates
(before-first-answer, one-per-process, `MAX_KICKS`), which stay unchanged for their own callers.
Shared decision `NetworkRestoreKick` (commonMain, `NetworkRestoreKickTest`): the first observation is
the baseline (the registration's own initial callback never kicks; a no-network baseline is an
observed loss), a restore = usable network after an observed loss or a switch to a different default
network, 2 s debounce, 15 s own minimum interval (a restore inside it is deferred, never dropped),
no kick on a loss (since 2026-12-09 a loss with no network left drives "No network → Tor's network access off" below). **No toggle when Tor got there first (2026-12-08):** both control-event readers
feed every `GUARD ENTRY … UP` to `NetworkRestoreKick.noteGuardUp()` (before the panel dedupe; nothing
about the guard is kept); if one arrived since the observed loss (for a switch without a loss: since
the switch), the due restore is handled WITHOUT the toggle ("network restore: skipped (Tor reconnected
a guard by itself)"), and without one the toggle waits up to `GUARD_WAIT_MS` = 5 s from the restore
for it, then fires as before. Measured on an iPhone 11 (unlocked, foreground, Wi-Fi off ~100 s): Tor
reconnected its guards within ~1.5 s of the restore by itself; the toggle 2 s after the restore closed
those connections and the first relay answer came 641 s / 648 s after the restore (intro, rendezvous
and directory circuits TIMEOUT until new guard connections ~590 s later; 595 s in a same-day control),
against 56 s with the toggle skipped (DEBUG `--test-network-restore-kick-off`) and 310 s with this rule
(the skip line logged; Tor still reported its primary guards not reachable ~3 min after the restore and
held circuits "waiting for better guard" — faster without the toggle, not always fast). CORRECTION
(same evening, iPhone 12, toggle skipped and the skip line logged in both runs): first relay answer 574 s
and 554 s after the restore. So the toggle is NOT what causes the ~10-minute wait on iPhone; the 56 s and
310 s above were the spread of Tor's own recovery. The rule stays (it avoids closing connections Tor just
reopened and is not worse on Android); the cause of the slow recovery is in "No network → Tor's network
access off" below (root-caused 2026-12-08 night, cured 2026-12-09). Measured on a
Samsung A20e the same day (chat open, Wi-Fi off 84 s, five rounds each; seconds from the phone's new
default network to the first relay answer): with this rule 5, 100, 132, 133 and 80 s (two rounds
ended by the stall watch's Tor restart); with a control build that always toggled 134, 134, 133, 5 and
133 s (four rounds ended by the Tor restart). On Android the restart bounds the recovery at about
130 s and a fresh Tor process answered about 6 s after it started in every round; on iOS there is no
in-process restart. In the slow rounds the descriptor was fetched within seconds of the restore while
the probes kept timing out, with or without the toggle; the stall-watch NEWNYMs in those rounds changed
nothing. **What follows a restore without a relay answer (2026-12-08, owner-approved; measured on phones the
same evening: Samsung A20e, chat open, Wi-Fi off 84 s, five rounds: 28, 4, 28, 6 and 29 s from the new
default network to the first relay answer, the three slow rounds ended by this restart about 6 s after
it, against 5, 100, 132, 133 and 80 s before; iPhone 12, plain-mode chat, two runs: the text showed 88 s
and 91 s after the restore and was gone after the first answer, which came 574 s and 554 s after the
restore):** shared rule `NetworkRestoreRecovery` (commonMain, `NetworkRestoreRecoveryTest`).
*Android — Tor restart after 20 s:* a restore that finds the session open (vault, not move-frozen),
embedded Tor and Tor `Connected` (bootstrap done, not inside its corrupt-state retry; read before the
toggle) anchors `RunViewModel.networkRestoreQuickAtMs` to itself; the re-armed stall watch then restarts
Tor when `QUICK_RESTART_MS` = 20 s after the restore pass without a relay answer, with NO NEWNYM rung for
that pass (measured useless here, and each adds a 12 s probe window). Kept: the `isMidInternalRetry`
deferral and the "still unreachable after the restart - offering manual reconnect" → Stalled tail. A Tor
still bootstrapping at the restore gets no anchor (the full first window as before). Anchoring:
`quickRestartWaitMs(restoreAt, lastAnswerAt, now)` counts from the restore, not from the stall-watch pass
(a reachability flip inside the window does not extend it), returns null once the relay answered at or
after the restore, and null more than 20 s after it — so an unrelated outage later never inherits it; a
newer restore replaces the anchor, any Tor restart and a lock clear it. Cancel: a relay answer flips
`isRelayReachable` true and `collectLatest` drops the pass; for a short outage where the 3-miss
hysteresis never flipped the flag to false, the pass runs anyway and re-checks `answeredSince` (the probe
loop stamps `lastRelayAnswerElapsedMs` before publishing) when the wait ends. Phrase "network restore: no
relay answer 20 s after it - restarting Tor" with the existing code `TOR_RESTART` (no new wire
vocabulary). Flapping: restores fire at most once per 15 s and each re-anchors the 20 s, so a network
that keeps flapping faster than ~20 s never restarts Tor; the worst case is one restart per ~26 s (20 s
window + ~6 s for the fresh Tor to be `Connected` again before the next restore can anchor), i.e. at most
~2–3 restarts a minute, and only while the relay never answers. *iOS — the reopen text after 90 s:* iOS
cannot restart Tor in-process, so when the relay has not answered `REOPEN_HINT_AFTER_MS` = 90 s after a
restore in an open session (embedded Tor; nothing pre-unlock or with an external proxy), `AppState`
publishes `networkRestoreReopenHint` and the contact list shows the EXISTING
`connect_tor_stalled_long_hint` ("Still can't connect. Close Rún completely and open it again — that
starts a fresh private connection.") under the connecting caption (both the empty state and the banner;
under "Still can't reach the relay." in a `.stalled` banner) and in both plain-mode chat relay lines
(a11y id `network_restore_reopen_hint`). Chosen over `connect_relay_relaunch_hint` because that one says
the connection "can't recover in this session", which is false here (Tor recovered by itself after 310 s in
one run). A flag next to `relayConnectPhase`, not a phase: `relaunchRequired` is not latched, the process
is not recycled, Reconnect and polling stay, a real `.relaunchRequired` (checked first by every view)
outranks it and clears it. The first relay answer (`noteRelayAnswered`), a lock or a wipe
(`stopRelayCheck`) clears it at once; each restore re-arms the 90 s. Uncoded panel line "network restore:
no relay answer 90 s after it - showing the reopen hint". Android shows no such text (it restarts Tor).
Both owners log "network back: checking Tor"
the moment a restore becomes pending, before the debounce (one A20e restore had a loss line and no
restore line at all; not reproduced in ten later rounds). Embedded Tor only (external proxy / direct → skipped). After the toggle: the stall
watch is re-armed from the restore (Android: full first window, or the 20 s restart window above when
Tor was Connected; iOS: the miss-streak run reset,
`.stalled` → `.connecting`, never `.relaunchRequired`) and the push opt-out ladder's backoff ends early.
Phrases (identical on both): "network restored: tor kick sent", "network lost: waiting for it to
return", "network back: checking Tor", "network restore: skipped (<reason>)" with a closed reason list, "network restore: kick
deferred N s (rate limit)". The network key (Android network handle / iOS interface) is equality-only
and never logged. Tor semantics (0.4.9 / main source): the toggle closes every non-control connection
(no guard blame while `DisableNetwork` is set) and re-binds the listeners, but does NOT clear a guard's
`GUARD_REACHABLE_NO` — primaries marked down during the outage are retried on Tor's own 10-minute
primary schedule (`get_retry_schedule`); recovery before that depends on Tor building through a
non-primary guard. Since 2026-12-09 the stamps are prevented instead ("No network → Tor's network
access off" below). Measured 2026-10-25 (an Android phone, Case A): kick 8 s after the restore, relay DELETE
~2m20s after it (was ~10 min). The 4-pass opt-out ladder had given up before that, so a ladder that
has seen the restore epoch move keeps retrying past its normal passes (15 s backoff, 25 s per pass)
until 240 s after the restore, at most 12 passes in all (`PushRegistration.continueDeregLadder`,
`DEREG_RESTORE_GRACE_MS`, both platforms); those retries log "push dereg retry N (after network
restore)".
**No network → Tor's network access off (2026-12-09, owner order; uncoded — no telemetry change).**
*Root cause of the ~10-minute wait after an outage* (Samsung A20e with Tor's info log, seven rounds,
2026-12-08 night; Tor 0.4.9.17 Android / 0.4.9.18 iOS): while the phone has no network Tor keeps
launching circuits, every guard connection fails, and its three PRIMARY guards get a failure stamp
seconds before the restore. Tor retries a failed primary guard on a fixed 10-minute schedule
(`entry_guard_consider_retry` / `get_retry_schedule`, entrynodes.c). After the restore Tor reaches
non-primary guards within ~2 s (the `GUARD … UP` the apps see), but circuits through them wait in
"waiting for better guard" and are almost never released (`entry_guards_upgrade_waiting_circuits`), then
are abandoned after 45 s and rebuilt. A descriptor fetch needs one released circuit (it works); a relay
request needs an introduction AND a rendezvous circuit at once (it does not). With the app's Tor restart
switched off: 636, 26, 636, 641 and 622 s to the first relay answer; the primaries were retried exactly
600 s after their last failure every time. NEWNYM, a `DisableNetwork` 1→0 toggle AFTER the restore and
`NumPrimaryGuards` do not cure it (guard reachability is RAM only, so a fresh Tor process does).
`DROPGUARDS` is refused: anyone who can cut the network could then force a guard rotation. Why some rounds
get circuits released within seconds (26 s here, 56 s once on an iPhone) is not yet root-caused.
iPhone: the same cause fits but is NOT proven at Tor-log level (no Tor info log is taken on iOS). App-level
evidence (iPhone 12, 2026-12-09, ~90 s Wi-Fi cut): without the cure Tor reported guards down 3–4 times
during each outage and the first relay answer came 119 and 29 s after the phone saw the network back
(574 and 554 s on 2026-12-08); with the cure no guard went down during any hold.
*The cure:* `SETCONF DisableNetwork=1` as soon as the phone has NO usable network, `=0` when one is back,
so Tor launches nothing during the outage and records no guard failure. Shared decision `TorNetworkHold`
(commonMain, `TorNetworkHoldTest`), one per Tor process (Android: per `TorManager`, so a Tor restart starts
with the network on and no hold; iOS: `TorManager.shared`). Rules:
- *Off* only when the OS reports no usable network at all — Android: the default network was lost and
  `ConnectivityManager.activeNetwork` is null (`NetworkRestoreMonitor.isNetworkUp`; a Wi-Fi → mobile
  switch never reads as "no network"); iOS: the `NWPathMonitor` path is not `.satisfied` — and only for
  a Tor that is Connected (bootstrap done, SOCKS port handed out, control channel up). A Tor still
  bootstrapping is left alone: the bootstrap-stall re-kick toggles the same option.
- *On* at once from the restore callback (before the 2 s debounce). The restore that follows sees
  `NetworkRestoreKick.noteTorNetworkOn` (called when the `=0` is decided) and is handled WITHOUT its own
  toggle ("network restore: skipped (Tor network access was switched back on)", no 5 s guard wait), so
  there is never a second `DisableNetwork` toggle after our own re-enable; the stall-watch re-arm, the
  Android 20 s Tor restart window, the iPhone 90 s reopen text and the ladder wake run as before.
- *Fallback* against a missed restore callback (one A20e restore on 2026-12-08 reached the app with no
  callback at all): while the hold lasts, the OS network state is re-read every `RECHECK_MS` = 10 s
  (Android: `activeNetwork`; iOS: `pathMonitor.currentPath`), and iOS also re-reads it on every return
  to `.active` (`AppState.recheckNetworkForTor` from `ContentView.handleSceneBecameActive`). A network
  found that way is handled as the callback would have handled it (restore pending, then on), with the
  phrase "network check: a network is up but Tor was still off - switching it on". The timer exists only
  while the hold lasts. Android needs no foreground hook: a background return is a new ViewModel and a
  held Tor is never handed over (below).
- *Only our own `=1` is undone.* The guard-channel kick stands down while the hold lasts (its `=0` would
  put Tor back on a network that is not there); the network-restore kick and the bootstrap rungs are not
  consulted or fought. A refused `=1` drops the hold and unblocks the port; a refused or unsent `=0`
  keeps it (the re-check retries; the failure is logged once per hold). The state is booked when decided,
  before the command is written: both platforms send control commands in decision order on one
  connection (Android: the FIFO control mutex; iOS: the controller's single queue), so a flapping
  network's off/on reaches Tor in order even while a reply is outstanding.
- *Teardown:* `TorManager.stop()` (both) and iOS `markThreadDead()` forget the hold. A held Tor is never
  kept warm (Android `lockSession` stops it instead of parking it; iOS `armTorKeepAliveOnBackground`
  refuses), so it can never stay off behind us. Android's stall watch does not NEWNYM or restart a Tor we
  hold while there is no network (uncoded line "auto-restart rescheduled - no network, Tor network access
  is off"; a fresh Tor would only record the failures the hold prevents); a hold with a network up (its
  `=0` failing) is not deferred.
- *SOCKS port:* the `=1` closes the SOCKS listener, the `=0` re-binds `SocksPort auto` on a NEW port. The
  port is blocked from the `=1` on (`SocksPortRedirect.beginMove`; requests fail fast, never reach a
  squatter) and re-pointed by the guard-channel kick's readback after the `=0` (Android
  `GETINFO net/listeners/socks` in `switchNetworkOn`; iOS `readBackMovedSocksPort`), which also renews the
  close budget and aborts a request that slipped into the gap; a lost readback fails closed. On iOS an
  unlock during the hold reads MOVING (the published port resolves to the blocked port), never the
  "no listener for the whole wait" relaunch latch.
Phrases (identical on both, tag `NetRestore`): "network lost: Tor network access off", "network back: Tor
network access on", "network check: a network is up but Tor was still off - switching it on", "network
lost: Tor network access could not be switched off", "network back: Tor network access could not be
switched on - trying again". No address, network name or guard ever reaches a line. DEBUG phone proof of
the fallback (Android only): `--ez TEST_MISS_NETWORK_RESTORE true` makes the monitor ignore every restore
callback while it sees no network (`TestHooks`, release stub `false`).
*Measured 2026-12-09 (dev relay; seconds from the phone seeing the network back to the first relay
answer):* Samsung A20e, 84 s Wi-Fi cut: 2.7, 2.0, 3.2, 2.5, 2.6 s, no Tor restart (was 28, 4, 28, 6, 29 s
with the 20 s restart, 636/26/636/641/622 s without it); `=1` 33–170 ms after the loss, `=0` 0.1–0.5 s
after the restore. Fallback (restore callback ignored by the DEBUG switch): 6.8 and 6.5 s, the re-check
switched Tor on 4.1 s after the restore, no Tor restart. iPhone 12, ~90 s cut: 2.4, 3.0 and 99 s.
*Slow rounds on 2026-12-09 (two different causes, one fixed):*
(1) *A cancelled switch-on (Android only, fixed the same day).* The re-check job and the restore
callback's job can both see the network back. When the re-check decided the `=0` first, the callback's job
found the hold over and cancelled the re-check while it was waiting for the control reply: Tor answered
`250 OK`, the code after the reply never ran, the SOCKS port stayed blocked, every request was refused
(`ConnectException`; Tor's log: no SOCKS connection at all) until the 20 s Tor restart. Seen once on the
A20e (hold of 320 s, which ends on a re-check tick). `TorManager.followPhoneNetwork` now runs a decided
step under `NonCancellable` (pinned in `NetworkRestoreHookSourceTest`). iOS runs the step from a dispatch
block that a cancel cannot interrupt.
(2) *Requests accepted but not answered, not root-caused.* A20e, three rounds after holds of 253, 253 and
304 s (of 12 rounds with holds of 240 s or more), and the iPhone's third round (99 s after a ~90 s cut):
the `=0` and the port re-point went through, Tor reported a circuit established within ~1 s and accepted
the requests on the new port, but the first relay probe got no answer inside its 10 s budget, and the
20 s Tor restart ended the round at 27–28 s. No guard went down during those holds. Not the hold length
(eight other rounds of 240–320 s answered in 2.5–11 s, the introduction and rendezvous circuits launched
within 1 s of the `=0`, the cached descriptor used every time). Not one bad relay address either: in
the third round the fresh Tor picked the same address again and was answered in 3.4 s. No such round was
caught with Tor's info log kept, so the stalled onion step is not known. The app sends nothing to the
control port during a hold.
*Android event reader (found by that measurement, fixed 2026-12-09):* a `LocalSocket` reports its read
timeout as a plain `IOException` ("Try again"), not as `InterruptedIOException`, so every quiet 65 s on
the event socket was taken for a broken stream; the reader reconnects once, and the second quiet timeout
ended it for the rest of that Tor process (no descriptor / circuit watchdog input, no guard notes, no Tor
lines in the connection log). A held Tor is silent, so every hold over ~130 s did that. The time now
decides (shared `TorEventIdleRead`, `TorEventIdleReadTest`): a failed read that waited its whole timeout
is the timeout, one that comes back at once is a broken stream. iOS has no such socket (the controller's
event tap).
*Network back: ask the relay now (2026-12-09, owner order; uncoded — no telemetry change).* After an
outage nothing sent a relay request once Tor's network access was back: the session waited for its next
scheduled health probe (8–12 s) or control sweep (60–90 s idle), while Tor answered within 1–3 s of a
request (A20e, nine rounds after ~320 s cuts: the first request left 1.5–11.7 s after the `=0`, every one
answered). Shared rule `NetworkBackAsk` (commonMain, `NetworkBackAskTest`): when Tor's network access is
back on and the SOCKS port re-pointed — the hold's end (Android: inside `followPhoneNetwork`'s
non-cancellable step after `switchNetworkOn`; iOS: when `readBackMovedSocksPort` concludes), or a restore
without a hold whose action completed its toggle (Android: after `kickForNetworkRestore`; iOS: when its
readback concludes) or skipped it because a guard was already up — the session's WAITING loops send their
next request now: the relay check's sleep is ended (Android: a `CompletableDeferred` raced with the
delay; iOS: the sleep runs in a child task that is cancelled) and the control loop's idle wait is woken
through `UnreadSweepWake.networkBack` (same floor and IDLE-only rule as "back to the list"; dropped while
a sweep runs). No request of its own, no timer, no retry: a request in flight is left alone (the port
re-point's new-circuit abort already re-sends it), and a woken request that fails leaves the schedule,
the 20 s Tor restart and the 90 s reopen text as they were. One ask per restore event (a restore that
finds the hold already ended — `TOR_NETWORK_ON` — does not ask again); never with the network down, Tor
not Connected, the port blocked, or no open session. An open conversation already polls every 0.5–1.2 s
and is not touched. Phrase (tag `NetRestore`, both platforms): "network back: asking the relay now".
Measured the same evening (dev relay; seconds from the `=0` reply to the first relay answer, the first
answer from the woken request in every Android round): Samsung A20e, contact list, 84 s cut: 2.6, 2.2,
1.7, 2.2, 1.8 s; 240 s cut: 2.0, 1.6 s; re-check path (`TEST_MISS_NETWORK_RESTORE`): 2.2 s (6.0 s from
the new default network); no Tor restart (was 2.5–11.7 s after ~320 s cuts). iPhone 12, ~90 s cut:
plain-mode chat open, 2.3, 2.5 and 6.7 s, the first answer from the woken probe; three rounds in a
row 30–33 s, where the woken probe and its retry each timed out (10 s budget) and the first answer came
after the stall watch's NEWNYM — the unexplained slow mode (2) above, which a control build without the
ask showed the same evening too (3.2, 3.3 and 30.5 s, two probe timeouts and a NEWNYM in the slow one);
contact list, one round, 4.5 s. On iPhone the gain is small: without the ask the first probe after a
restore already came ~3 s after the `=0`.
*Known residual:* guard failures recorded in the fraction of a second between the network going and the
`=1` landing (and any outage that starts while Tor is still bootstrapping); that restore then behaves as
before — the Android 20 s Tor restart and the iPhone 90 s reopen text stay as the safety nets (they
also cover the unanswered rounds of (2) above).
**SOCKS listener move vs the iOS unlock-time check (2026-11-15):** a Connected toggle (guard-channel
or network-restore kick) re-binds `SocksPort auto` at once; `SocksPortRedirect` blocks the old port,
then re-points it after the readback (~1–3 s). iOS ALSO re-publishes `TorManager.socksPort` and
`.connected` when Tor reports the circuit established again (the circuit-established observer runs
`readBackSocksPort` again — observed 0.5–0.8 s after the toggle, longer on a slow network); Android
never re-publishes `Connected` (the redirect alone carries the move). Before the fix, an unlock
inside that window compared control (new port) with published (old) and called `markThreadDead()`:
a false, one-way relaunch-required on a live Tor (reproduced on an iPhone with the DEBUG
`--test-network-kick-at-unlock` hook, `tests/adhoc/network-kick-before-unlock.spec.ts`). Now
`AppState.authenticateCachedSocksPort` asks `TorManager.querySocksListenerViaControl` (tri-state:
listener / answered-no-listener / silent) and decides with the shared `UnlockPortCheck.decide(published,
resolve(published), answer)`: only a SILENT control channel is DEAD (relaunch). CONFIRMED (control =
the port the published one resolves to) → SOCKS5-probe that resolved port and wire. MOVING (redirect
blocked), NO_LISTENER, UNTRACKED_PORT → re-check every 500 ms, at most 20 times, with the cached-port
flag held (token-owned; a lock ends the wait); still unconfirmed → never the latch: the published
port is left blocked (fail fast → stalled / Reconnect) or redirected to the port Tor reported on the
authenticated channel, then wired. The stale port is never probed or trusted. The DEBUG suspend probe
uses the same table.
300-line RAM ring, `clear()` on lock and wipe on both platforms, never written to LogBuffer,
logcat, os_log or the bug report. Since 2026-09-14 one narrow egress exists: the connect-telemetry `log` field ships
the `Line.code` of the lines in the connect window — the CODES only, never `Line.text`, and only
inside that report, which since 2026-11-03 is sent only with Debug mode on (see "Connect-time
telemetry" below). The contact list stays hidden
(`contact_list_hidden_until_connected`) until the relay's first answer AND the unread prime has
settled (`REVEAL`). Since 2026-09-15 the prime settles on its **first per-contact result**
(`GroupManager.primeUnreadCounts`' `onContactUnread` — the visible list is already correct and
the peeks still in flight update their own rows in place), or when a pass that emitted nothing
ends (no contacts, no session, every peek failed, move-frozen), or when the **3 s** backstop
(was 10 s) counted from the first relay answer runs out — the only case that emits `PRIME_CAP`.
The rules are one shared pure object, `ConnectReveal` in commonMain
(`ConnectReveal.primeSettle` / `ConnectReveal.contactsReady`, `UNREAD_PRIME_REVEAL_CAP_MS`),
driven by `RunViewModel.settleUnreadPrime` and `AppState.settleUnreadPrime`, so neither the
semantics nor the panel phrases can drift between platforms. The displayed percent is
`BootstrapProgressPacer` (monotone, geometric creep, 100 only on a real answer).

### Relay-advertised client version (`ios-version` / `android-version` response headers, 2026-08-26)

The relay may append two optional response headers to EVERY main-server HTTP response (including
its default `GET /` 404 — the first request of every session — and every rejection path; never on
the admin port): `ios-version` and `android-version`, each strictly `MAJOR.MINOR.PATCH` with 1–4
ASCII digits per component and ≤ 14 chars total (the relay refuses to START on anything else, so
a typo cannot masquerade as "not configured"). They are the only relay→client channel that is
not a message blob, and they cross a trust boundary — the relay is untrusted — so the client
holds these rules (`UpdateCheck.kt`, `UpdateNudge.kt`, the `MessageManager` transport wrapper):

- **The client never sends its own version.** Nothing about the local build is added to any
  request; the compare is local. Platform is not newly inferable (both headers go to everyone).
- **Allowlisted in the platform actuals, never in commonMain.** Android reads ONLY
  `android-version`, iOS ONLY `ios-version` (both the SOCKS bridge path and the NSURLSession
  simulator path), and both surface it under the single normalised key `app-version` in
  `HttpResult.headers`, capped at 14 chars; the full relay header set never transits the Swift
  bridge (`HttpBridgeResult.appVersionHeader` is one nullable string). Since 2026-12-06 one more header, `theme` (capped at 4096 chars, see the runestone theme section), is
  allowlisted the same way (`relayResponseHeaderMap`, `HttpBridgeResult.themeHeader`).
- **Read once per `MessageManager` instance**, from the first `code > 0` response on ANY endpoint
  (the health probe, the unread prime `/peek` and the warm-gate race on the same transport —
  nothing orders them), via the private `RelayHttp` observer wrapper; later responses cannot
  change it. Exposed as `newerRelayVersion(): String?` (a `@Volatile` getter — no coroutines type
  is exported to Swift), polled by the existing 8–12 s relay health loops on both platforms.
- **Strict parse, upgrade-only, fail-closed.** `parseAppVersion` is a manual range-check walk
  (no regex on relay input — the K/N stack-safety rule; and never `toIntOrNull`, which accepts
  Unicode digits and `+`). `isNewerVersion` returns the remote only when BOTH sides parse and
  remote > local; any ambiguity (including an unparseable LOCAL version) means no nudge.
- **What may reach UI or vault is the re-rendered parsed triple, never the raw header.** The
  modal copy is fixed ("New version available" — no version number in the UI); the store destination is hardcoded
  (`market://details?id=com.vg.run` gated on a `com.android.vending` installer with NO https
  browser fallback; `https://apps.apple.com/app/id6762006510` gated on a present, positive
  `receipt` file). Header values are never logged — an `HttpResult` must never be interpolated
  into a log line now that its `toString()` carries the map.
- **Throttle = vault singleton `_meta` key `update_nudge_v1` = `"<maj>.<min>.<pat>|<epochDay>"`**
  (SQLCipher on both platforms — no Keychain, no journal), written ON SHOW from the UI/VM path
  (never the HTTP thread), never-throws like `consumePushPromptOnce`. Re-arms only on a new UTC
  day or an advertised version STRICTLY higher than the stored one (monotonic). Matched by no
  residue predicate (pinned in `MetaResiduePurgeTest`) — a contact/group delete must not reset it.
- **Trade-offs (2026-08-26):** a hostile relay can (a)
  make the modal appear at a moment of its choosing and thereby time a user-initiated store
  egress (the button is labelled "Open Google Play" / "Open App Store" so the egress is named),
  (b) re-nag once per session by climbing the advertised version, (c) leave ≤ ~40 bits of
  relay-chosen version digits in the `_meta` throttle value of a targeted vault. It cannot inject
  text, choose the destination, or make the client emit anything on its own. The RAM mirror of
  the version (`showUpdateNudge`) is scrubbed in `clearInMemoryIdentifierMaps()` / `AppState.lock()`.
  Suppressing the header (keeping users on an old build) is a known limitation with no regression — the
  copy must never promise the app will always announce updates.

### Relay groups: a member's key can be renewed (wire contract section 8, 2026-12-03)

Owner decision 2026-12-03: a simple renewal now, ahead of the long forward-secrecy plan. The admin asks a
member for a new member key over the 1:1 ratchet (`g2rk`), the member answers with one (`g2key`), and the
admin's next roster lists the new key at the member's slot. The relay and the roster and message formats are
unchanged. Code: `GroupV2Manager` (`renewMemberKeys`, `keyRenewalStatus`, `onRenewKey`, `onNewKey`,
`acceptStep`), tests `GroupV2KeyRenewalTest`.

- **What the record holds now.** `grp_v2s:<gid>` may hold more member private keys than the current one: a
  **pending** next key (one per group, made on the admin's request, never replaced and never expired) and up
  to 4 **retired** own keys, kept only while a held roster version still lists them (at most 48 h, erased at
  the next sweep or unlock after that). They sit in the same single record as the current key, so deleting
  the record (leave, wipe) crypto-erases them together. No new meta key: the shared purge lists are unchanged.
- **Taking the new key into use is ONE commit with the roster's install.** The pending key is tried only
  after the current key failed with `WRAP_OPEN_FAILED` or `OWN_MEMBER_MISSING`. A roster that names any other
  key at the own slot is today's "needs a new invite", unchanged. Never replace a pending key: the admin may
  already hold it, and a member whose roster names a key it has thrown away has lost its place.
- **A blob's own tag is checked with the own key of the blob's VERSION** (current for new versions, a retired
  one for kept versions). That is why the retired key must outlive the promotion by the kept-version window.
- **Store format 6 is written only while a renewal field is in use**; formats 4 and 5 read unchanged, and a
  group that was never renewed stays format 5 (readable by a phone without this revision).
- **`g2rk` / `g2key` are ratchet-only and push-less** (in both `RATCHET_SEALED_GROUP_CONTROL_KINDS` and
  `GROUP_V2_CONTROL_KINDS`: never sent on the static envelope, a static copy is dropped). Message kind 6
  ("my next key") is silent like kinds 4 and 5: never shown, never unread.
- **The answer proves possession.** `g2key` carries `pop`, an HMAC under the pair key between the NEW key and
  the admin key, bound to group, slot, current key and new key. The admin drops an answer without a valid
  proof before it records anything (no conflict mark, no reserved key). Without it another member could read
  a victim's next key from its announcement, send it in as its own first, and block the victim's renewal for
  good (the pending key is never replaced).
- **Names follow the key, on the member's own proof.** The member posts kind 6 under its OLD key before it
  answers the admin, so every other phone can authenticate "old → new". A phone carries the contact link,
  the heard flag, the first-roster mark and the introduction alias to the new key only when it holds both
  that announcement and a DIRECT replacement: consecutive roster versions n and n+1 with the old key, then
  the new key, at the same slot (in either order of reading; if the two versions are no longer both held,
  nothing is carried). Without the announcement the change is shown as a leave and a join: a slot can also
  be reused by another person in one roster, and nothing but the member's own announcement tells the two
  apart. Never carry a name over on the slot number alone, and never across two rosters: a member that
  announced someone else's key and was then removed must not hand its name to whoever is seated there next.
- **What a security claim may say.** Renewal shuts out a vault copy taken BEFORE the request, from the key
  roster on, and bounds what recorded traffic plus that member's phone opens to the time since its last
  renewal (plus the 48 h a retired key is kept). The ADMIN's own key was not covered by this revision (a
  copy of the admin's phone derives every member's wrap key, new keys included); since the next section it
  is renewed too. It does NOT cover: a
  copy taken after the member answered; the member capability and the delivery inbox's read capability,
  which stay with a copy (it can make the member leave, post blobs every phone drops, and lease and
  acknowledge the phone's queued blobs, which is lost delivery, not reading). A copy that answers the
  request first takes the slot and the real phone needs a new invite; when both answer, the admin sees a
  conflict and nothing is committed for that member.
- **Cadence.** The button asks and commits at once. The admin's sweep asks, statelessly, every askable member
  (a linked contact, not being removed, no conflict) whose last request or renewal is a week old; it does not
  depend on the 7-day roster renewal having just run. A received key never lapses before it is rostered. The
  sweep commits at most one key roster per hour and 8 per 48 h, so a phone that was away does not meet more
  than the 32 kept versions. Times found ahead of the clock (a request, a promotion) are brought back to now,
  so a clock that was once wrong cannot block a member's renewal for good.

### Relay groups: wrap secrets and the admin's own key (wire contract section 9, 2026-12-04)

Code: `GroupV2Crypto.secretWrapKey` / `sealRoster(secretOf)` / `acceptRoster(ownSecret)`, `GroupV2Manager`
(`commitRoster`, `installOwnRoster`, `acceptStep`, `OwnKeySwap`, `ownKeyDue`, `prepareOwnKeyLocked`, `keepSecret`),
`GroupV2Store` format 7. Tests: `GroupV2WrapSecretTest`, `GroupV2LookFloorTest`.

- **The hole it closes.** A roster header names the author's public key in clear, and before this revision the
  author's OWN wrap was sealed under the pair key of that key with itself. One private key computed from one
  public key (a broken X25519) therefore opened the content key, the group secret, every chain and every
  recorded message. `GroupV2WrapSecretTest.aRecordedRoster_staysClosedWhenTheCurveIsBroken…` keeps the old
  layout as a must-OPEN control.
- **The wrap secret.** 32 random bytes per member key, made with the key, sent to the admin in the same
  ratchet-sealed pairwise message as the key (`"ps"` in `g2join` and `g2key`); the admin's own never leaves
  its phone. Wrap key = `HKDF(secret ‖ Kwrap, salt = groupId, "run-grp2-wrap2")`. The roster and message
  formats are unchanged, and a member key without a secret at the author gets the plain wrap as before.
- **Try the secret, then the plain key, and FORGET on plain.** A phone that holds a secret tries the mixed
  key first and the plain one second. If the plain one opened the roster, the author holds no secret for this
  key (an app before revision 8, or an admin that took over by a hand-off), and the phone erases its own in
  the same commit. That is what keeps the two sides agreeing without a capability flag. Do not "harden" this
  into refuse-on-plain: the first roster of a new admin would then lock every member out.
- **A new admin holds nobody's secret.** The outgoing admin erases the members' secrets with the hand-off
  roster's install; the incoming one erases its own and its pending key's (both were sent to the admin before
  it) and makes fresh ones at its first roster. Until its next key renewal every member has a plain wrap.
- **The admin's own key** is replaced by a roster the NEW key seals, with a hand-off record to the admin's
  own slot made by the OLD key. Released phones accept it unchanged (the trust walk follows any record from
  the pinned key); phones with this revision also take the record as the succession itself (name and contact
  link carried without the kind 6, no "is now the admin"). It is written ahead like every roster: the pending
  key and the sealed roster in one commit, the swap in one commit with the install
  (`GroupV2PendingRoster.PURPOSE_OWN_KEY`; whichever path installs it drops the written-ahead copy with the
  swap, and a reader drops such a roster that has no pending key instead of refusing the record). Not while an
  invite is open, and no invite while the own-key roster is on its way: the invitee pinned the key the invite
  named, and no hand-off tag exists for a phone that was not a member. Once the pending key exists the
  renewal is carried through at every refresh; a copy of the phone shuts out only if it was made BEFORE the
  pending key.
- **The proof of a key answer is checked against the retired own keys too**: a member answers against the
  admin key it has pinned, which may be the one the admin has just replaced.
- **What a security claim may say.** With every wrap of a roster under a secret, a recording of the relay
  does not open that version from the curve alone. It is exactly as strong as the pairwise channels the
  secrets travelled in: an in-person pairing derives its first ratchet key from values that never crossed
  the network; an introduction-made pairing rests on X25519 between keys the introducer carried, so the
  introducer with the same break could open it. ONE plain wrap opens the version (a member on an older app,
  a member that cannot be asked, everyone after a hand-off until renewed). Authentication (message tags,
  hand-off tags, the answer's proof) and Tor are unchanged. Never write "quantum-safe" or "post-quantum"
  about the app: no post-quantum algorithm is in it, and nobody outside has reviewed this.
- **Not done:** the admin capability is not rotated with the own key (a copy of the admin's phone can still
  disturb or end the group at the relay; it reads nothing of the new version).

### The info window: one SIGNED notice from the relay, shown once (2026-12-03)

The app can show one text from the people who make Rún, in a window, at the start of a session. Code:
`RelayNotice.kt` (commonMain: fetch, verify, language, the shown-once mark), `ed25519Verify`
(`PlatformCrypto`: Tink on Android, CryptoKit `Curve25519.Signing` through the X25519 bridge on iOS), the relay's
`Notice.kt`, and the signing tool `scripts/notice/publish-notice.mjs`. Tests: `RelayNoticeTest` (its sample is signed
by the real tool) and the relay's `NoticeTest`.

- **Wire.** `GET <relay>/notice` answers `204` (nothing published) or
  `{"v":1,"doc":"<base64url>","sig":"<base64url, 64 bytes>"}`. `sig` is the Ed25519 signature over the decoded `doc`
  bytes, which are flat JSON with string values: `{"notice":"7","until":"<unix seconds>","en":"…","sv":"…"}`. A text
  key is two or three lower-case letters, which neither control field is, so a language code can never select a
  field that is not a text. The request carries nothing about the phone (no language, no version, no last-seen
  number): every app gets the same bytes and picks its language itself, English when it has no text of its own.
- **Who a notice is for (2026-12-05).** The signed document may say which apps show it: `from` and `upto` (the
  lowest and the highest app version, both included, `MAJOR.MINOR.PATCH`), `platform` (`android` or `ios`) and `level`
  (the protection levels, by the names the app SHOWS, `decent` / `secure` / `maximum` for the stored
  CASUAL / PRIVATE / MAXIMUM; one to three with commas between) and `debug` (`on`: only phones where Debug mode,
  the consent to send debug logs, is on; `off`: only where it is off); each may be left out. The APP decides
  (`RelayNotice.isFor`, after the signature and before the shown-once check): the request still carries nothing about
  the phone, and the relay serves one file to everyone, so neither the level, the version nor the Debug mode setting of any phone leaves it.
  A notice for other apps is skipped and NOT recorded as shown. An app whose own version cannot be read shows no
  notice that has a range, and a vault whose level cannot be read at that moment (`currentProtectionLevel` threw)
  shows none that names levels: it waits for a later session.
  **The apps made before this (2.0.5–2.0.7)** know none of these fields and show every notice they can read. They
  read the end date under `until` only, so a notice they must not show carries the same date as `ends` instead (one
  of the two, never both): they refuse it, with the signature intact, so a relay cannot hand it to them either. The
  signing tool picks the name (`--from` / `--upto` / `--platform`), and refuses a choice that would split those three
  versions, or choose a platform, a level or `debug` while including them. **Later fields:** a document with a field the app does not
  know is not shown (text keys, two or three lower-case letters, are never "unknown"), so whatever a later version
  adds to say who a notice is for, an app that cannot read it stays silent instead of showing it to the wrong people.
  One notice is published at a time: aiming chooses who sees THE notice, it does not give each audience its own.
- **The window's title (2026-12-05)** may be signed too: `title-<language>` next to that language's text
  (`<language>.title.txt` for the tool; with any title, every language that has a text needs one). The title shown
  is the one in the language of the text shown, never another language's; a notice without one, and every 2.0.5–2.0.7
  app, keeps the app's own title (`relay_notice_title`). One line, at most 60 characters, the same plain-text rule as
  the text; a title that is there but unreadable refuses the whole notice. Both dialogs draw it as plain text.
- **The relay is NOT trusted with the text.** A window the app opens is believed by its reader, so a relay that could
  write into it could tell every user to install something or to type a passphrase somewhere. The app shows only
  what verifies against a public key compiled into it, and not one byte of the document is parsed before the
  signature verifies. The private key lives with the signing tool (`~/.run-signing/notice-ed25519.pem`) and is never
  on a relay host; the relay serves a file (`notice.json` next to the client-versions file, re-read every minute).
  **What a hostile relay can still do:** withhold a notice, or serve one that was really signed and has not run out
  to a vault that has not shown it or a newer one. It cannot write, alter or repeat one.
- **Two keys, never both.** A release build trusts `PROD_KEY` only, a debug build `DEV_KEY` only
  (`RelayNotice.trustedKeys`, on `isDebugBuild`). The dev key's private half is derived from a public string, so
  tests and the dev relay can sign; that is exactly why no release build may trust it, and why a notice signed for
  testing can never reach a store app. Replacing the production key orphans every installed app's window until it
  updates: the tool refuses to overwrite a key.
- **Shown once.** The vault keeps the highest notice number it has shown (`_meta` `notice_seen`, written when the
  user closes the window, never lowered). A notice is offered only if its number is higher and `until` has not
  passed. A window that was up when the session ended was not closed: it is offered again next session. The mark
  dies with the vault, so a wiped or new install sees the current notice once.
- **When.** Once per unlocked session, after the session's first relay answer, off the main thread. The window is
  the lowest-priority startup dialog: never during a forced update, it waits while any other dialog, menu or sheet
  is up, and a session that asked for the store's review sheet shows none (it comes back next session). The
  once-per-session latch is cleared with the session's other state, so an unlock that reuses the process asks again.
- **The text is plain.** Shown verbatim (Android a plain `Text`, iOS `Text(verbatim:)`): nothing is parsed, no link
  is made tappable. At most 1,200 characters; line breaks are the only control characters accepted, and characters
  that reorder or hide text (direction marks, overrides and isolates, the zero-width space, the byte-order mark)
  refuse the whole notice. The zero-width joiner and non-joiner are accepted: Persian and Arabic spelling needs
  them. The signing tool applies the same rule and names the file and the character, so a text the app would
  refuse is never signed. The end date is checked when the notice is fetched AND when the window is about to
  open: a notice can wait behind another dialog long after the fetch.
- **Logs.** Fixed phrases only (`notice: none published`, `notice: refused`, `notice: for other apps`,
  `notice: shown before`, `notice: one to show`): never the number, never a word of the text.
- **e2e.** Nothing is published on the dev relay or the mock relay in normal runs (the mock answers 204 unless
  `MOCK_RELAY_NOTICE` is set). A notice left on the dev relay would open the window on every freshly installed
  test phone and stall any suite that does not expect it: publish for a check, then withdraw.

### The runestone theme: the relay says which bundled pictures to show (2026-12-06)

`RunestoneThemes.kt` (commonMain: `RunestoneThemes`, `RunestoneChoice`, `RelayTheme`), the stores and picture loaders
on each platform (`RunestoneThemeStore`, `RunestonePictures`), the relay's `Themes` shelf in `Notice.kt`, the signing
tool `scripts/notice/publish-theme.mjs`. Tests: `RunestoneThemesTest` (samples signed by the tool),
`RunestoneThemeAssetsTest`, relay `NoticeTest`. Asset pipeline: `assets/runestone/README.md`.

- **Nothing is downloaded.** Every look and layer ships in the app. The relay's document only NAMES a look and layers;
  the worst a hostile relay can do is pick among pictures the owner shipped.
- **Wire.** A response header named `theme` on the relay's answer to `GET /` (the reachability probe, also the
  pre-unlock warm-up request and the first request of every session), the way the advertised app version travels. Its
  value is `-` (none published) or the notice's envelope `{"v":1,"doc":…,"sig":…}` (compact), at most 4096 chars (an
  oversized value is dropped by the transport, `MAX_RELAY_THEME_HEADER_CHARS`, mirrored in `SwiftTorHttp.swift`); the
  signed bytes are flat JSON, string values only:
  `{"theme":"1","ends":"<unix s>","look":"deep-winter","layers":"snowfall,lantern"}`. An answer WITHOUT the header (older
  relay, a proxy's error page, a transport failure) says nothing. The app makes no request of its own for this, so
  nothing about the phone is sent; every app gets the same bytes. `RelayTheme.note` latches the latest value in RAM
  (from `MessageManager.observeRelayResponse` and `RelayWarmup.warmAttempt`; no vault needed), `RelayTheme.answer()`
  reads it.
- **Signed with the notice keys** (`RelayNotice.trustedKeys`: production key in release, dev key in debug). A theme
  and a notice cannot stand in for each other: each reader refuses a field it does not know.
- **What an answer does** (`RelayTheme.Answer`): a verified theme the app can show is KEPT (one line
  `<ends>|<look>|<layers>`) and shown from now on; `-`, and a verified theme this app cannot show (unknown
  look, later format, unknown field, past its end), FORGET the kept one; no header, anything unverified or a transport
  failure changes nothing. A layer the app does not know is left out, the rest is shown. It is applied once per
  session after the first completed round trip and also right after a pre-unlock warm-up answered, so the kept theme
  can arrive before unlock (the passphrase screen).
- **What is shown** (`RunestoneThemes.current`): the kept theme while its signed end date has not passed and the app
  has the look; otherwise the built-in theme (the bundled `THEME` file, from `assets/runestone/THEME`). The end date
  therefore ends a seasonal look on every phone, also one that never reaches the relay again.
- **A layer of one day** (`RunestoneThemes.LAYER_DAY`: `lucia` = 13 December). Shown only on that day by the phone's
  OWN calendar and time zone (`localMonthDay()`), however long the theme that names it holds: the relay names it once
  and the day brings it; nothing is asked of the relay on the day. A debug build shows it every day. The choice is
  worked out again at every activity start on Android and every time the app comes to the front on iOS.
- **Where the kept line lives: PLAIN app storage, outside the vault** (Android `SharedPreferences("runestone_theme")`,
  iOS `UserDefaults`), on purpose: the passphrase screen shows the runestone before anything is unlocked. The line is
  the same on every phone and says nothing about the user or the vault. What it does tell someone holding the phone:
  that the app reached the relay at some time after that theme was published, which the files' own dates already
  tell. A wipe removes it. It is never logged; the shared code logs fixed phrases only.
- **Fetch**: once per session at the notice's trigger (first completed relay round trip), independent of the notice
  and of the vault.
- **The app icon is not part of this**: it ships with the build (the built-in theme's look).

### Headings in the contact list: one vault singleton, never on the wire (2026-12-06)

The user can put contacts and chat groups under headings that fold out and in (plan:
`docs/plan-contact-list-headings-2026-12-06.md`; code: `ListHeadings.kt` in commonMain).

- **A heading's name is never typed.** It is drawn from `ContactAliasGenerator.PLACES` (places of Norse
  mythology, plain ASCII, no name twice on one phone), so a heading says nothing about who is under it.
- **One meta singleton, `list_headings_v1`**: a small versioned JSON document (headings in order, each a random id,
  the name, a folded flag, member ids). In the vault only: nothing in plain app storage, erased by a wipe, carried
  by a device move (`MoveMetaPolicy.allowedPrefixes`). Every size is bounded.
- **Never on the wire and never visible to the relay.** The unread prime / batch peek does not read it
  (`ListHeadingsRelayIsolationSourceTest` fails if `MessageManager.kt` or `GroupManager.kt` names `ListHeadings`);
  what is folded in changes no request.
- **Reading never hides a contact.** Unreadable, unknown version, over a bound: "no headings". The layout shows
  every id the list has exactly once; an id the document names but the list lacks is simply not shown.
- **Writes** are one read-modify-write under one process-wide lock; a failed read is never taken for "no document"
  (on iOS an absent value is confirmed by the key scan before a first write). A damaged v1 document is replaced by
  the next write. A document of ANOTHER version (it opens with `{"v":<integer other than 1>` — a move from a newer
  app, a downgrade) is never written over: every edit answers null and writes nothing; it reads as "no headings".
- **A heading with no members does not exist** (owner decision 2026-12-06). `ListHeadingsState` drops every empty
  heading in its constructor, so the move that takes out a heading's last member (to "no heading" or to another
  heading), `dropMember` and the delete purge all remove that heading in the same write; when none is left the
  stored value is the empty document `{"v":1,"h":[]}`. A heading is only made WITH a member (`newHeading` with a
  null member answers null). `decode` drops a heading left empty after its members are cleaned, so an older
  document is normalised by the next write. `layout` also leaves out a heading none of whose members is listed
  (it has no rows); such a heading still counts in `headings` / `takenNames` / `canMakeHeading` until its last
  member is deleted.
- **An edit only places ids that exist now.** An operation that puts an id UNDER a heading (`newHeading` with a
  member, `moveMember` to a heading, `replaceMember`'s new id) is refused (null, nothing written) unless, inside the
  write under the lock, the id is a contact (`getContact`, secret wiped at once) or a chat group (`getGroup`) in
  that vault. A failed or null lookup is "no". Both lists build their rows from `getAllContacts` / `getAllGroups`
  (relay groups keep ordinary group rows), so every listed row passes. This closes the window where a "Move to…"
  card left open across a delete (a remote group removal, a delete from another flow) would write the deleted id
  back. Taking an id out needs no lookup.
- **Delete and leave**: `deleteContact` / `deleteGroup` on both platforms take the document lock, then remove the
  id inside the delete's own transaction. A document this build cannot read (damaged, or another version) that
  names the deleted id is deleted WHOLE (privacy first). Known residue (accepted, LOW): if the document cannot be
  READ during a delete, the delete goes on and the id stays in the document until its next rewrite; no list shows
  it. There is no automatic clean-up against the live list on purpose: a failed list read answers "empty" on iOS
  and a clean-up would then erase the user's arrangement.
- **Pair again**: `PairAgain.retire(…, oldId, newId)` puts the new contact in the old one's place before the delete
  (through `replaceMember`, so the new contact must be in the vault at that moment, checked under the lock).
- **Logs**: fixed phrases; never a heading name, a member id or a count.

### iOS bounded Tor keep-alive after backgrounding (2026-10-23)

**Lifecycle before:** every `.background` locked the vault, `TorManager.stop()` latched
`relaunchRequired`, and ContentView `exit(0)`ed while invisible — so every open was a cold Tor
(fresh descriptor fetch + intro/rendezvous; prod 1.6.47: almost all connect time AFTER bootstrap),
and a user who re-tapped the icon inside the ~1.3–1.5 s before that exit foregrounded the dying
process, which vanished (`RBSProcessExitContext` "voluntary", no crash report — the "crashes every
other launch" report).

**Lifecycle now** (`AppState` "Bounded Tor keep-alive", decisions in commonMain
`BackgroundTorKeepAlive`, unit-pinned by `BackgroundTorKeepAliveTest`, glue pinned by
`IosTorKeepAliveSourceTest`):
- On `.background` the vault lock + key wipe + every RAM scrub run EXACTLY as before (lock(),
  the notification sweep, `pendingMoveHandle = nil`, the debug lock batch). Only the Tor
  teardown and the `exit(0)` are deferred, and only when the gate passes (evaluated FIRST, before
  the lock — the tier read needs the device key the lock wipes): not a wipe, not
  `relaunchRequired`, not external proxy mode, Tor `.connected`, not an UNLOCKED session that never
  reached the relay (leave-and-return stays the restart remedy for a wedged connect), no device
  lock under way (`protectedDataWillBecomeUnavailable` seen, no did-become-available since — it
  can precede `.background` on a power-button lock, so the observers are permanent, installed in
  `AppState.init`), tier not MAXIMUM/Damaged (Unreadable → the session's authenticated read at
  unlock). Pre-unlock (speculative Tor at the PIN screen) is kept too.
- **The window** is the background-task budget the OS actually grants: `beginBackgroundTask`,
  then `backgroundTimeRemaining − 3 s`, clamped to [5 s, 170 s] (`windowSeconds`; an
  unknown/`DBL_MAX` read is re-read 1 s later up to 3×, then the cap). The task's expiration
  handler is the hard backstop; `protectedDataWillBecomeUnavailable` (device lock) ends the window
  at once — the Tor dir is `NSFileProtectionComplete`, whose keys go ~10 s after that notification.
  No task granted (`.invalid`) ⇒ the old immediate path. The panel/debug log gets ONE uncoded line,
  numbers only: `tor keep-alive window N s (background budget M s)`.
- **The exit race is closed on the main actor with one flag.** Every deadline source carries the
  token of the arm it belongs to; `foreground()` (scene `.active`) invalidates every token; a
  deadline is honoured only while `applicationState == .background` at that instant (`.inactive`
  = the user is coming back). Honoured ⇒ `TorManager.stop()` (the ordinary state-preserving
  teardown, which BLOCKS the main thread ≤ 2 s), then ONE main-runloop turn later
  (`finishTorKeepAliveTeardown`) `exit(0)` only if `exitStillAllowed`: no
  `.active` reached the keeper since the teardown began AND the app is background on that turn.
  A process brought forward during `stop()` does NOT exit; Tor is gone, so `relaunchRequired`
  shows close-and-reopen and the next background recycles at once.
- **Absolute residue cap.** The per-stretch window re-arms on every
  `.background`, so on its own a user tapping back inside each window could keep a process alive
  indefinitely. `RESIDUE_CAP_SEC` = 170 s is measured from the `lock()` that ended the LAST
  UNLOCKED session (`AppState.lastUnlockedSessionLockUptime`; this backgrounding's own lock when the
  vault is open at `.background`; a new unlock moves it on its next lock). At arm the cap left is
  fixed as a deadline; the scheduled window is `min(budget window, cap left now)`
  (`composeWindow`), and with ≤ 5 s (the floor) left the keep-alive refuses and today's immediate
  `stop()` + `exit(0)` runs. A process that never held an unlocked session is bounded per stretch
  only (no unlocked-session residue to bound).
- **Background unlock.** An Argon2 unlock finishing after the user left now lands in
  a process that may survive. `relockIfUnlockedInBackground` locks at once — at the end of
  `unlock()` and `recoverWithCode()` (`.background` only, never `.inactive`: Lever B's Face ID
  prompt is `.inactive`), at every keep-alive deadline (background-gated, before the decision), and
  on a warm return (`endTorKeepAliveOnForeground`, only when Tor was really kept, before adoption).
  ContentView's `.onChange(isUnlocked)` re-lock remains as the second guard.
- **Warm return** (`.active` inside the window): timer/observer/task ended, then
  `adoptKeptTor` — ring cleared, `TOR_REUSED` "reused warm Tor from the previous session" (Android's
  phrase and code) as the timeline anchor, then a NEW SESSION in the same process
  (`beginWarmTorSession`: connect anchor + report latch + reveal latch re-armed, `tor` = 0, `boot`
  omitted, relay-answered latch / early-NEWNYM budget / once-per-session nudges reset). Nothing is
  started: `speculativeTorStarted` stays latched and `TorManager.start()` refuses on `started`, so
  no second `tor_main` is ever attempted; the unlock reaches the live port through
  `startTorOrDirect`'s existing control-confirmed "Tor already up" branch, whose first health probe
  is immediate (stale circuits after the background are the NEWNYM rungs' job). The pre-unlock
  warm-up `GET /` runs again (no HSFETCH). The descriptor race is re-run only if the current Tor
  HS state never decided it (`RelayAddressRace.decidedThisState`); a decided race keeps its cached
  descriptor. The `DescriptorHedge`, `HsCircuitWatchdog`, `HsDirLedger` and the warm-NEWNYM hourly
  cap carry over with the daemon (Android does the same for its adopted Tor).
- **DEBUG measurement mode (2026-10-24, `--test-tor-keepalive-unbounded`, compiled out of
  release — the argument is read inside RunApp's `#if DEBUG`, the static switch and the
  `tor_suspend_probe` element exist only in DEBUG).** The keep-alive bypasses the residue cap and
  the tier gate and never tears down on the window / expiration deadline (the expiration handler
  still ends the task), so the process SUSPENDS with Tor kept; a device lock still tears down, and
  wipe / relaunchRequired / external proxy / not-Connected / wedged still refuse. Every warm return
  runs `AppState.runTorSuspendProbe`: backgrounded seconds, tor_main thread running, an
  authenticated control-port `GETINFO net/listeners/socks` round trip (ok + ms), a SOCKS5 greeting,
  and later the first relay answer (s after return / after unlock) — as uncoded "tor suspend
  probe: …" panel lines and a fixed-key accessibility value. It never changes the outcome: a dead
  Tor is latched by the unlock's own control confirmation as for any user. Driven by
  a maintainer-only device check (not published).
- **Residue, stated plainly:** while kept, the process holds a LOCKED app — no
  vault handle, no SQLCipher key, no Tink/CryptoProvider key, no `MessageManager`, no
  capability, the id maps scrubbed — plus the live Tor daemon (guards, consensus, the relay's
  onion descriptor and circuits, the control cookie in RAM) and whatever FREED heap the unlocked
  session left behind. That freed-heap residue is what `exit(0)` used to clear immediately; it
  is kept INVISIBLE (backgrounded) only until 170 s after that session's lock — wall clock, across
  any number of warm returns (the absolute cap above; ~27 s per background stretch today) — and
  never past a device lock (`protectedDataWillBecomeUnavailable` ends it at once). Time the user
  spends back in the FOREGROUND on the PIN screen after a warm return is not bounded by the cap
  (the app is visible and in use), but the first background after the cap has run out exits at
  once, as before 2026-10-23. MAXIMUM never keeps. Wipes never keep.

### The passphrase is typed on the app's own keys (2026-12-19)

**Why:** ending the process at every lock (next section) clears Rún's own memory, but text
typed on the phone's keyboard also lives in the KEYBOARD's process, which the app cannot end
or clear. Measured on a rooted Android image, release build, MAXIMUM, with the platform's own
keyboard: after the lock, with Rún's process gone, three of six passphrase words were still
readable in the keyboard's memory, and still there minutes later (its text-before-cursor cache
and copies left by buffer growth). With the passphrase typed on the app's keys the same search
finds the passphrase in no process, no file and no swap after the lock.

**What:** wherever the passphrase is typed (unlock, set-up, change, move-to-new-device) the
field is a row of dots and the characters come from keys the app draws:
`PassphraseKeys.kt` (Android) and `PassphraseKeyboardView.swift` (iPhone), both drawing the one
table in commonMain `PassphraseKeyboard` (Latin, more Latin letters, Russian and Macedonian
Cyrillic, Arabic, Persian, digits and signs). The field is NOT a text field: no input method
or text-input session is started, there is nothing to paste into and nothing for a password
manager to fill. Only a passphrase exists on MAXIMUM, so "the passphrase field" and "MAXIMUM"
are the same place; the PIN levels already had their own keypad. The recovery screen (a PIN
level's way back in) keeps the phone's keyboard.

**Nobody is locked out:** a passphrase chosen with the phone's keyboard may hold a character
the table has no key for. `OwnKeyboardStore` keeps ONE flag in plain storage (the lock screen
reads it before the unlock): "an accepted passphrase fitted the app's keys". While it is unset,
the screens that ask for the CURRENT passphrase show the app's keys plus a link to the phone's
keyboard; every accepted passphrase is checked with `PassphraseKeyboard.canType` and sets (or
clears) the flag, and once set the link is gone. A NEW passphrase is only ever typed on the
app's keys, so it always fits. A wipe removes the flag (Android `WipeRoutine.PREFS_FILES`,
iPhone `IosUserDefaultsKeys.all`); a moved vault starts unproven on the new phone.

**The link does not stay for ever: a passphrase that does not fit must be changed (owner
decision 2026-12-22).** Before, a vault whose passphrase held a character without a key kept
the link on every screen that asks for the current passphrase, for good. Now:
- **The decision** is one pure function in commonMain, `PassphraseChangeGate.mustChange(
  strictLevel, acceptedLacksKeys)` = both true. `strictLevel` is the same read as "every text
  field is typed on the app's keys" (next section: Android `RunViewModel.ownKeysStrictNow()`,
  iPhone `IosAppController.ownKeysComposer()`); it fails toward strict.
- **The credential mode is NOT part of it.** `isPassphraseMode()` answers "PIN" when the store
  cannot be read for a moment, so with it in the decision one failed read at the unlock
  (Android) or at any redraw (iPhone) would open the session past the gate. It adds nothing
  either: the fact below already implies a passphrase, since a PIN always fits the keys and a
  change to a PIN clears the fact. `PassphraseForcedChangeSourceTest` pins that neither
  platform's decision calls it.
- **The fact** `acceptedLacksKeys` is `PassphraseChangeGate.lacksKeys(credential)` of the
  credential IN HAND at the moment it opens the vault: the lock screen and the recovery screen
  (recovery keeps the credential and its kind; only the hardware binding goes). It is RAM-only
  session state (Android `RunViewModel.sessionPassphraseLacksKeys`, iPhone
  `AppState.passphraseLacksKeys`), cleared when the session ends (lock, wipe) and when a change
  of credential succeeds. NEVER read from the stored flag: that write can fail and then reads
  "not proven" for a passphrase that fits, and nobody is made to change a passphrase because a
  write failed. The first set-up does not set it (its passphrase is chosen on the app's keys;
  only a debug build's test seam can put another character there, and such a vault is held at
  its next unlock like an older one).
- **The gate** comes after the unlock and before anything else of the session can be reached:
  the existing change screen in SAME mode, not cancellable, with one line of explanation
  (`pin_change_forced_own_keys_notice`, id `passphrase_change_forced_notice`) above its first
  step. That step asks for the current passphrase and still offers the phone's keyboard (the
  old passphrase cannot be typed otherwise; the change screen treats a session whose fact is
  set as unproven whatever the flag says); the new passphrase is typed on the app's keys only.
  The change screen does not ask the mode store what KIND the current credential is when the
  fact is set: the fact already says passphrase, and a failed mode read ("PIN") would show the
  digit keypad, with no way to the phone's keyboard, for a passphrase that has just opened the
  vault. In SAME mode the new credential is of the current kind, so a passphrase too.
  Android: route `passphrase_forced` (`MainActivity`); BACK leaves the app (the Activity
  finishes, the vault locks, the next unlock shows the gate again) and is swallowed while a
  submitted value is being checked or written. iPhone: a branch of `ContentView`'s root chain
  (`needsForcedPassphraseChange`), no dismissal.
- **Order:** frozen move, pending move import, the one-time level chooser, the forced level
  change, then this gate, then the contact list. Android asks ONE function for it,
  `postUnlockRoute` (`protectionRouteFor`, then `sessionRouteFor`), at the unlock, at the
  forced level gate's exit, and at every exit that used to go straight to the contact list
  (both move screens' unfreeze, the move import, the one-time chooser), so the list is not
  composed before a gate. No code names the contact list as a destination any more; it is only
  ever an answer. Two places would let the session past if they trusted that answer alone,
  because with the level UNREADABLE it is "the chooser" and never gets to this gate's question,
  so both also ask `mustChangePassphraseNow()` directly (its own level read fails toward
  strict): the contact list's entry check (`contactListEntryRoute`: forced level change first,
  then this gate, else stay; the chooser's ambiguous answer still never bounces anyone out of
  the list) and the chooser's exit (`afterChooserRoute`: whatever the decision says, except the
  chooser again). No loop: every way to the gate starts with the RAM fact, and a finished
  change clears it before the screen hands on. iPhone's chain is evaluated on every redraw and
  its gate does not depend on the level gates' answers, so it needs none of this.
- **Log lines** of the gate say that the screen is shown or left, never why ("a change of
  passphrase is required before the session: showing it"): a line that named the condition
  would write a fact about the passphrase into the debug log.
- **After the change** the fact is cleared, `OwnKeyboardStore.noteAccepted(new)` sets the
  flag, and the route decision is asked again: the session goes on to where it would have
  gone, and the link is gone on every screen from then on.
- **Wrong entries** of the current passphrase follow the change screen's own rules: each
  check, right or wrong, counts against the daily change cap (`ChangePinAttemptStore`, 100 in
  24 h, the 100th wipes), and does not count against the lock screen's budget. Nothing about
  the gate is stored, so a session that left it unfinished is simply held again after the next
  unlock.
- `PassphraseChangeGateTest` (every combination), `PassphraseForcedChangeSourceTest` (wiring
  on both platforms), `e2e-tests/tests/adhoc/passphrase-forced-change.spec.ts`.

**Rules that are easy to break:**
- NEVER remove a character from the table (`PassphraseKeyboardTest` pins the set): a vault
  whose flag is set has no other way to type its passphrase.
- Every key types exactly one UTF-16 unit; `canType` and the delete key rely on it.
- A new screen that takes the passphrase must use the app's keys
  (`PassphraseOwnKeyboardSourceTest` lists the screens on both platforms).
- Release builds accept no programmatic text and no hardware keyboard in that field. Debug
  builds have a test seam (Android: a "set text" accessibility action; iPhone: an invisible
  view that takes keyboard focus without showing a keyboard) so the device suites can fill it.
- The keys show no pressed state and no preview, like the PIN keypad.

**Not covered by this:** every other text field. On MAXIMUM those are typed on the app's keys
too, by another mechanism: next section.

### Every text field on MAXIMUM is typed on the app's own keys (2026-12-19)

Owner decisions 2026-12-19, after the passphrase: first messages, then every other field
(contact notes, group names, the bug report, the recovery code, the proxy address, ...).
Measured before, on a rooted Android image with the platform keyboard and a release build:
the whole draft and the last word of a sent message were readable in the KEYBOARD's process
after Rún's own process had ended. Measured after (message field, same image, same build
type): draft and sent message present whole in Rún's process while typed, nothing of them in
the keyboard's process while the conversation shows, nothing in any process, file or swap
after the lock.

One mechanism per platform, in one place, so a text field added later is covered without a
change of its own. The fields stay ordinary text fields: caret, selection, paste, a hardware
keyboard and the test drivers' typing work as before.

- **Who:** `ComposerKeyboardPolicy.isStrict(protectionLevelForEnforcement())` on both
  platforms, read at the moment a field asks for its keyboard (Android
  `RunViewModel.ownKeysStrictNow()`, iPhone `IosAppController.ownKeysComposer()`): MAXIMUM, a
  level that cannot be read, and no level chosen yet (the set-up screens). So it also answers
  before the unlock (the recovery screen). Other levels keep the phone's keyboard.
- **Android (`OwnKeysInput.kt`):** a text field asks the platform for an input session.
  `OwnKeysScope` is an `InterceptPlatformTextInput` that on the strict level HOLDS that
  request and never hands it on, so no session reaches the platform and the phone's keyboard
  is neither shown nor given a character. The scope opens the field's own input connection
  itself, inside the process, and the keys commit and delete through it. One scope surrounds
  the whole app (`MainActivity`); its keys are drawn at the bottom of the activity's window by
  `OwnKeysWindowPanel`, a sibling after the screens in the same window (a popup would be
  another window, which the screen reader's and the tests' view of the screen leaves out), and
  every screen makes room with `Modifier.typingPadding()` (`imePadding()` is not used any
  more). A dialog is its own window: `RuneDialog` has its own scope and shows the keys inside
  its card (`OwnKeysInCard`). A dialog that is not `RuneDialog` must not hold a text field
  (`OwnKeysInputSourceTest` sweeps for it).
- **iPhone (`OwnKeysInput.swift`):** a field that takes the focus is asked for its `inputView`,
  the view shown in place of the system keyboard. The getter is exchanged on `UITextField` and
  `UITextView` (SwiftUI's fields are these underneath), and on the strict level it answers with
  the one `OwnKeysInputView`, which hosts the same key panel. The system keyboard is never
  brought up for the field; the system lays the keys out where its keyboard would be, sheets
  and dialogs included. The keys call `insertText` / `deleteBackward` on the field being edited.
  What iOS does inside its own text system cannot be measured from outside; the app no longer
  hands keystrokes to it.
- **The one way out:** "Use the phone's keyboard" for the CURRENT passphrase (previous
  section), on the lock, change, move and recovery screens (recovery takes the current
  passphrase next to the code; the code itself stays on the app's keys). The exception is
  bound to that one field: Android `PhoneKeyboard(allowed)` marks the field's own request
  (`PhoneKeyboardRequest`), which no scope holds; iPhone `PhoneKeyboardField` on
  `PasteBlockedTextField`. Never a flag on the window: another field on screen at the same
  moment (a screen change) stays on the app's keys.
- **Only for vaults that were on Maximum before the app had its own keys** (owner 2026-12-20:
  whoever turns Maximum on from now on gets no way out). The way out is offered while the keys
  are unproven (`OwnKeyboardStore.proven` false), and every NEW passphrase is chosen on the
  app's keys, which proves them. The one remaining way to arrive unproven was a level change
  that kept an older passphrase (Maximum in an older version, lowered, raised again):
  `ProtectionUpgradePlan.needsCredentialChange(target, kindProven, alreadyOnTarget,
  ownKeysProven)` now asks for a new passphrase there, on all four tier screens. A vault
  already on Maximum keeps the way out at its lock screen, because taking it away there could
  lock its owner out; it loses it the first time its passphrase is accepted from the app's
  keys, and since 2026-12-22 a passphrase that CANNOT be typed on them is changed, by force,
  right after the next unlock (previous section: "a passphrase that does not fit must be
  changed"). "Already on
  Maximum" needs PROOF (`VaultSelector.protectionLevelProven`: an authenticated blob with a
  known level), never the enforcement read, which answers MAXIMUM for anything it cannot
  trust. At set-up the proof is written the moment THAT vault is made, before anything else:
  never before, because a set-up that is refused (a vault is already there) must not vouch
  for that vault's passphrase. Accepted: an app that ends between the two writes leaves a
  new vault whose lock screen shows the way out until its first unlock, which is typed on
  the app's keys unless the owner picks the link, and then writes the proof. The other
  order would risk locking the owner of an older vault out, which is worse.
  `MaximumNoPhoneKeyboardSourceTest` holds the wiring.
- **No Debug mode on Maximum** (owner 2026-12-20: the level offers nothing selectable that
  weakens it; Debug mode switches logging on in a release build and sends the lines to the
  relay). `DebugModePolicy.rule(levelRead)`: Maximum and a damaged level = FORBIDDEN, a level
  that cannot be read = UNKNOWN (nothing switched on, nothing revoked), anything else ALLOWED.
  `DebugMode.enforceLevel` runs when a session starts, at every vault open (before the
  consent is re-applied) and after every level write (Android `RunViewModel.holdDebugModeToLevel`
  from `rearmInactivityAlarm`; iPhone `AppState.holdDebugModeToLevel` from
  `setProtectionLevel`); on FORBIDDEN a consent kept from a lower level is revoked in the
  store, so lowering the level later does not bring it back. A revocation the store refused
  is owed for the life of the process: the consent reads off everywhere (`isEnabled` is the
  EFFECTIVE consent), nothing re-applies it and every later check tries again, also after
  the level was lowered or while it cannot be read. On UNKNOWN a release build stops logging
  until a read allows it again, and then the kept consent comes back by itself (Android:
  `holdDebugModeToLevel`, which the settings menu also goes through; iPhone: the same call
  and the upload loop's own retried read). Accepted: a refusal is what the store reports,
  and Android's synchronous write does not report a failed disk commit. The settings row is not shown (iPhone: asked again each time
  the settings sheet opens) and the switch-on call refuses. Accepted: the consent is applied
  at process start before any level can be read, so on the first launch after the update of
  a Maximum vault that had consented, lines are buffered in RAM until the session starts a
  moment later and are dropped with the consent; nothing is uploaded before a vault is open.
  `DebugModeLevelTest`, `DebugModeLevelSourceTest`.
- **Keys:** `ComposerKeyboard.groups` = the passphrase alphabets plus two pages of emoji. The
  emoji are NOT passphrase characters (`PassphraseKeyboard.canType` stays as it was). Editing
  rules (type at the caret, delete one character, held delete = one word) are shared code,
  `OwnKeysEditing`. The key right of the space bar does what Return does in the field: a new
  line where the field takes several lines, else the field's own action (Done; in the iPhone
  message field Send). A number field opens on the digits.
- **Costs, known:** no autocorrect, no word suggestions, no glide typing, no dictation; a
  language without an alphabet here cannot be written on MAXIMUM. Whether to add alphabets or
  a marked way out to the phone's keyboard is the owner's open decision.
- **Not proven:** on Android the platform may still be told caret positions (numbers, no text)
  for the focused window; the measurement above found no typed text in the keyboard's process.

### Ending the Android process after the app leaves the screen (2026-12-10)

**Before:** backgrounding ran the whole-session teardown (`MainActivity.onStop` →
`finishAndRemoveTask` → `RunViewModel.onCleared` → `lockSession(stopTor = true)`), and then the
process stayed CACHED until the OS reclaimed it. A phone review (Samsung A20e + A13, debug build)
found such a process alive 12+ minutes after a lock and after a wrong-PIN wipe, with freed heap of
the session still readable: message text (sent, received, draft), a group name, a contact alias,
and copies of the device key inside Tink's objects. `CryptoProvider.wipeKey()` only drops the
reference; nothing in Java can overwrite those bytes. Ending the process is what clears them.

**Rule now, every tier:** once the app has left the screen, the process ends as soon as no Tor is
kept warm for it. One kill site, `ProcessEnd.kt`; the decision is the pure `ProcessEndPolicy.decide`
(unit-pinned by `ProcessEndPolicyTest`, wiring and the device-key census by `ProcessEndSourceTest`).
Three triggers, identical rule:
- `SESSION_TEARDOWN` — the last statement of `RunViewModel.onCleared`, after `lockSession`
  stopped Tor or handed it to the keep-alive. Covers MAXIMUM, every wipe, Tor not Connected /
  held off / mid internal retry, external proxy mode, no Tor at all, and every teardown source
  (background, Lever C, the multi-window and paused-cover teardowns, a retired vault handle, the
  forced-tier BACK). `onCleared` never runs on a configuration change.
- `KEEP_ALIVE_ENDED` — `TorKeepAlive.expire` (the window's timer, `Service.onTimeout`, the
  service destroyed by the OS), after the kept Tor's blocking `stop()` and the service release.
  A warm return adopts the Tor and keeps the process; the next background starts again.
- `ALARM_WORK_DONE` — the `finally` of `InactivityAlarmReceiver.onReceive`, on every path (boot
  evaluation, evaluate retry, deadline: ignore, re-arm or wipe). The work runs synchronously in
  `onReceive`; the broadcast is taken with `goAsync()` and `ProcessEnd` keeps it OPEN while the
  decision waits on bounded work, then finishes it on every path — EXACTLY ONCE (one owner, `HeldBroadcast`, a locked once-
  guard): a second `finish()` that defers behind `QueuedWork` throws "Broadcast already finished"
  on the queued-work thread, outside any catch, which a phone showed as a crash at launch when the
  alarm receiver ran inside a just-launched UI process. Why the hold (Pixel 7, Android 17, push
  on, 2026-12-10): after a deadline wipe the push late passes hold the wait for ~11–18 s
  (`VendorPush`: settle ≤ 8 s, then passes at 1/4/10 s); the receiver had already returned, the
  process was CACHED, and the cached-apps freezer (on by default, 10 s debounce,
  `CachedAppOptimizer`) froze it mid-wait, so the waiter never ran again and the process that had
  opened the device key stayed for minutes. A process running a receiver is at foreground adj
  (`OomAdjuster`, adj type "broadcast") and is never frozen. Push off (passes ≤ 10 s) and Android
  11 (no freezer) never hit it. After the finish, `PendingResult.finish()` may still defer telling
  the system while `QueuedWork` holds pending `SharedPreferences.apply()` writes, so this trigger
  also WAITs (for at most the same 20 s) until the system no longer reports the process below cached
  importance, i.e. the broadcast is finished. **The alarm's request never gives up (2026-12-10,
  phone finding).** "Below cached" also covers ANOTHER component running in the process: on a
  Pixel a push wake after a force-stop got `BOOT_COMPLETED` in the same process (Android 15+
  sends it to an app leaving the stopped state, so the alarm cancelled by the force-stop is armed
  again), the receiver read the stamp, and the end landed 19 s later, 23 ms after the push's 20 s
  service binding went. One more push would have renewed the binding past the 20 s give-up and
  left the device key in a cached process. So for this trigger only
  (`ProcessEndPolicy.givesUpAtDeadline`): once 20 s have passed SINCE ITS OWN BROADCAST WAS FINISHED
  (`Inputs.waitedOut`; not since the request: the hold may have used those 20 s, and a kill inside a
  deferred finish would lose the pending preference writes) another running component no longer
  postpones the end (a running push callback of ours still does, for its few milliseconds), and the
  waiter keeps polling, once a second, only for our own bounded work. The held broadcast itself is
  finished about 20 s after the request at the latest even when the one worker is busy with an
  earlier request (a main-thread timer, so late by whatever the main thread is late; one owner,
  `HeldBroadcast`, so still exactly one finish, and its time is what the 20 s count from). Known limit,
  unchanged: own cleanup that outlasts the hold in a process nothing else keeps active can be
  frozen with it (cached-apps freezer) until the system thaws or reclaims the process.
  **Phone proof (Pixel 7, same day).** Force-stop, then three pushes ~7 s apart (bindings active
  for 33–34 s after the process start). Build 12ad0c88: no end, the process alive 60 s after the
  last binding, a complete memory image holds the device key (2 of 2). With this rule: the process
  ends itself 21.5–21.6 s after its start with bindings still active (3 of 3); the system restarts
  it for the still-bound push service, that process receives `BOOT_COMPLETED` once more (so it
  reads the stamp again) and ends itself 33–51 ms after the last binding went; nothing is alive
  60 s later. One push only: the end 0.1 s after its binding went. A push to a process that ended
  on its own (app not stopped) gets no `BOOT_COMPLETED`, loads no key and is left cached. Why the
  restarted process is sent `BOOT_COMPLETED` again is not established. Stock Android does not
  deliver a push to a force-stopped app at all (A20e), so there the first start after a force-stop
  is the user opening the app. The app on screen or a kept Tor still
  answer STAY (a UI session then owns the process and ends it by its own rule). A session
  teardown or keep-alive end still gives up after 20 s. While the alarm broadcast is open, a session
  teardown or keep-alive end in the same process waits for it too (`alarmBroadcastOpen`). Were the process to die before that, the platform marks the
  broadcast's delivery to it as failed and moves on (`BroadcastQueueModernImpl
  .onApplicationCleanupLocked` → `finishReceiverActiveLocked(…, DELIVERY_FAILURE, …)`, Android 15):
  no redelivery and no bad-process mark, but writes still queued in the process would be lost.

**Processes the system starts without showing the app never load the device key.** A push wake
(FCM or UnifiedPush), the clipboard clear and every library component (the push SDKs' own
receivers, `FirebaseInitProvider`) run `RunApplication.onCreate` and their callback, and none of
that opens the device key, so such a process holds nothing of the vault and may stay cached like
any app's. The only system-started code that reads with the device key is the inactivity-alarm
receiver (the boot evaluation's sealed stamp read), and that is why it ends its own process. The
Debug mode consent (a device-key AEAD blob) used to be read in `RunApplication.onCreate`, i.e. in
every process; it is now read at the start of a UI session (`MainActivity.onCreate`, after the
wipe-cover check, once per process) and again at vault open (`DebugMode.reapplyPersisted`).
`ProcessEndSourceTest` holds the census: every `CryptoProvider` construction in the app is on an
allow-list with its reason (the ViewModel and `MainActivity`: UI session; `InactivityWipe`: the
launch check, called from `MainActivity` only, and the boot evaluation, called from the alarm
receiver only; `RunPushService.onUnregistered` and `UnifiedPushSupport.destroyLocalPushIdentity`:
`clearLevel(…, vault = null)`, which with no vault has no epoch to advance and never seals or
opens, and the provider is lazy, so the key is not loaded). `RunApplication`, `RunFcmService`,
both `VendorPush` flavours, `ClipboardClearReceiver` and `TorKeepAliveService` may not touch it.

**What a push-started process still holds** (no vault, no SQLCipher key, no device-key keyset,
no contact, message or relay capability): the notification level and the Firebase token cache it
reads from plain app files; the wake's own intent (contentless: message id, sender id); the replay
guard's RAM ring (a hash of the wake key and times); for UnifiedPush, the connector's registration
row (endpoint URL, distributor) and, while it decrypts a wake, the WebPush private key and auth
secret, unwrapped from the connector's own Keystore alias `UnifiedPush` (not the device key; in
the app files only wrapped), plus the decrypted fixed plaintext `{"type":"wake"}`; on a new
endpoint, the endpoint's public key and auth secret before they are sealed under
`run_up_state_key`.

**The decision** (in this order): STAY while a Tor is kept, an Activity instance exists in the
process, the system reports the process at foreground importance (`getMyMemoryState`; a launch
already decided but not yet delivered — the iOS re-tap trap), or an instrumentation runner shares
the process. WAIT (polled off the main thread, at most 20 s; the alarm receiver's request never gives up, see below) while a wipe is in flight, the push
SDK's late delete passes run (`VendorPush.lateSweepsPending`; ending inside them would make their
bounded residue permanent), the keep-alive service has a start or stop not yet finished
(`TorKeepAliveService.startPending`: a kill before it answered `startForegroundService` would make
the system restart the process to deliver it), a Tor child is not proven gone (`TorChildLedger`:
every spawned child until reaped, and every start attempt in flight, which covers the spawn
window), or one of OUR push callbacks is running in this process (`ProcessEnd.pushCallback`, a
counter around `RunFcmService.handleIntent` and every `RunPushService` callback: a session
teardown or keep-alive end never kills a banner being posted; it requests no end; checked last, so
it only turns an END into a WAIT). Without a push callback running, every trigger decides exactly as the phone-proven rule of 895a8014 (pinned over
every input combination; the alarm trigger adds only its broadcast wait). STAY when a wipe's erase is unresolved (RÚN-02: that state is RAM only
and its retry runs on this process's next foreground). Otherwise END. A WAIT that runs out keeps
the process, never kills.

**Never a visible process.** The final step is ONE main-thread message that re-reads every input
and calls `Process.killProcess(myPid())` in the same message, so no Activity callback can run
between the visibility check and the kill. The waiting thread stops early when an Activity
appears. Every request is decided on ONE worker thread, one after the other (each on its own; no
verdicts are merged), and the worker holds still until the main-thread step has run (no timeout,
so a late main thread never orphans that step's verdict), so no two
decisions sample the system state at once. A WAIT at the main-thread step (a push callback began
in the gap) goes back to waiting against the request's ORIGINAL 20 s deadline (the alarm's request: without one), so the process still
ends once the callback is done. Each poll reads `getMyMemoryState` once. That call is served from a process-wide cache
(`RateLimitingCache(10 ms, 2)` in the platform sources: at most two real reads per 10 ms window,
otherwise the cached sample), so the final step is posted at least 12 ms after the waiter's last
read and its own read is a real one (unless two other reads in this process land in its window:
the value is then at most ~10 ms old). Residual window: a launch that system_server decides
between the importance read and the SIGKILL (well under a millisecond on the main thread). What
Android does with such a launch (relaunch in a fresh process, or drop it so the user taps again)
is not measured. SIGKILL, not `exitProcess`: no shutdown hook or library callback runs after the
decision. It is not a force-stop: alarms (the clipboard clear, the inactivity alarm) stay
scheduled, posted notifications stay, and push wakes still start a fresh process (a force-stop
would block both).

**Absolute cap on the keep-alive.** Each background arms a new window, so quick returns to the PIN
screen could keep the last unlocked session's freed heap alive indefinitely. Like iOS, the window
is now `min(120 s, cap left)` with `RESIDUE_CAP_MS` = 120 s measured from the lock of the LAST
UNLOCKED session (`TorKeepAliveHolder.noteUnlockedSessionLocked`, from `lockSession`); a
background that ends an unlocked session starts the cap afresh; under 5 s left the keep-alive
refuses and the process ends with the teardown. A process that never held an unlocked session is
bounded per stretch only (`TorKeepAlive.windowFor`, pinned in `TorKeepAliveTest`). Android does not
end the window at a device lock (iOS does) and does not end it early when the kept Tor dies; both
stay inside the 120 s.

**After a wipe** the next teardown ends the process (a wipe never keeps Tor). The deniable black
cover (`ProcessWipeCover`) only has to hold while visible and through a rotation; a relaunch shows
set-up, as on iOS and as on API 33+ release builds already did through
`revokeSelfPermissionsOnKill`. Nothing after a wipe depends on the process outliving its own
background except the two cases the decision waits or stays for (push late passes, unresolved
erase). A wipe by the inactivity alarm follows the same rule.

**Costs of this design.** Debug mode lines from a push handled while no UI session exists are not
recorded, nor (in a release build with Debug mode on) lines logged in a fresh process before
`MainActivity.onCreate` (the `RunApplication.onCreate` steps). The inactivity alarm stays armed
after its process ends (a kill is not a force-stop); after a reboot it is armed without the app
being opened, and then the process ends. A push or clipboard process stays cached as long as the
system keeps it, holding only the list above.

**Accepted residuals (owner, 2026-12-10).**
- A push the library has acknowledged but not yet handed to our callback at the instant an
  already-pending teardown, keep-alive end or alarm end decides: that one banner can be lost (the
  message itself stays on the relay; the unread dot shows at the next open). Same window as in
  895a8014.
- The cached-apps freezer still applies to the two session triggers: Home pressed within ~8 s of a
  wipe with push on (late passes still running) can leave that process frozen until the system
  reclaims it. The alarm path is not affected (its broadcast stays open).
- No relay-side push deregistration runs on the alarm (or launch) wipe path, by design (it would
  need its own Tor after the wipe). If the Firebase `deleteToken()` / installation delete cannot
  finish (offline phone; its wait is capped at 8 s), the token may stay registered with Google and
  the relay: a wake for it posts no banner (the notification level was erased with the vault), the
  next process clears the SDK's token cache (its restore marker was deleted), and the relay entry
  dies with the inbox.
- The push replay guard's 10 s cool-down is RAM only and dies with a process that ends by our hand,
  so a second wake inside those 10 s can alert again. The same holds when Android itself kills the
  cached process.

- **Residue, stated plainly (Android):**
  - MAXIMUM, any wipe, no keep-alive armed: the process ends right after the teardown, normally
    within a fraction of a second of `onCleared` (a Tor `stop()` blocks ≤ 3 s inside the teardown;
    after a wipe or a push opt-out the push SDK's late passes can hold it up to ~18 s, cap 20 s).
  - CASUAL / PRIVATE with the keep-alive armed: the process holds a LOCKED app (no vault handle, no
    SQLCipher key, no Tink/`CryptoProvider` reference, no managers, maps scrubbed), the parked Tor
    child, and the freed heap of the last unlocked session, for at most 120 s after that session's
    lock, across any number of quick returns; then the kept Tor is stopped and the process ends.
  - Not covered: the cached-apps freezer can freeze a background process before a WAIT finishes;
    it then ends when thawed or reclaimed. A process the rule keeps (unresolved erase, a WAIT that
    ran out, the system still reporting the app on screen) stays as before this change. Process
    death leaves the system's own exit record (`ApplicationExitInfo`), as every LMK kill does.
  - What cannot be zeroed in a kept process: the AES-256 keyset inside Tink (`KeysetHandle`
    protobuf `ByteString`s, the primitive's `SecretKeySpec` / Conscrypt cipher state) and the
    `SharedPreferences` in-memory copy of the Keystore-WRAPPED keyset. The only raw key bytes the
    app itself holds on this path (`readPersistedKeysetBytes`) are already zeroed after use.

### Connect-time telemetry: four anonymous numbers + a coded timeline, once per session, Debug mode only (2026-09-11, `log` 2026-09-14, `reveal` 2026-09-15, consent gate 2026-11-03)

The ONE thing this app ever tells the relay about itself — and since 2026-11-03 **only while the
user's Debug mode consent is on** (`DebugMode.isEnabled`, the same opt-in that gates the debug-log
upload; its consent text "send anonymous diagnostic logs to the relay" covers this report). A
default install sends nothing about itself. `ConnectTelemetry.send` takes a required
`debugModeEnabled` provider (Android: the ViewModel's `_debugMode` flow; iOS: AppState's `debugMode`
gate plus `IosAppController.isDebugModeEnabled` as the Kotlin belt), reads it BEFORE the jitter (an
opted-out session skips the sleep) and AGAIN after it (consent revoked mid-window = no report;
consent is not retroactive), and treats a throwing provider as off. The once-per-session latch is
set regardless, so consent granted later in a session reports from the NEXT session. Before that
date the report went out on every connect of every install; the wire format is unchanged. On the
FIRST relay answer of a session the client `POST`s `{relayBaseUrl}/telemetry/connect`,
`Content-Type: application/json`, body (fixed key order)
`{"v":1,"platform":"android"|"ios","app":"<versionName>","secs":<int>[,"tor":<int>][,"boot":<int>][,"reveal":<int>][,"log":[[<offsetSeconds>,"<CODE>"],…]]}`.
The relay answers `204`; any other response (the emulator/simulator mock relay answers `404`) and any
transport error is ignored. `ConnectTelemetry.kt` (commonMain) holds the pure parts; `bucketSeconds`,
`bucketTorSeconds`, `bucketBootSeconds`, `revealSecondsFor`, `offsetSeconds`, `timelineWindow`,
`timelineEntries`, `reduceTimeline`, `renderTimeline`, `timelineField` and `payload` are unit-pinned
byte-for-byte by `ConnectTelemetryTest` (72 tests).

- **`secs` vs `tor` vs `boot` — three numbers, two anchors.** `secs` is the whole reported wait,
  from the POST-UNLOCK connect anchor to the first relay answer. `tor` shares that SAME anchor —
  it is the portion of `secs` spent waiting on Tor, capped at `secs`, so the relay derives the
  onion-rendezvous phase as `secs - tor` with no risk of a negative. `boot` shares NEITHER
  anchor: it is timed from this session's Tor PROCESS start (app launch / the speculative
  pre-unlock start — see lever 2 below), which on a fast unlock usually runs well *before*
  `secs`'s clock even starts, so `boot` routinely exceeds `secs` and is never capped against it.
  The relay derives nothing from `boot` — it is not combined with `secs` or `tor` server-side,
  it exists purely so the two connect-speed levers (pre-unlock warm-up vs. speculative start) can
  be judged against the ACTUAL bootstrap cost rather than only the post-unlock remainder. Omitted,
  never a sentinel, whenever this session never started Tor (Tor not required, or the debug/direct
  path) or Tor never reached Connected.

- **The `tor` PHASE SPLIT (lever 5).** `tor` is the same 5 s bucketing applied to the time from
  the SAME connect anchor to the moment Tor reported Connected / its SOCKS listener up, so
  **the relay derives the onion-rendezvous phase as `secs - tor`** — the phase the pre-unlock
  warm-up below targets, versus the bootstrap the speculative/at-launch Tor start targets.
  Three rules: its floor is **0**, not 5 (`bucketTorSeconds`; `tor == 0` means Tor was ALREADY
  up when the clock started — the speculative start paying for itself, which is a real and
  common outcome, not a sub-floor artefact); it is **capped at `secs`** so the derived
  rendezvous can never be negative out of two numbers that share one anchor; and it is
  **OMITTED entirely**, never a `null`/`-1` sentinel, when the session cannot measure it (the
  debug/direct path has no Tor at all). Android records it in `RunViewModel`'s Tor monitor on
  the FIRST `Connected` of the session, set-once like the anchor itself.

- **The `reveal` FIELD (2026-09-15).** `secs` stops at the first relay answer, but the
  contact list appears only once the relay has answered AND the connect-time unread prime has
  settled (first per-contact result, or a 3 s backstop since 2026-09-15 — 10 s when this was first
  measured) — in 39/48 Android and 44/45 iOS measured timelines the prime had NOT
  finished at the first answer, so `secs` stopped several seconds before the user saw anything.
  `reveal` is the SAME anchor as `secs` carried to the frame the list actually appeared in, 5 s
  bucketed like `secs` and **floored at `secs`** (the mirror of `tor`'s cap: the relay derives the
  reveal gate as `reveal - secs` and it can never be negative). Set by the platforms through
  the platforms at the SAME site that emits the `REVEAL` panel line (Android
  `RunViewModel.armRevealMark`, iOS `AppState.markRevealIfNeeded`), set-once with the SAME scope
  as the platform's connect anchor and report latch, and read by `send` AFTER the jitter delay —
  the same late-read design as `log`. iOS (anchor + report latch on the process-wide `AppState`)
  uses `ConnectTelemetry.markRevealed`, a process latch read by `send`'s default provider; since
  the iOS bounded keep-alive (2026-10-23) a warm return re-arms the anchor + report latch AND this
  latch together (`AppState.beginWarmTorSession` → `ConnectTelemetry.startNewRevealSession`), so
  it stays scoped exactly like the anchor (the previous session's report cannot still be sleeping
  in its jitter then: `lock()` cancelled it at `.background`). **Android
  must not** (fixed 2026-10-23): its anchor and report latch are `RunViewModel` fields, i.e. per
  SESSION, and a surviving process — with the bounded Tor keep-alive (since 2026-12-10 the
  process ends whenever none is kept, "Ending the Android process" above) —
  sends a second session's report, which used to carry the FIRST session's reveal measured
  against the first session's anchor (read as `secs` after a fast first session — the floor — or as
  the first session's slow reveal). Android now keeps `revealElapsedMsThisSession` (set through
  the shared `ConnectTelemetry.latchedReveal`: first non-negative value wins) and passes it as
  `send(revealElapsedMs = …)`. Read Android `reveal` from before this fix as unreliable for any
  report that was not its process's first. **OMITTED**, never a sentinel, when
  the list had not appeared by then, and nothing ever waits for it: absence is itself the honest
  statement that the reveal outlived the report's 2–8 s jitter (relay-side: the reveal histograms'
  `_count` is therefore smaller than the total's, and the shortfall is the signal — never read them
  as a sample of all connects).

- **The `log` CODED TIMELINE (2026-09-14, a deliberate product decision after a privacy review whose
  linkage concerns were weighed and accepted).** Sent on EVERY connect — never gated on
  slowness — silently, with no user-facing text of any kind (no string, no store copy, no
  privacy-policy change was made for it). It answers *where* a slow connect went, which the
  three numbers cannot. Entries are `[offsetSeconds, CODE]` where CODE is a
  `ConnectionLog.Code` enum NAME verbatim — a CLOSED vocabulary the relay allowlists, so an
  unknown token is a relay-side reject rather than a new channel. Rules:
  - **Codes only, never text.** Eligibility is `Line.code != null`; `ConnectTelemetry` never
    reads `Line.text`, so the panel's prose (including Tor's own SUMMARY/WARNING wording) is
    structurally incapable of reaching the wire. Pinned by
    `timelineField_neverCarriesLineTextOnlyTheCodeName`, which feeds an onion host and a relay
    fingerprint into `Line.text` and asserts neither survives into the body.
  - **Anchor + window.** Anchor = the first buffered line coded `TOR_START` or `TOR_REUSED` (a
    warm Android session's start marker, 2026-10-23 — so a self-heal restart's later `TOR_START`
    cannot cut the warm session's opening off), else the first
    coded line (the 300-line ring can evict the start, and the debug/direct path has no Tor);
    the window ends at and INCLUDES the first `FIRST_ROUNDTRIP` at or after the anchor — and,
    since 2026-09-15, continues to the first `REVEAL` at or after THAT when one has already been
    buffered, because the user's wait ends at the contact list, not at the answer (the lines
    between the two — `PRIME_PASS`, `PRIME_CAP` — are the phase the `reveal` field measures). The extension is
    CONDITIONAL, never a wait: no `REVEAL` in the snapshot ⇒ the window closes at
    `FIRST_ROUNDTRIP` exactly as before. Everything after that (self-heal, `NEWNYM`, later
    probes, the lock, a second connect's lines after an in-process re-auth unlock) is out of
    scope.
  - **Offsets** are seconds from the ANCHOR LINE'S OWN `Line.timestamp` (both ends read the same
    wall clock — never mixed with `boot`'s monotonic anchor), rounded UP to 5 s, clamped to
    `[0, 3600]` and forced NON-DECREASING (a mid-connect NTP step pins to the previous bucket
    instead of emitting a backwards offset). Floor 0, not 5: the anchor's own offset is 0 by
    definition.
  - **Bounded at 48 entries**, reduced in a fixed order: (1) ALWAYS drop an entry whose code AND
    bucket equal the previous kept entry's (a dozen `TOR_BOOTSTRAP_TAG` lines in one bucket are
    one indistinguishable repeat — collapsing them lowers the report's entropy); (2) if still
    over, shed `STREAM_*` (name-prefix matched) oldest-first; (3) if still over, shed every
    `PROBE_*` EXCEPT `PROBE_TIMEOUT`, NEWEST-first (the probes that bracket the start of the wait
    explain it; the ones nearest the answer are the least surprising); (4) if still over, drop the
    oldest. **`PROBE_TIMEOUT` is deliberately not sheddable by family** (2026-09-15): two
    consecutive full-budget timeouts are the evidence the cold `NEWNYM` rung fires on, so shedding
    them erased exactly the run that explains a `NEWNYM` in the same timeline — only rung (4), the
    last resort, can still take one. **No truncation marker is ever emitted** — a marker would
    itself be a "this device is unusual" token. Offsets are computed before any dropping, so
    survivors keep their true offsets.
  - **Omitted entirely** (no key, never `[]`) when nothing is eligible.
  - **Size:** the relay's body ceiling rose from 256 to 2048 B for this field. The arithmetic
    worst case derived from the longest name in `ConnectionLog.Code` (48 entries, every offset at
    the 3600 ceiling, a 16-char version, all FOUR numbers present) is **1598 B** since `reveal`
    added 14 B, i.e. **450 B of headroom** — pinned by
    `payload_worstCaseBodyStaysUnderTheRelayCeiling`, which asserts the headroom explicitly and
    fails in the test tier if a future code name or field is long enough to threaten the ceiling.
    **The size does NOT scale with the size of the vocabulary**: the body is bounded by the 48-entry
    cap times the LONGEST NAME, so the 2026-09-15 change's 15 new codes (longest `TOR_BOOT_DESCRIPTORS`, 20 chars
    against `TOR_BOOTSTRAP_PROBLEM`'s 21) cost exactly **0 B** of headroom — `codeNames_stayWithin
    TheNameLengthTheCeilingWasSizedFor` pins that longest name, because each extra character costs
    48 B. What a wider vocabulary does cost is relay-side LABEL CARDINALITY
    (the relay's connect-code metric, labelled by platform and code: 2 × 70 = 140 series; 2 × 72 = 144 since the
    bootstrap-stall rung's two codes) and a marginally sharper
    version of the already-disclosed per-SESSION linkability residual — no new channel, since the
    5 s grid, the dedupe, the cap and the "no value is ever echoed" rule are unchanged.
    `payload` also re-checks at runtime and drops the TIMELINE (never the numbers) rather than
    send an over-size body.
  - **Six diagnostic codes (2026-10-23) — RELAY FIRST.** `TOR_REUSED` codes Android's existing
    keep-alive line "reused warm Tor from the previous session" (`RunViewModel
    .adoptWarmTorFromPreviousSession`), so a WARM connect (no bootstrap; `boot` already omitted) is
    separable from a cold one on the wire. **iOS emits it too since its own bounded keep-alive
    (2026-10-23, "iOS bounded Tor keep-alive after backgrounding" below)**: same phrase word for
    word, same code, emitted by `AppState.adoptKeptTor` on a warm return after clearing the ring,
    so it anchors that session's timeline exactly as on Android. (A FOREGROUND re-unlock that
    reuses Tor — Lever C / re-auth — is still the same session and still never reports.) `HSDESC_NOT_FOUND` / `HSDESC_NO_HSDIR` / `HSDESC_RATE_LIMITED` / `HSDESC_BAD_DESC` /
    `HSDESC_UNEXPECTED` split `HSDESC_FAILED` by Tor's `HS_DESC FAILED REASON=` keyword
    (`NOT_FOUND`, `QUERY_NO_HSDIR`, `QUERY_RATE_LIMITED`, `BAD_DESC`, `UNEXPECTED`) through the
    FIXED map `TorReasonVocabulary.hsDescFailureCode` (commonMain; iOS mirror
    `TorControlEventParser.hsDescFailCodes`, pinned equal by `TorReasonParitySourceTest`).
    `QUERY_REJECTED`, a missing REASON and any future/unknown reason keep `HSDESC_FAILED`; a code
    is never derived from the string. The panel TEXT is unchanged, and Android's 2 s panel dedupe
    folds the whole family onto one key so a mixed-reason burst still shows one line. Longest new
    name 19 chars (`HSDESC_RATE_LIMITED`) ⇒ 0 B of ceiling headroom used. Cardinality: relay
    `LOG_CODES` 80 → 86. **The relay validates every code against `LOG_CODES` and answers an
    unknown one with an empty 400 for the WHOLE report** (no partial accept), so the relay carrying
    these six must be DEPLOYED before any client build that emits them ships.
  - **Debug mode keeps Tor's REASON words (2026-10-23).** `DebugLogRedactor` rule 3 turns any
    8+-char run holding `_` into `[id]`, which erased `QUERY_NO_HSDIR`, `CHANNEL_CLOSED`,
    `MEASUREMENT_EXPIRED`, `CLOCK_JUMPED`… from the consented debug upload. A run EXACTLY equal
    (case-sensitive, whole maximal run) to an entry of `TorReasonVocabulary.DEBUG_PASSTHROUGH` —
    the union of the parser's five REASON allowlists plus `CLOCK_JUMPED`, all `[A-Z_]` Tor protocol
    constants — is now kept; the general rule is unchanged (ids, capabilities, onions, a keyword
    with anything glued to it, and bootstrap TAGs still go). Pinned by `DebugModeTest
    .torReasonPassthrough_*`.
  - **No platform change.** `ConnectTelemetry.send` reads `ConnectionLog.snapshot()` itself,
    AFTER the jitter delay (the lines that close the connect land while the report sleeps), via
    a provider parameter that defaults to the singleton — so Android and iOS were not touched
    and cannot diverge.
- **What is deliberately NOT in it.** NO capability and NO auth header — this is the only
  relay endpoint the client calls unauthenticated, and a read cap here would tie a device's
  wait time to its inbox set. NO custom headers at all (not even `X-No-Push`), so the request
  carries nothing beyond what every relay call already does. NO install id, device model,
  locale, wall-clock timestamp, free text or Tor/circuit detail — `tor`/`boot` are bucketed
  DURATIONS and a `log` entry names a PHASE TRANSITION, never which guard, circuit, descriptor,
  address or consensus produced it. NOTHING is persisted: no vault row, no prefs, no
  retry queue — a session that cannot send simply does not, and there is no next-session
  obligation to leak.
- **The number is coarse on purpose.** `bucketSeconds` rounds UP to a multiple of 5 s and
  clamps to `[5, 3600]`, so the relay learns one of 720 buckets rather than a per-device
  millisecond fingerprint. Round UP, never to-nearest: rounding down would let a fast connect
  report `0`, which is both untrue and (as the only sub-floor value) distinguishing. The `log`
  offsets sit on the same 5 s grid and the same `[…, 3600]` ceiling, so the timeline cannot
  reintroduce millisecond resolution through the back door.
- **Once per SESSION on Android, once per PROCESS on iOS, jittered, fire-and-forget.** Android
  latches `connectTelemetrySent` on the first `isRelayReachable` true
  (`RunViewModel.armConnectTelemetry`, armed beside `armPushPromptForFirstRelayContact`) — a
  `RunViewModel` field, so each foreground session (a new ViewModel after `finishAndRemoveTask`)
  reports its own connect even when the process survived; iOS latches the same flag in
  `AppState.checkRelayReachability` and hands off to `IosAppController.reportConnectTime`, and
  `AppState` lives as long as the process. Neither flag is reset by a lock, so an in-process
  re-auth re-unlock cannot produce a second report. Every per-report value (`secs`/`tor`/`boot`
  anchors, `reveal`) must share that scope — see the `reveal` bullet for the 2026-10-23 fix. A uniform random 2–8 s delay (CSPRNG) separates the report from the first real relay
  request. One attempt, 20 s budget, no retry. The send rides the session job that lock / wipe
  / move-quiesce already cancel, so a teardown during the jitter window silently drops it.
- **Connect start is monotonic and set ONCE** — `SystemClock.elapsedRealtime()` at the top of
  `connectViaTor` (plus the debug direct branch) on Android, `ProcessInfo.systemUptime` at the
  top of `startTorOrDirect()` on iOS. A Tor auto-restart, a NEWNYM self-heal, a manual
  Reconnect or a move resume does NOT re-anchor it: from the user's side that is one wait.
  Deliberately NOT anchored on the pre-unlock speculative Tor start — that bootstrap overlaps
  credential entry, and counting a slow typist's thinking time would make the number
  meaningless.
- **`boot`'s anchor is a SEPARATE monotonic, set ONCE, at the Tor process start.** Android:
  `RunViewModel.torProcessStartedAtElapsedMs`, written at whichever of `startSpeculativeTor` or
  the first fresh-instance branch of `connectViaTor` actually launches this session's Tor child
  process — a later self-heal/forceFresh restart replaces the `TorManager` instance but never
  moves this anchor. **The `Connected` end of that span is stamped PRE-UNLOCK on Android since
  2026-09-15**: `RunViewModel.armBootStamp`, armed beside the speculative Tor start, waits
  for the first `Connected` and writes `bootConnectedElapsedMs` (first stamp wins —
  `firstBootStamp`). It used to be written only by the Tor monitor, which is attached at UNLOCK
  and is therefore replayed an already-`Connected` state, so Android `boot` was really
  `max(true bootstrap, time-to-unlock)` (dev-relay device runs: `boot` p50 40 s against `SOCKS_READY` at
  5 s) — read any Android `boot` histogram from before 2026-09-15 as an unlock-latency
  histogram. The observer touches nothing else: no vault, no `MessageManager`, no relay call.
  iOS needs no ViewModel-level field: `TorManager.shared.startedAtUptime` is
  already exactly this ("this process's Tor bootstrap began"), because `tor_main` can run at most
  once per iOS process — any `stop()` after a real start latches `relaunchRequired`. The one
  second report a process can send is a WARM session of the bounded keep-alive (2026-10-23),
  which started no Tor process and therefore OMITS `boot` (`AppState.warmTorSession`; Android
  omits it for an adopted Tor the same way) and reports `tor` = 0 (`torConnectedUptime` is
  re-stamped at adoption, before that session's anchor). iOS never had the Android defect
  either: its `TorManager.$state` sink is installed in `AppState.init`, i.e. pre-unlock, and
  latches `torConnectedUptime` on the first `.connected`. Both platforms floor the bucket
  at 5 s (`bucketBootSeconds`, NOT `tor`'s 0-floor) — a real bootstrap is never legitimately
  instantaneous, unlike "Tor was already up when the connect clock started".
- **One `ConnectionLog` line on send**, `Kind.RELAY`, `"connect time reported: N s"` — fixed
  phrase plus one number, per that surface's producer rule.
- **Known limitation:** the report rides the SAME Tor circuit as the health
  probe, so the relay can correlate it with the session that just connected. That is inherent
  — the report is *about* that session — and is why the body carries nothing the relay does
  not already observe from the connection itself.
- **Known limitation of the `log` timeline (2026-09-14):** a coded
  sequence with 5 s offsets is materially more distinguishing than three buckets — an unusual
  phase pattern (a repeated `TOR_RESTART`, a long `HSDESC_FAILED` run, a `CLOCK_JUMPED`) is a
  weak per-SESSION fingerprint the relay can use to tell two connects apart, and it describes
  this device's Tor experience in more detail than the connection alone shows. Bounded by the
  closed vocabulary, the 5 s quantisation, the unconditional dedupe, the 48-entry cap and the
  no-persistence rule (there is no cross-session identifier to join on), but NOT zero. The
  privacy review that raised this was weighed and accepted, and the field was shipped on every
  connect with no user-facing text.

**The PRE-UNLOCK rendezvous warm-up (lever 1, `RelayWarmup.kt`, 2026-09-11).** A v3 hidden-service
descriptor is never cached on disk by Tor, so every process pays an HSDir fetch + intro/rendezvous
build before its first byte — and that phase used to start only AFTER unlock, because the only thing
that talks to the relay is the health probe on `MessageManager`, which needs an open vault. Nothing
about a bare `GET /` does. So the moment Android's speculative pre-unlock Tor
(`RunViewModel.startSpeculativeTor`) reports `Connected` **and no vault is open**, `RelayWarmup.warm`
issues exactly one such request over `PlatformHttpClient.torProxy(port)` — preceded, when the
cookie-authenticated control socket is up, by `TorManager.requestHsDescriptorFetch` (`HSFETCH`),
which starts the descriptor fetch before any stream exists. Tor then keeps that rendezvous circuit
reusable for `MaxCircuitDirtiness` (10 min), so the session's real probe rides it. The rules:

- **No secret, ever.** No capability, no auth, no custom header, no body, no inbox named, and
  **never through a `MessageManager`** — it must be structurally impossible for this path to touch a
  vault, a counter or a ratchet. It is the same request the relay already receives first in every
  session, moved a few seconds earlier; zero new observables (the network already sees Tor bootstrap
  at launch on Android).
- **At most once per Tor instance**, armed only beside the one-shot speculative start, `vault == null`
  re-checked at fire time, 25 s budget per attempt, nothing persisted, failure never surfaced. A
  failed attempt that burned its whole budget (`RelayWarmup.shouldRotateAndRetry`) gets ONE
  `SIGNAL NEWNYM` + ONE retry, gated by the shared `MessageManager.shouldFireWarmupNewnym`:
  allowed while the session has had NO relay round trip yet — **whether or not the user has unlocked
  meanwhile** (2026-10-06; iPhone users unlock at ~t5 and the stuck first probe rides the same
  wedged HS circuits) — and spent from the same per-session `earlyNewnymsFired` budget as the cold
  rung (`EARLY_NEWNYM_MAX_FIRES` = 2 total). Cancelled by lock and by wipe; a launch-time wipe cannot race it because every wipe
  trigger runs strictly before the ViewModel exists.
- **It does NOT move the reveal gate.** It never latches `hasCompletedRelayRoundTrip` /
  `isRelayReachable`, so the contact list still stays hidden until the SESSION's own transport
  answers, and the post-unlock health probe is untouched — the warm-up only makes its circuit exist
  earlier.
- **Two `ConnectionLog` RELAY lines** — `"rendezvous warm-up started"` and `"rendezvous warm-up done
  in N s"` / `"rendezvous warm-up failed"` — fixed phrases plus one number, per that surface's
  producer rule. The onion is NEVER logged, and `RelayWarmup.v3OnionAddress` (the `HSFETCH` argument)
  is length- and charset-strict precisely because its output is interpolated into a command on an
  authenticated Tor control socket: a value carrying CR/LF would be command injection there, not a
  failed fetch. An `HSFETCH` that throws drops the control socket (degrading to restart-only
  self-heal) rather than leaving an unread reply a later `SIGNAL NEWNYM` would consume as its own
  `250`.
- **Android torrc, same package (lever 3):** `CircuitBuildTimeout 45` (was 90, `LearnCircuitBuildTimeout 0`
  unchanged) — the app's 20 s health budget rotates STREAMS, and a stream pending on a rendezvous
  inherits its circuit's fate, so a dead intro/rendezvous path used to cost the full 90 s. Never
  below ~30 s, where genuinely slow mobile builds start being killed; keep in lockstep with iOS.
