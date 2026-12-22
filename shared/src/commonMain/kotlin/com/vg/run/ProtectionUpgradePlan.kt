package com.vg.run

// ---------------------------------------------------------------------------
// ProtectionUpgradePlan — the ONE decision every tier screen on both platforms
// makes before it persists a stronger tier: does moving to this level require
// ROTATING the credential first?
//
// There used to be FOUR copies of this predicate —
// ProtectionLevelSettingsScreen.apply() and ProtectionLevelView.apply (Settings,
// both platforms) plus ProtectionLevelMigrationScreen and the one-time chooser in
// ProtectionLevelView (the post-unlock migration, both platforms) — and all four
// spelled it `level.usesPassphrase && !isPassphraseMode()`. `isPassphraseMode()`
// fails OPEN to `true` for anything it cannot authenticate (it picks the ENTRY
// WIDGET, and the digit keypad hard-locks a passphrase user out), so ≥28 bytes of
// base64 garbage planted in `vlt_m` answered "a passphrase is already set" and the
// upgrade became a pure metadata write: an AEAD-AUTHENTICATED `vlt_lvl = maximum`
// over an UNCHANGED 6-digit PIN, permanently satisfying
// DeviceLockPolicy.needsForcedMigration — the lock-less floor (a passcode-less
// phone must run at MAXIMUM) — on a vault a later, image-only attacker then grinds at ~20 bits.
//
// The rule is now PROOF-gated and lives here once, so the two platforms cannot
// drift: only an AEAD-authenticated `vlt_m` saying `phrase`
// (VaultSelector.credentialKindProven() == true) may SKIP the rotation. Every
// other state — unauthenticated cleartext, a plant, a damaged blob, a device-key
// outage, an unknown token — routes the user through the credential change, which
// is recoverable, non-destructive, and re-writes `vlt_m` as an authenticated blob
// on the way, so a genuine legacy install self-heals rather than looping.
// ---------------------------------------------------------------------------
object ProtectionUpgradePlan {

    /**
     * True when [target] cannot be honestly persisted until the credential has
     * been rotated — i.e. the tier's strength IS a passphrase (Lever A / MAXIMUM)
     * and this vault cannot PROVE it already has one.
     *
     * [credentialKindProven] is [VaultSelector.credentialKindProven]'s tri-state:
     * `true` = proven passphrase, `false` = proven PIN, `null` = unproven. Only
     * `true` skips the credential chain; `false` and `null` both require it.
     *
     * A null [target] (a storage token this build does not recognise) is treated
     * as "no passphrase implied", which is exactly what the pre-fix platform code
     * did — the tier vocabulary is closed and every caller picks from it.
     *
     * Nothing destructive rides on this: a `true` costs one pass through the
     * credential-change screen, a `false` persists a tier that is honest about
     * what backs it.
     */
    fun needsCredentialChange(target: ProtectionLevel?, credentialKindProven: Boolean?): Boolean =
        target?.usesPassphrase == true && credentialKindProven != true

    /**
     * The rule every tier screen asks: [needsCredentialChange] by the credential's kind,
     * and ALSO a new passphrase when a vault MOVES to a passphrase level with a passphrase
     * the app's own keys are not proven to type ([ownKeysProven] false: it was last
     * accepted from the phone's keyboard, in an older version or on a lower level).
     *
     * Why (owner 2026-12-20): whoever turns the Maximum level on from now on gets no "Use
     * the phone's keyboard" at all. That way out is offered while the keys are unproven, so
     * a vault may not ARRIVE on that level unproven: the new passphrase is chosen on the
     * app's keys, which proves them. A vault that already IS on the level
     * ([alreadyOnTarget]) is left alone: it keeps the way out until its passphrase is once
     * accepted from the app's keys, because taking it away could lock its owner out.
     */
    fun needsCredentialChange(
        target: ProtectionLevel?,
        credentialKindProven: Boolean?,
        alreadyOnTarget: Boolean,
        ownKeysProven: Boolean,
    ): Boolean = needsCredentialChange(target, credentialKindProven) ||
        (target?.usesPassphrase == true && !alreadyOnTarget && !ownKeysProven)

    /**
     * The vault is PROVEN to be on [target] already. [provenLevel] is
     * [VaultSelector.protectionLevelProven], never the enforcement read: that one answers
     * MAXIMUM for an unauthenticated or unknown value, and such a fallback must not pass
     * for a vault that was on the level before.
     */
    fun alreadyOn(target: ProtectionLevel?, provenLevel: ProtectionLevel?): Boolean =
        target != null && provenLevel == target

    /**
     * [needsCredentialChange] over the persisted STORAGE token ("casual" /
     * "private" / "maximum"), for the Swift call sites, which carry the tier as a
     * String throughout. Unknown/absent tokens parse to null — see above.
     */
    fun needsCredentialChangeForStorage(
        targetStorageValue: String?,
        credentialKindProven: Boolean?,
    ): Boolean = needsCredentialChange(
        ProtectionLevel.fromStorageOrNull(targetStorageValue),
        credentialKindProven,
    )

    /**
     * The ONE-TIME CHOOSER's finish-note rule: did that screen leave work the
     * user must finish in Settings?
     *
     * It neither rotates the credential nor enables Lever B, so the note is owed
     * exactly when (a) the chosen tier needs a credential rotation this screen did
     * not perform, or (b) what it could honestly persist is not what was chosen
     * ([persisted] != [chosen] — the Lever-B half, via `honestPersistedLevel` /
     * `migrationPersistedLevel`). Android spells this inline in
     * `ProtectionLevelMigrationScreen` as `mustRotateCredential || persistedLevel
     * != level`; iOS calls it here.
     *
     * iOS used to additionally OR in `!usesPassphrase &&
     * isPassphraseMode()` — the fail-OPEN widget reader, which Android has never
     * consulted here. That disjunct made a passphrase vault picking a PIN tier
     * show "almost there, finish in Settings" when there is nothing to finish
     * (the credential is untouched and the persisted tier IS the chosen one), and
     * it cost a second `vlt_m` decrypt. Both platforms now answer from this rule
     * alone. Note the DOWNGRADE direction is not this function's business at all:
     * a passphrase kept under a CASUAL label under-claims, which is the safe side.
     */
    fun needsFinishInSettings(
        chosen: ProtectionLevel?,
        persisted: ProtectionLevel?,
        mustRotateCredential: Boolean,
    ): Boolean = mustRotateCredential || persisted != chosen

    /**
     * RUN-01 — the Settings chain's step after the Lever B DROP: must it now call
     * [VaultSelector.rotateDbKeyAfterTierUpgrade] with the credential it just set?
     *
     * True exactly for Secure → Maximum: the [chosen] tier's strength is a passphrase,
     * the drop really landed ([droppedLeverB] = `setDbKeyAuthBinding(false)`'s result),
     * and the chain holds the freshly set credential ([hasCredential]). That
     * transition's credential change could not re-key (the hardware layer and the
     * recovery code were still live), so without this step a Secure-era archived
     * `vlt_c` + the old PIN kept opening the Maximum vault. A downgrade (Secure →
     * Decent) never asks; the vault-side gates
     * ([DbKeyRotationPolicy.strengtheningRotation]) decide the rest, so a `true` here
     * can never cause an unsafe re-key — only an attempt.
     */
    fun rotatesDbKeyAfterLeverBDrop(
        chosen: ProtectionLevel?,
        droppedLeverB: Boolean,
        hasCredential: Boolean,
    ): Boolean = droppedLeverB && hasCredential && chosen?.usesPassphrase == true

    /** [rotatesDbKeyAfterLeverBDrop] over the storage token, for the Swift call site. */
    fun rotatesDbKeyAfterLeverBDropForStorage(
        chosenStorageValue: String?,
        droppedLeverB: Boolean,
        hasCredential: Boolean,
    ): Boolean = rotatesDbKeyAfterLeverBDrop(
        ProtectionLevel.fromStorageOrNull(chosenStorageValue),
        droppedLeverB,
        hasCredential,
    )

    /** [needsFinishInSettings] over the storage tokens, for the Swift call site. */
    fun needsFinishInSettingsForStorage(
        chosenStorageValue: String?,
        persistedStorageValue: String?,
        mustRotateCredential: Boolean,
    ): Boolean = needsFinishInSettings(
        ProtectionLevel.fromStorageOrNull(chosenStorageValue),
        ProtectionLevel.fromStorageOrNull(persistedStorageValue),
        mustRotateCredential,
    )
}
