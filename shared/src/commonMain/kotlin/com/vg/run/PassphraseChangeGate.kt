package com.vg.run

/**
 * When a session must choose a new passphrase before anything else of it is reachable
 * (owner decision 2026-12-22).
 *
 * On the strict level the passphrase is typed on the app's own keys ([PassphraseKeyboard]).
 * A vault whose passphrase was chosen with the phone's keyboard, in a version before those
 * keys, may hold a character without a key. Such a vault kept "Use the phone's keyboard" on
 * every screen that asks for the current passphrase, for ever. Now it is held to ONE forced
 * change right after the unlock; the new passphrase is typed on the app's keys, so it fits
 * them, and the way to the phone's keyboard is gone for that vault from then on.
 *
 * One decision for both platforms. Android: `RunViewModel.mustChangePassphraseNow` (route
 * `passphrase_forced`, MainActivity `sessionRouteFor`). iPhone:
 * `IosAppController.mustChangePassphrase` (ContentView `needsForcedPassphraseChange`).
 *
 * The fact "does not fit" is taken from the passphrase in hand at the moment it is accepted
 * ([lacksKeys]) and kept in RAM for that session only. It is NEVER read from the stored
 * "proven" flag (`OwnKeyboardStore`): that flag's write can fail, and it then reads false for
 * a passphrase that fits. Nobody is made to change a passphrase because a write failed.
 */
object PassphraseChangeGate {

    /**
     * True when [accepted], the credential that has just opened the vault, holds a character
     * the app's keys cannot type. A PIN never does (the digits have keys).
     */
    fun lacksKeys(accepted: String): Boolean = !PassphraseKeyboard.canType(accepted)

    /**
     * The session must change its passphrase now: both true.
     *
     * The vault's credential MODE (passphrase or PIN) is deliberately not asked. Its read
     * (`VaultSelector.isPassphraseMode`) answers "PIN" when the store cannot be read for a
     * moment, so with it in the decision one failed read, at the unlock or at any redraw,
     * would open the session past the gate. And it adds nothing: the fact already implies a
     * passphrase, since a PIN always fits the keys ([lacksKeys] of digits is false) and a
     * change to a PIN clears the fact. The level read stays; it fails toward strict.
     *
     * @param strictLevel       the level on which everything is typed on the app's own keys
     *                          ([ComposerKeyboardPolicy.isStrict] of the stored level)
     * @param acceptedLacksKeys [lacksKeys] of the credential accepted when this session opened
     */
    fun mustChange(strictLevel: Boolean, acceptedLacksKeys: Boolean): Boolean =
        strictLevel && acceptedLacksKeys
}
