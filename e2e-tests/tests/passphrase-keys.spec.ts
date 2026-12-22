// The app's OWN keyboard for the passphrase (2026-12-19). Every other spec fills the
// passphrase field through the debug-only test seam (setValue); this one TAPS THE KEYS,
// the way a person does and the only way a release build can be typed into:
//
//   - a new vault at MAXIMUM is set up with a passphrase typed on the app's keys,
//   - the pages work (capital letters, digits, another alphabet), delete removes one,
//   - a NEW passphrase is never offered the phone's keyboard,
//   - after the first accepted passphrase the unlock screen no longer offers it either,
//   - the vault unlocks with the passphrase typed on the app's keys.
//
// Platform-neutral, no pairing, no relay: runs on both `test:emulator:android` and
// `test:emulator:ios`. The key table is unit-tested in shared (PassphraseKeyboardTest).
import { Ids, byId } from '../helpers/AccessibilityIds'
import {
    waitForPassphraseScreen,
    waitForPassphraseField,
    readPinPrompt,
    dismissPushPromptIfPresent,
    dismissUpdateNudgeIfPresent,
} from '../helpers/PinHelper'
import { resetAppWithArgs, relaunchApp } from '../helpers/AppReset'

// >=70 bits (CredentialPolicy.meetsFloor): six words, small letters and spaces only, so
// it is typed on the first page of the Latin keys.
const PASSPHRASE = 'velvet harbor quantum sparrow lantern mosaic'

const keyId = (ch: string): string =>
    ch === ' ' ? 'pk_space' : 'pk_u' + ch.charCodeAt(0).toString(16).padStart(4, '0')

async function tap(id: string): Promise<void> {
    const el = await $(byId(id))
    await el.waitForExist({ timeout: 10_000 })
    await el.click()
}

/** How many characters the field holds: it shows one dot per character and never the characters. */
async function typedLength(): Promise<number> {
    const field = await $(byId(Ids.passphraseField))
    const dots = browser.isAndroid ? await field.getText() : await field.getAttribute('value')
    return (dots ?? '').length
}

async function typeOnKeys(text: string): Promise<void> {
    for (const ch of text) await tap(keyId(ch))
    await browser.waitUntil(async () => (await typedLength()) === text.length,
        { timeout: 5_000, interval: 250, timeoutMsg: `the field does not hold ${text.length} characters after typing on the keys` })
}

const exists = async (id: string): Promise<boolean> => (await $(byId(id))).isExisting()

describe('The passphrase is typed on the app’s own keys', () => {

    it('the pages type their characters and delete removes one', async () => {
        await resetAppWithArgs({})
        await waitForPassphraseScreen()
        expect(await exists('passphrase_keys')).toBe(true)
        // A new passphrase must fit the app's keys: the phone's keyboard is not offered here.
        expect(await exists('use_phone_keyboard')).toBe(false)

        await tap(keyId('a'))
        await tap('pk_page')                 // shift: one capital, then small letters again
        await tap(keyId('B'))
        await tap(keyId('c'))
        await tap('pk_group_signs')
        await tap(keyId('7'))
        await tap('pk_page')                 // the second page of signs
        await tap(keyId('#'))
        await tap('pk_group_cyrillic_ru')
        await tap(keyId('ж'))
        await tap('pk_group_latin')
        await tap('pk_space')
        expect(await typedLength()).toBe(7)

        await tap('pk_delete')
        expect(await typedLength()).toBe(6)
        for (let i = 0; i < 6; i++) await tap('pk_delete')
        expect(await typedLength()).toBe(0)
    })

    it('sets a vault up and unlocks it with the passphrase typed on the keys', async () => {
        let prompt = await readPinPrompt()
        expect(prompt.toLowerCase()).toContain('choose')
        await typeOnKeys(PASSPHRASE)
        await tap(Ids.passphraseContinue)
        await browser.waitUntil(async () => (await readPinPrompt()) !== prompt,
            { timeout: 15_000, interval: 300, timeoutMsg: 'the confirm stage did not appear' })

        await typeOnKeys(PASSPHRASE)
        await tap('pk_done')                 // the keyboard's own "continue"
        await browser.waitUntil(async () => !(await exists(Ids.pinPrompt)),
            { timeout: 240_000, interval: 300, timeoutMsg: 'set-up did not complete after the passphrase was typed on the keys' })
        await dismissPushPromptIfPresent()
        await dismissUpdateNudgeIfPresent()
        await (await $(byId(Ids.unlockedRoot))).waitForDisplayed({ timeout: 30_000 })

        // Lock by leaving, come back: the unlock screen. The accepted passphrase fitted the
        // keys, so the phone's keyboard is no longer offered.
        await relaunchApp()
        // A cold start: an emulator under load showed the screen 21 s after the launch.
        await waitForPassphraseField(90_000)
        expect(await exists('passphrase_keys')).toBe(true)
        expect(await exists('use_phone_keyboard')).toBe(false)

        await typeOnKeys(PASSPHRASE)
        await tap(Ids.unlockButton)
        await browser.waitUntil(async () => !(await exists(Ids.pinPrompt)),
            { timeout: 60_000, interval: 300, timeoutMsg: 'the vault did not unlock after the passphrase was typed on the keys' })
        await dismissPushPromptIfPresent()
        await (await $(byId(Ids.unlockedRoot))).waitForDisplayed({ timeout: 30_000 })
    })
})
