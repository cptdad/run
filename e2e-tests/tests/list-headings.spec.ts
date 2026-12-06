// Headings in the contact list (iOS simulator only).
//
// The user can put contacts and chat groups under headings that fold out and
// in (ListHeadings in commonMain; docs/plan-contact-list-headings-2026-12-06.md).
// A heading's name is never typed: it is drawn from places in Norse mythology,
// so this spec never knows the name in advance and never asserts a fixed one.
// A heading's id is random too, so heading rows are found by the id PREFIX.
//
// What is checked: no heading chrome before the first heading; "Move to…" →
// "New heading" makes one with the contact under it; a second contact joins
// it; members sit under the heading and the rest below; folding hides the
// members and nothing else; the arrangement and the fold survive a cold
// relaunch (it is kept in the vault); "New name" draws another name; "Remove
// heading" puts the contacts back in the list (a contact can never vanish).
//
// iOS SIMULATOR only, for the same two reasons as contact-list-layout.spec.ts:
// the seed seam (--test-seed-contacts=<N>) is a Swift DEBUG hook, and the list
// is only drawn after the local mock relay answered once.
import { Ids, byId } from '../helpers/AccessibilityIds'
import { enterPin, waitForPinScreen, completePinSetup, dismissPostConnectModalsIfPresent } from '../helpers/PinHelper'
import { resetApp } from '../helpers/AppReset'
import { iosLanguageArgs } from '../helpers/AppLocale'
import * as MockRelay from '../helpers/MockRelay'
import { isSimulatorUdid } from '../wdio.shared.conf'
import { mkdirSync } from 'fs'

const PIN = '111111'
const BUNDLE_ID = 'com.vg.run'
const SEED_COUNT = 5
const row = (n: number) => Ids.contactRow(`seedtestcontact${String(n).padStart(2, '0')}`)
const HEADING_ROWS = '-ios predicate string:name BEGINSWITH "list_heading_" AND NOT (name BEGINSWITH "list_heading_menu_")'
// Optional: a folder for pictures of each step (not a screenshot CHECK; for a human to look at).
const SHOTS = process.env.LIST_HEADINGS_SHOTS

async function shot(name: string): Promise<void> {
    if (!SHOTS) return
    mkdirSync(SHOTS, { recursive: true })   // WebdriverIO does not create the folder; a failed save must fail the step
    await browser.pause(600)
    await driver.saveScreenshot(`${SHOTS}/${name}.png`)
}

async function yOf(selector: string): Promise<number> {
    const el = await $(selector)
    await el.waitForExist({ timeout: 15_000, timeoutMsg: `not on screen: ${selector}` })
    return (await driver.getElementRect(await el.elementId)).y
}

async function exists(selector: string): Promise<boolean> {
    return (await $(selector)).isExisting().catch(() => false)
}

async function hold(selector: string): Promise<void> {
    const el = await $(selector)
    await el.waitForExist({ timeout: 15_000, timeoutMsg: `not on screen: ${selector}` })
    await driver.execute('mobile: touchAndHold', { elementId: await el.elementId, duration: 1.0 })
}

async function tap(id: string): Promise<void> {
    const el = await $(byId(id))
    await el.waitForExist({ timeout: 15_000, timeoutMsg: `not on screen: ${id}` })
    await el.click()
}

async function headingIds(): Promise<string[]> {
    const out: string[] = []
    for (const el of await $$(HEADING_ROWS)) {
        const name = await el.getAttribute('name').catch(() => null)
        if (name) out.push(name.replace(/^list_heading_/, ''))
    }
    return out
}

async function headingLabel(id: string): Promise<string> {
    return (await (await $(byId(`list_heading_${id}`))).getAttribute('label')) ?? ''
}

async function unlockAndReveal(): Promise<void> {
    await waitForPinScreen(30_000)
    await enterPin(PIN)
    await (await $(byId(Ids.unlockedRoot))).waitForExist({ timeout: 60_000 })
    await browser.waitUntil(async () => {
        await dismissPostConnectModalsIfPresent()
        return exists(byId(Ids.runestoneLitActive))
    }, { timeout: 120_000, interval: 500, timeoutMsg: 'mock relay up but the list never revealed (runestone_lit_active)' })
    await dismissPostConnectModalsIfPresent()
    await (await $(byId(row(1)))).waitForExist({ timeout: 30_000 })
}

describe('contact list — headings that fold out and in', () => {
    let heading = ''

    before(async function () {
        if (!browser.isIOS) { this.skip(); return }
        const udid = (browser.capabilities as any)?.['appium:udid'] as string | undefined
        if (!isSimulatorUdid(udid ?? process.env.WDIO_IOS_UDID)) {
            console.log('list-headings: SKIPPING — target is not an iOS Simulator; this spec needs the local mock relay.')
            this.skip()
            return
        }
        await resetApp()
        await waitForPinScreen()
        await completePinSetup(PIN)
        await (await $(byId(Ids.unlockedRoot))).waitForExist({ timeout: 60_000 })
        try { await driver.terminateApp(BUNDLE_ID) } catch { /* not running */ }
        await browser.pause(800)
        await driver.execute('mobile: launchApp', {
            bundleId: BUNDLE_ID,
            arguments: [`--test-seed-contacts=${SEED_COUNT}`, ...iosLanguageArgs()],
        })
        await browser.pause(800)
        await MockRelay.start()
        await unlockAndReveal()
    })

    after(async () => {
        await MockRelay.stop().catch(() => undefined)
    })

    it('shows no heading before the first one is made', async () => {
        expect(await headingIds()).toEqual([])
        await shot('1-no-headings')
    })

    it('"Move to…" → "New heading" makes a heading with the contact under it', async () => {
        await hold(byId(row(2)))
        await tap('contact_menu_move_to')
        await shot('2-move-sheet-empty')
        await tap('move_to_new')
        await browser.waitUntil(async () => (await headingIds()).length === 1, {
            timeout: 15_000, timeoutMsg: 'no heading row appeared after "New heading"',
        })
        heading = (await headingIds())[0]
        expect(heading.length).toBeGreaterThan(0)
        await shot('3-one-heading')
    })

    it('a second contact joins the heading; members sit under it, the rest below', async () => {
        await hold(byId(row(4)))
        await tap('contact_menu_move_to')
        await shot('4-move-sheet-with-heading')
        await tap(`move_to_heading_${heading}`)
        await browser.pause(1_000)
        const h = await yOf(byId(`list_heading_${heading}`))
        const two = await yOf(byId(row(2)))
        const four = await yOf(byId(row(4)))
        const one = await yOf(byId(row(1)))
        const three = await yOf(byId(row(3)))
        const five = await yOf(byId(row(5)))
        console.log(`[headings] y: heading=${h} row2=${two} row4=${four} row1=${one} row3=${three} row5=${five}`)
        // heading, its members in alphabetical order, then the contacts under no heading in alphabetical order
        expect(h).toBeLessThan(two)
        expect(two).toBeLessThan(four)
        expect(four).toBeLessThan(one)
        expect(one).toBeLessThan(three)
        expect(three).toBeLessThan(five)
        await shot('5-two-under-heading')
    })

    it('folding hides the members and nothing else', async () => {
        await tap(`list_heading_${heading}`)
        await browser.waitUntil(async () => !(await exists(byId(row(2)))), {
            timeout: 10_000, timeoutMsg: 'the member rows stayed on screen after the heading was folded',
        })
        expect(await exists(byId(row(4)))).toBe(false)
        for (const n of [1, 3, 5]) expect(await exists(byId(row(n)))).toBe(true)
        await shot('6-folded')
    })

    it('the arrangement and the fold survive a cold relaunch', async () => {
        try { await driver.terminateApp(BUNDLE_ID) } catch { /* not running */ }
        await browser.pause(800)
        await driver.execute('mobile: launchApp', { bundleId: BUNDLE_ID, arguments: [...iosLanguageArgs()] })
        await browser.pause(800)
        await unlockAndReveal()
        expect(await headingIds()).toEqual([heading])
        expect(await exists(byId(row(2)))).toBe(false)
        expect(await exists(byId(row(4)))).toBe(false)
        await shot('7-after-relaunch')
        await tap(`list_heading_${heading}`)
        await (await $(byId(row(2)))).waitForExist({ timeout: 10_000, timeoutMsg: 'unfolding did not bring the members back' })
        expect(await exists(byId(row(4)))).toBe(true)
    })

    it('"New name" draws another name for the heading', async () => {
        const before = await headingLabel(heading)
        await hold(byId(`list_heading_${heading}`))
        await shot('8-heading-menu')
        await tap('list_heading_menu_new_name')
        await browser.waitUntil(async () => (await headingLabel(heading)) !== before, {
            timeout: 10_000, timeoutMsg: 'the heading kept its name after "New name"',
        })
        expect(await exists(byId('list_heading_menu_remove'))).toBe(true)   // still open
        await shot('9-new-name')
    })

    it('"Remove heading" puts the contacts back in the list', async () => {
        // The menu stays open after "New name" (the user can tap again); open it only if it is not.
        if (!(await exists(byId('list_heading_menu_remove')))) await hold(byId(`list_heading_${heading}`))
        await tap('list_heading_menu_remove')
        await browser.waitUntil(async () => (await headingIds()).length === 0, {
            timeout: 10_000, timeoutMsg: 'the heading row stayed after "Remove heading"',
        })
        const ys: number[] = []
        for (let n = 1; n <= SEED_COUNT; n++) ys.push(await yOf(byId(row(n))))
        // every contact is listed, in alphabetical order again
        expect(ys).toEqual([...ys].sort((a, b) => a - b))
        await shot('10-removed')
    })

    it('a heading that becomes empty is removed by itself', async () => {
        // Owner 2026-12-06: an empty heading does not stay in the list.
        await hold(byId(row(1)))
        await tap('contact_menu_move_to')
        await tap('move_to_new')
        await browser.waitUntil(async () => (await headingIds()).length === 1, {
            timeout: 15_000, timeoutMsg: 'no heading row appeared after "New heading"',
        })
        await hold(byId(row(1)))
        await tap('contact_menu_move_to')
        await tap('move_to_none')
        await browser.waitUntil(async () => (await headingIds()).length === 0, {
            timeout: 10_000, timeoutMsg: 'the heading stayed after its only contact was moved out',
        })
        for (let n = 1; n <= SEED_COUNT; n++) expect(await exists(byId(row(n)))).toBe(true)
        await shot('11-empty-heading-gone')
    })
})
