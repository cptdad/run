/**
 * iPhone only: is the settings sheet up, read from a page snapshot.
 *
 * Why a snapshot and not an element lookup: the XCUITest driver answers an element lookup
 * that FAILED with an empty list, so `isExisting()` says "absent" for a sheet it could not
 * read. A guard that taps the push prompt's "No" must not take that for proof: with the
 * sheet up the tap lands on the sheet (simulator 2026-12-20: Language, a language, the
 * restart). A snapshot either comes back with the app in it or the read failed.
 *
 * "The app" is said by the snapshot's own root: the application element named Rún. The
 * home screen's snapshot (a system prompt in front) has an application element too, and
 * says nothing about a sheet of ours.
 */

export const IOS_SETTINGS_SHEET_DONE = 'settings_sheet_done'

/** What a snapshot says: the sheet is up, it is gone, or the snapshot proves neither. */
export type SheetRead = 'up' | 'gone' | 'unknown'

const APP_ROOT = /<XCUIElementTypeApplication\b[^>]*\bname="Rún"/
// The Done button as an element (its identifier is the element's name), not the word anywhere.
const DONE_ELEMENT = new RegExp(`<XCUIElementType\\w+\\b[^>]*\\bname="${IOS_SETTINGS_SHEET_DONE}"`)

/** Pure: reads one page snapshot. Anything that is not a snapshot of the app is 'unknown'. */
export function readIosSettingsSheet(source: unknown): SheetRead {
    if (typeof source !== 'string') return 'unknown'
    const xml = source.normalize('NFC')
    if (!APP_ROOT.test(xml)) return 'unknown'
    return DONE_ELEMENT.test(xml) ? 'up' : 'gone'
}

/** How the device is reached: the single-device suites and a seat of a multi-device one. */
export interface SheetIo {
    pageSource: () => Promise<string>
    tapDone: () => Promise<void>
    pause: (ms: number) => Promise<void>
    log: (line: string) => void
}

/**
 * 'absent' = a snapshot showed no sheet, nothing was tapped.
 * 'closed' = a sheet was up, Done was tapped, and a LATER snapshot showed it gone.
 * 'unknown' = not confirmed gone within the tries: the caller must not tap the prompt.
 */
export type SheetOutcome = 'absent' | 'closed' | 'unknown'

/**
 * Confirms that no settings sheet covers the contact list, closing one that does.
 * Done is tapped whenever a snapshot shows the sheet, on the first read or a later one, and
 * every tap is followed by at least one fresh read (the tries are counted, not timed, so a
 * slow device cannot use the budget up before the check after the tap; the last try's tap
 * gets a read of its own, with no tap after it).
 */
export async function ensureIosSettingsSheetGone(io: SheetIo, tries = 12): Promise<SheetOutcome> {
    let tapped = false
    for (let i = 0; i < tries; i++) {
        const read = readIosSettingsSheet(await io.pageSource().catch(() => undefined))
        if (read === 'gone') return tapped ? 'closed' : 'absent'
        if (read === 'up') {
            io.log('settings sheet covers the push prompt — closing the sheet first')
            await io.tapDone().catch(() => { /* raced its own dismissal: the next read tells */ })
            tapped = true
        }
        await io.pause(250)
    }
    if (readIosSettingsSheet(await io.pageSource().catch(() => undefined)) === 'gone') return tapped ? 'closed' : 'absent'
    io.log('WARNING: the settings sheet is still up or could not be read — NOT tapping the covered push prompt')
    return 'unknown'
}
