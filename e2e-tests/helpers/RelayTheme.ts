/**
 * Test runs ignore the relay's runestone theme: the screenshot checks (helpers/visual) compare
 * against the BUILT-IN theme, so a theme the dev relay publishes would turn them red. The apps
 * take a debug-only launch flag for it and keep it for the install, so later launches without
 * arguments (activateApp, `am start`) still ignore the relay theme.
 *   iOS:     `--test-ignore-relay-theme`  (clear: `--test-use-relay-theme`)
 *   Android: `--ez TEST_IGNORE_RELAY_THEME true`  (clear: `... false`)
 * Both are rolled into the language helpers (helpers/AppLocale.ts), which every launch site
 * already passes. ONE opt-out for a spec that tests the theme itself: `RUN_E2E_RELAY_THEME=1`
 * passes the clearing form instead. Release builds never read either flag.
 */
export function relayThemeWanted(): boolean {
    return (process.env.RUN_E2E_RELAY_THEME ?? '').trim() === '1'
}

/** iOS launch arguments for the relay-theme flag. */
export function iosRelayThemeArgs(): string[] {
    return [relayThemeWanted() ? '--test-use-relay-theme' : '--test-ignore-relay-theme']
}

/** Android `am start` extras for the relay-theme flag. */
export function androidRelayThemeIntentArgs(): string[] {
    return ['--ez', 'TEST_IGNORE_RELAY_THEME', relayThemeWanted() ? 'false' : 'true']
}
