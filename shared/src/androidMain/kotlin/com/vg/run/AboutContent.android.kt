package com.vg.run

// Android: in RELEASE, FLAG_SECURE (MainActivity) blocks screenshots AND the
// recent-apps preview AND screen recording, so the strong claim below is accurate
// DEBUG builds drop FLAG_SECURE for e2e screen-recording, so this
// text overstates there — but debug builds are never shipped.
internal actual val screenPrivacyBody: String
    get() = platformString("about_screen_privacy_body_android")

// Keep in sync with info.guardianproject:tor-android in shared/build.gradle.kts
// (asserted by scripts/security-deps-report.sh).
internal actual val bundledTorVersion: String = "0.4.9.17"
