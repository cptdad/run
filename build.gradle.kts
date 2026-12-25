// Top-level build file where you can add configuration options common to all sub-projects/modules.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.kotlin.multiplatform.library) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.multiplatform) apply false
    alias(libs.plugins.kotlin.compose) apply false
    // Classpath-only here (`apply false`) — actually applied unconditionally
    // in androidApp/build.gradle.kts, which also configures
    // missingGoogleServicesStrategy = IGNORE so the `foss` flavor (no
    // google-services.json, by design) doesn't fail the build.
    alias(libs.plugins.google.services) apply false
}

// Many unit tests are source pins: they read files of other modules, of the iOS app, of
// scripts and of docs straight from disk. Gradle knows none of those as inputs of the test
// task, so a change to them alone left the task up to date, and the pin unasked, on a
// developer machine (CI starts clean every time). Unit tests therefore always run, and their
// result is never taken from the build cache.
subprojects {
    tasks.withType<Test>().configureEach {
        outputs.upToDateWhen { false }
        outputs.cacheIf { false }
    }
}
