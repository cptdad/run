package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * G-03 (review of 2.0.14): the iOS block list is "known" or "unreadable", never silently empty,
 * for everything that SENDS. The shared send paths hold when the provider answers null
 * (SendBlockFilterTest); this pins that every iOS site hands the provider the unknown-aware
 * read, and that the in-memory copy ends with the session.
 * SOURCE-LEVEL; comments are stripped first.
 */
class BlockListUnknownWiringSourceTest {
    private val appState = SourcePins.stripped("iosApp/iosApp/AppState.swift")
    private val conversations = SourcePins.stripped("iosApp/iosApp/AppState+Conversations.swift")
    private val store = SourcePins.stripped("iosApp/iosApp/UserSafety.swift")

    @Test
    fun noSiteHandsTheProviderTheBestEffortRead() {
        for (src in listOf(appState, conversations)) {
            assertFalse(Regex("""blockedContacts\s*=\s*\{\s*BlockStore\.blocked\(\)""").containsMatchIn(src))
            assertTrue(Regex("""blockedContacts\s*=\s*\{\s*BlockStore\.blockedOrUnknown\(\)""").containsMatchIn(src))
        }
    }

    @Test
    fun theStoreTellsUnreadableFromEmpty_andRewritesNothingOnUnreadable() {
        assertTrue(store.contains("static func blockedOrUnknown() -> Set<String>?"))
        assertTrue(store.contains("errSecItemNotFound"))
        assertTrue(store.contains("static func forgetCached()"))
    }

    @Test
    fun theMemoryCopyEndsWithTheSession() {
        assertTrue(Regex("""endSession\(\)\s*\n\s*BlockStore\.forgetCached\(\)""").findAll(appState).count() >= 2)
    }
}
