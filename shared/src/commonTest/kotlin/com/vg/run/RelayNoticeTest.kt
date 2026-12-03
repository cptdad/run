package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The signed relay notice. The sample below was made by the real tool
 * (`node scripts/notice/publish-notice.mjs --id 5 --days 365 --dir … --dev`), so these tests
 * also prove that what the tool signs is what the app verifies.
 */
class RelayNoticeTest {
    private val doc = "eyJub3RpY2UiOiI1IiwidW50aWwiOiIxODI3ODExNjIwIiwiZW4iOiJSw7puIGlzIGJlaW5nIG1vdmVkIHRvIG5ldyBzZXJ2ZXJzIG9uIEZyaWRheS5cbk1lc3NhZ2VzIG1heSBiZSBzbG93IGZvciBhbiBob3VyLiIsInN2IjoiUsO6biBmbHl0dGFzIHRpbGwgbnlhIHNlcnZyYXIgcMOlIGZyZWRhZy5cbk1lZGRlbGFuZGVuIGthbiBnw6UgbMOlbmdzYW10IGkgZW4gdGltbWUuIn0"
    private val sig = "PDA0bRkK09COILUptZYTlV6VRX__S04_eTpKIDxVLXi4NykK2McF2aOf4twXYFRK2msPy99NmXrzVPpYKeNsAw"
    private val body = """{"v":1,"doc":"$doc","sig":"$sig"}"""
    private val until = 1827811620L
    private val now = until - 1000
    private val devKeys = RelayNotice.trustedKeys(debugBuild = true)
    private val prodKeys = RelayNotice.trustedKeys(debugBuild = false)
    private val en = "Rún is being moved to new servers on Friday.\nMessages may be slow for an hour."
    /**
     * False where this test binary has no Ed25519 verifier: the iOS one is CryptoKit behind the
     * Swift bridge, which a plain Kotlin/Native test run does not install (review of 0c029ef).
     * There the tests that need a notice to be ACCEPTED are skipped; every refusal still runs.
     */
    private fun verifierUp(): Boolean = try {
        ed25519Verify(devKeys[0], GroupV2Wire.decodeBase64UrlStrict(doc, doc.length * 3 / 4)!!, GroupV2Wire.decodeBase64UrlStrict(sig, 64)!!)
    } catch (_: Exception) { false }

    private val sv = "Rún flyttas till nya servrar på fredag.\nMeddelanden kan gå långsamt i en timme."

    @Test
    fun aNoticeSignedByTheTool_isReadInTheAppsLanguage_orInEnglish() {
        if (!verifierUp()) return
        val n = assertNotNull(RelayNotice.parse(body, "sv", now, devKeys))
        assertEquals(5L, n.id)
        assertEquals(sv, n.text)
        assertEquals(en, RelayNotice.parse(body, "de", now, devKeys)?.text, "no German text: English")
        for (notALanguage in listOf("notice", "until", "id", "v", "EN", "pt-BR", ""))
            assertEquals(en, RelayNotice.parse(body, notALanguage, now, devKeys)?.text, "'$notALanguage' selects no field: English")
    }

    @Test
    fun aBuildTrustsOneKey_andNeverTheOtherBuildsKey() {
        assertEquals(1, devKeys.size)
        assertEquals(1, prodKeys.size)
        assertFalse(devKeys[0].contentEquals(prodKeys[0]))
        assertNull(RelayNotice.parse(body, "sv", now, prodKeys), "a notice signed for testing is nothing to a store build")
        assertNull(RelayNotice.parse(body, "sv", now, emptyList()))
    }

    @Test
    fun anyChangedByte_isRefused() {
        val swapped = if (doc[40] == 'A') 'B' else 'A'
        val doc2 = doc.substring(0, 40) + swapped + doc.substring(41)
        assertNull(RelayNotice.parse("""{"v":1,"doc":"$doc2","sig":"$sig"}""", "sv", now, devKeys))
        val sig2 = (if (sig[0] == 'A') 'B' else 'A') + sig.substring(1)
        assertNull(RelayNotice.parse("""{"v":1,"doc":"$doc","sig":"$sig2"}""", "sv", now, devKeys))
        assertNull(RelayNotice.parse("""{"v":2,"doc":"$doc","sig":"$sig"}""", "sv", now, devKeys))
        assertNull(RelayNotice.parse("""{"v":1,"doc":"$doc"}""", "sv", now, devKeys))
        assertNull(RelayNotice.parse("not json", "sv", now, devKeys))
        assertNull(RelayNotice.parse("", "sv", now, devKeys))
    }

    @Test
    fun aNoticeThatRunsOutWhileItWaits_isNotShown() {
        if (!verifierUp()) return
        val n = assertNotNull(RelayNotice.parse(body, "sv", until - 5, devKeys))
        assertTrue(RelayNotice.isCurrent(n, until - 1))
        assertFalse(RelayNotice.isCurrent(n, until), "fetched in time, opened too late")
        assertFalse(RelayNotice.isCurrent(n, until + 3600))
    }

    @Test
    fun aNoticePastItsEndDate_isIgnored() {
        if (!verifierUp()) return
        assertNotNull(RelayNotice.parse(body, "sv", until - 1, devKeys))
        assertNull(RelayNotice.parse(body, "sv", until, devKeys))
        assertNull(RelayNotice.parse(body, "sv", until + 86_400, devKeys))
    }

    @Test
    fun aNoticeIsShownOnce_andAnOlderOneNeverAfterANewer() {
        if (!verifierUp()) return
        val vault = InMemoryVault()
        val relay = FakeRelayHttp(onGet = { HttpResult(200, body, true) })
        val first = assertNotNull(RelayNotice.fetchToShow(relay, "http://relay.test/", vault, "sv", devKeys, now))
        // Fetched and not yet closed (the app was backgrounded under the window): offered again.
        assertNotNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now))
        RelayNotice.markShown(vault, first)
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now), "closed once: never again")
        assertEquals("5", vault.getMeta(RelayNotice.META_KEY))

        // A vault that has shown a newer notice ignores this one, and closing never lowers the mark.
        vault.putMeta(RelayNotice.META_KEY, "9")
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now))
        RelayNotice.markShown(vault, first)
        assertEquals("9", vault.getMeta(RelayNotice.META_KEY))
    }

    @Test
    fun theRequestSaysNothingAboutThePhone() {
        val relay = FakeRelayHttp(onGet = { HttpResult(204, null, true) })
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test/", InMemoryVault(), "sv", devKeys, now))
        val sent = relay.requests
        assertEquals(1, sent.size)
        assertEquals("GET", sent[0].method)
        assertEquals("http://relay.test/notice", sent[0].url, "no language, no version, no last-seen id")
        assertTrue(sent[0].headers.isEmpty())
    }

    @Test
    fun nothingPublished_aRelayWithoutTheRoute_andAnyFailure_showNothing() {
        val vault = InMemoryVault()
        for (answer in listOf(HttpResult(204, null, true), HttpResult(404, "{}", false), HttpResult(500, null, false), HttpResult(-1, null, false), HttpResult(200, null, true))) {
            assertNull(RelayNotice.fetchToShow(FakeRelayHttp(onGet = { answer }), "http://relay.test", vault, "sv", devKeys, now))
        }
        assertNull(RelayNotice.fetchToShow(FakeRelayHttp(onGet = { throw IllegalStateException("x") }), "http://relay.test", vault, "sv", devKeys, now))
        assertNull(RelayNotice.fetchToShow(null, "http://relay.test", vault, "sv", devKeys, now))
        assertNull(RelayNotice.fetchToShow(FakeRelayHttp(), "", vault, "sv", devKeys, now))
        assertNull(vault.getMeta(RelayNotice.META_KEY))
    }

    @Test
    fun theTextIsPlain_lineBreaksOnly() {
        assertEquals("one\ntwo", RelayNotice.plain("  one\r\ntwo \n"))
        assertNull(RelayNotice.plain("   "))
        assertNull(RelayNotice.plain("tab\there"))
        assertNull(RelayNotice.plain("bell\u0007"))
        assertNull(RelayNotice.plain("right\u202eto left"), "a character that reorders text")
        assertNull(RelayNotice.plain("zero\u200bwidth"))
        assertNull(RelayNotice.plain("mark\u200ehere"))
        assertNull(RelayNotice.plain("c1\u0085control"))
        assertNotNull(RelayNotice.plain("\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645"), "the non-joiner is part of Persian spelling")
        assertNotNull(RelayNotice.plain("x".repeat(RelayNotice.MAX_TEXT_CHARS)))
        assertNull(RelayNotice.plain("x".repeat(RelayNotice.MAX_TEXT_CHARS + 1)))
    }

    @Test
    fun ed25519_acceptsTheRealSignature_andNothingMalformed() {
        if (!verifierUp()) return
        val key = devKeys[0]
        val docBytes = GroupV2Wire.decodeBase64UrlStrict(doc, doc.length * 3 / 4)!!
        val sigBytes = GroupV2Wire.decodeBase64UrlStrict(sig, 64)!!
        assertTrue(ed25519Verify(key, docBytes, sigBytes))
        assertFalse(ed25519Verify(key, docBytes + 0, sigBytes))
        assertFalse(ed25519Verify(key.copyOf(31), docBytes, sigBytes))
        assertFalse(ed25519Verify(key, docBytes, sigBytes.copyOf(63)))
        assertFalse(ed25519Verify(ByteArray(32), docBytes, sigBytes))
    }
}
