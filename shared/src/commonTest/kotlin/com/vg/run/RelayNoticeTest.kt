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
        val first = assertNotNull(RelayNotice.fetchToShow(relay, "http://relay.test/", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        // Fetched and not yet closed (the app was backgrounded under the window): offered again.
        assertNotNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        RelayNotice.markShown(vault, first)
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL), "closed once: never again")
        assertEquals("5", vault.getMeta(RelayNotice.META_KEY))

        // A vault that has shown a newer notice ignores this one, and closing never lowers the mark.
        vault.putMeta(RelayNotice.META_KEY, "9")
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        RelayNotice.markShown(vault, first)
        assertEquals("9", vault.getMeta(RelayNotice.META_KEY))
    }

    @Test
    fun theRequestSaysNothingAboutThePhone() {
        val relay = FakeRelayHttp(onGet = { HttpResult(204, null, true) })
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test/", InMemoryVault(), "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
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
            assertNull(RelayNotice.fetchToShow(FakeRelayHttp(onGet = { answer }), "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        }
        assertNull(RelayNotice.fetchToShow(FakeRelayHttp(onGet = { throw IllegalStateException("x") }), "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        assertNull(RelayNotice.fetchToShow(null, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        assertNull(RelayNotice.fetchToShow(FakeRelayHttp(), "", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        assertNull(vault.getMeta(RelayNotice.META_KEY))
    }

    // ---- Who a notice is for (2026-12-05) ----
    // "ios", "old" and "range" were made by the real tool (--dev --days 365, with
    // `--from 2.0.8 --platform ios`, `--upto 2.0.7`, `--from 2.0.8 --upto 2.1.3`); the rest are
    // documents the tool refuses to write, signed with the same public dev key for the refusals.
    // "level", "titled" and "full" are the tool's too (`--from 2.0.8 --level secure,maximum`; title
    // files; `--from 2.0.8 --platform android --level maximum` with title files).
    private val aimed: Map<String, Pair<String, String>> = mapOf(
        "ios" to ("eyJub3RpY2UiOiIxNCIsImVuZHMiOiIxODI4MDEwMTY3IiwiZnJvbSI6IjIuMC44IiwicGxhdGZvcm0iOiJpb3MiLCJlbiI6IkFpbWVkIG5vdGljZS5cblNlY29uZCBsaW5lLiIsInN2IjoiUmlrdGF0IG1lZGRlbGFuZGUuXG5BbmRyYSByYWRlbi4ifQ" to "kRvukvzgVG3N1bqRKAG1z0hhx7j7i_3kSjc7TVMipa0CQJYDZQUH-NwqBYj3LEkRvYUGjONI6bO4GGjFbiA6Dw"),
        "old" to ("eyJub3RpY2UiOiIxNSIsInVudGlsIjoiMTgyODAxMDE2NyIsInVwdG8iOiIyLjAuNyIsImVuIjoiQWltZWQgbm90aWNlLlxuU2Vjb25kIGxpbmUuIiwic3YiOiJSaWt0YXQgbWVkZGVsYW5kZS5cbkFuZHJhIHJhZGVuLiJ9" to "0GzyZ2wqqa8mum0WIFGhKRxFVIVnGF9ymBFrbmS4lXY4kzARJzztdXD28-y9LvPp4th2iphqNTSUNqmdV3ARBQ"),
        "range" to ("eyJub3RpY2UiOiIxMyIsImVuZHMiOiIxODI4MDEwMTY3IiwiZnJvbSI6IjIuMC44IiwidXB0byI6IjIuMS4zIiwiZW4iOiJBaW1lZCBub3RpY2UuXG5TZWNvbmQgbGluZS4iLCJzdiI6IlJpa3RhdCBtZWRkZWxhbmRlLlxuQW5kcmEgcmFkZW4uIn0" to "_BCCweb8BiHmthp-6kszm6HQOD3c2Pyv7Ts3ErhSwcO7aJi2u0J7ehOIImRq9TzU9XHtEOk8ENBjIUnMFJJbBQ"),
        "bothDates" to ("eyJub3RpY2UiOiIzMSIsInVudGlsIjoiMTgyNzgxMTYyMCIsImVuZHMiOiIxODI3ODExNjIwIiwiZW4iOiJFIn0" to "LaF3E2BRrOpaUSBunWwNwjaUfv1vX3qqdsm7O0LXkam7TM24RTis3Qds2HREz_OafTBSi65ArdaRaWzL4FfNCw"),
        "noDate" to ("eyJub3RpY2UiOiIzMiIsImVuIjoiRSJ9" to "KU1zVCeBoabYVVpiElGOkea-5pV2rHay9fxbdeOm9kOpwebCsQxdkn3VOVN1F_RB7wvgtdQsAT2lpuJjWM-PDg"),
        "unknownField" to ("eyJub3RpY2UiOiIzMyIsInVudGlsIjoiMTgyNzgxMTYyMCIsImF1ZGllbmNlIjoieCIsImVuIjoiRSJ9" to "WfPMmGwAndhP1a_5sFbo8TwiRNCUh-gvs5BmCTXdi1ub-D5WfIP66qoVOO_zycyWbDRCjly0-xp9R2sE72CABg"),
        "badFrom" to ("eyJub3RpY2UiOiIzNCIsInVudGlsIjoiMTgyNzgxMTYyMCIsImZyb20iOiIyLjAiLCJlbiI6IkUifQ" to "qXjXjIv5tm-PEUHSmybdtpMPuNTKR1WQSAQOT4eLmAjZpLOL5Z5NMAJN5OtaV0I8bXaxXP4DXBsNry2KWg74AQ"),
        "badUpto" to ("eyJub3RpY2UiOiIzNSIsInVudGlsIjoiMTgyNzgxMTYyMCIsInVwdG8iOiJ2Mi4wLjkiLCJlbiI6IkUifQ" to "8cpcyYmfw3c_lzP1eBbfOulnmp8fE-AvBK1pcCgjgDWBMgY49shlxgevtD183KR6aW7F8k7sU3BlpQ-u29C0CA"),
        "badPlatform" to ("eyJub3RpY2UiOiIzNiIsImVuZHMiOiIxODI3ODExNjIwIiwiZnJvbSI6IjIuMC44IiwicGxhdGZvcm0iOiJtYWMiLCJlbiI6IkUifQ" to "KngMYN6PRAO65qarPx0C1D4o3xEUMokpOFcAAZrwLUdWNFDjelV2n9ru4eq3w30YlVLfqWBSc0YqzMvmckPcAQ"),
        "emptyRange" to ("eyJub3RpY2UiOiIzNyIsImVuZHMiOiIxODI3ODExNjIwIiwiZnJvbSI6IjIuMS4wIiwidXB0byI6IjIuMC45IiwiZW4iOiJFIn0" to "5Ksp0Hynd4AZsx5Dw2y6aG6CeO0QeZ6W4n_fwGIAf8WgZ152xVdXnmDjMgEmmFBGsJcpgdyN7XrA14O3nktFAA"),
"badLevel" to ("eyJub3RpY2UiOiI0MSIsImVuZHMiOiIxODI3ODExNjIwIiwibGV2ZWwiOiJzdHJvbmciLCJlbiI6IkUifQ" to "cqBR__rpZWRdrKQ03LdJzdljYc27xhVeWHLu8fiZEGA83-m3tRaKaHHr7cf5QIw2cLLX-0XvlZ9yAAdjJViRCg"),
        "twiceLevel" to ("eyJub3RpY2UiOiI0MiIsImVuZHMiOiIxODI3ODExNjIwIiwibGV2ZWwiOiJzZWN1cmUsc2VjdXJlIiwiZW4iOiJFIn0" to "pV6QHTDZHzvAAUd_r7CHi1YGWbXTulStFSX4TA7Elr5_3YHoaAf4kUC_B1bXT7xs_GHkfh7PMQpXqT7u978rCQ"),
        "emptyLevel" to ("eyJub3RpY2UiOiI0MyIsImVuZHMiOiIxODI3ODExNjIwIiwibGV2ZWwiOiIiLCJlbiI6IkUifQ" to "s4RWc5sE8IHRj8NfTANKx114a0gJKXu7tv_gVJtN7ivPGoheeFx0i9sfWR4uO9zfUpfVY9q6cc1daQ7KzPxQAw"),
        "storedLevelName" to ("eyJub3RpY2UiOiI0NCIsImVuZHMiOiIxODI3ODExNjIwIiwibGV2ZWwiOiJwcml2YXRlIiwiZW4iOiJFIn0" to "muqCVt6kl46buA2LYOp9_3ZlDaD-Wg930Rc8-T3BONw0l-di36W3_hwu3URwocUahon8S4ViCZFsxW-kbUYrCg"),
        "twoLineTitle" to ("eyJub3RpY2UiOiI0NSIsInVudGlsIjoiMTgyNzgxMTYyMCIsImVuIjoiRSIsInRpdGxlLWVuIjoiQVxuQiJ9" to "vifRzBwCeSaLzjwAN5mUXALJt2o7SSVa3Fy_Nk1u0YdJ2r9xfqgBUNwDmUgPXmCX-PAWQOH1Ap8Ez0pfUqGvBQ"),
        "longTitle" to ("eyJub3RpY2UiOiI0NiIsInVudGlsIjoiMTgyNzgxMTYyMCIsImVuIjoiRSIsInRpdGxlLWVuIjoieHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eHh4eCJ9" to "p3x0b0Gb8ubCoH5ZtkblC_o9wgGeeqJ5XDnhk9WK08JH2cY1hzGEWG_AOTM_00Ks-p-AdZRzHO0PupmEQ9NjAA"),
        "badTitleKey" to ("eyJub3RpY2UiOiI0NyIsInVudGlsIjoiMTgyNzgxMTYyMCIsImVuIjoiRSIsInRpdGxlLWVuZ2xpc2giOiJUIn0" to "0hVsOqlFpoOHw0pIGUMa5tw6JNR1N2Oa4bSv2hQNF6dBqtMpv0r-BsqN1yECaIzQApxovzGgC8aM1e64-CxOBA"),
        "titleEnglishOnly" to ("eyJub3RpY2UiOiI0OCIsInVudGlsIjoiMTgyNzgxMTYyMCIsImVuIjoiRSIsInN2IjoiUyIsInRpdGxlLWVuIjoiVGl0bGUifQ" to "THS3kiID4hcYri9vtBIGMk0BGqzALI0gBkzyFLYtkI3IUyFrNWln8mlok6duRblyQosJ3-Rxx77n35LCuEeCDA"),
        "level" to ("eyJub3RpY2UiOiIxNyIsImVuZHMiOiIxODI4MDEyOTA2IiwiZnJvbSI6IjIuMC44IiwibGV2ZWwiOiJzZWN1cmUsbWF4aW11bSIsImVuIjoiQWltZWQgbm90aWNlLlxuU2Vjb25kIGxpbmUuIiwic3YiOiJSaWt0YXQgbWVkZGVsYW5kZS5cbkFuZHJhIHJhZGVuLiJ9" to "e_zZX4-R_P2Z-h3hPro1v9z1t8ENzwI5t4MkCqVMkOWPQb9ZzJV2tScNJVrZtUwwO0H7DRXjA9HPd6zMvGmEDg"),
        "titled" to ("eyJub3RpY2UiOiIxOCIsInVudGlsIjoiMTgyODAxMjkwNiIsImVuIjoiQWltZWQgbm90aWNlLlxuU2Vjb25kIGxpbmUuIiwic3YiOiJSaWt0YXQgbWVkZGVsYW5kZS5cbkFuZHJhIHJhZGVuLiIsInRpdGxlLWVuIjoiU2VydmljZSBub3RpY2UiLCJ0aXRsZS1zdiI6IkRyaWZ0bWVkZGVsYW5kZSJ9" to "8-5UI8MMnSA55j22gwGN0IkbZo9dh7oH3JE0qZgp8jNX7JAp1UnZkscUky-q56eBvvWcltOr4VAIOoWdIBFtCg"),
        "full" to ("eyJub3RpY2UiOiIxOSIsImVuZHMiOiIxODI4MDEyOTA2IiwiZnJvbSI6IjIuMC44IiwicGxhdGZvcm0iOiJhbmRyb2lkIiwibGV2ZWwiOiJtYXhpbXVtIiwiZW4iOiJBaW1lZCBub3RpY2UuXG5TZWNvbmQgbGluZS4iLCJzdiI6IlJpa3RhdCBtZWRkZWxhbmRlLlxuQW5kcmEgcmFkZW4uIiwidGl0bGUtZW4iOiJTZXJ2aWNlIG5vdGljZSIsInRpdGxlLXN2IjoiRHJpZnRtZWRkZWxhbmRlIn0" to "4lPuJvzcbgnLS70ZZ97TCVDIPGFiA6k7Aef-FK2L60CTsjglNYsMo7eyMd3FnN2CUDY2IX3NwFLkE0HFsoSAAA"),
"debugOff" to ("eyJub3RpY2UiOiI1MSIsImVuZHMiOiIxODI3ODExNjIwIiwiZGVidWciOiJvZmYiLCJlbiI6IkUifQ" to "Spna66pcjVtzy7gphWGd_Cyp1XR5a0ZNv1u8HY7ec30rYDFdRAS-IkzF8BJRIR5IuKvnkWDTkNHXGO9nHD88Cw"),
        "badDebug" to ("eyJub3RpY2UiOiI1MiIsImVuZHMiOiIxODI3ODExNjIwIiwiZGVidWciOiJ5ZXMiLCJlbiI6IkUifQ" to "QXMv_0PIZVI2WEu5VLkxm-9otp5UFc3Tu0gX6rKsGJT1x_78x8uHsf2e6y4V1TCBkHfzVNSfesEENcARu7L3AA"),
        "debug" to ("eyJub3RpY2UiOiIyNiIsImVuZHMiOiIxODI4MDE1NjkxIiwiZnJvbSI6IjIuMC44IiwiZGVidWciOiJvbiIsImVuIjoiQWltZWQgbm90aWNlLlxuU2Vjb25kIGxpbmUuIiwic3YiOiJSaWt0YXQgbWVkZGVsYW5kZS5cbkFuZHJhIHJhZGVuLiJ9" to "TaSc32aDSaTV9WMgheTBisOS8tk0iRX65OdpSVwX-IjCOVQvyjoHNFA52CL1ChREPZlXh9IH3mPX-azYswfcAQ"),
        "newLanguage" to ("eyJub3RpY2UiOiIzOCIsInVudGlsIjoiMTgyNzgxMTYyMCIsImVuIjoiRSIsInB0IjoiUCJ9" to "DkX8nY0LiNbk8tX9kM4EIgSydFu-ANJWzk149lYYSwBhDZTp6g-A7rW1gnnBer-NZJC5aErjqiaKTHyaOz4lCQ"),
    )

    private fun aimedBody(name: String): String = aimed.getValue(name).let { (d, s) -> """{"v":1,"doc":"$d","sig":"$s"}""" }

    private fun signedText(name: String): String =
        aimed.getValue(name).first.let { GroupV2Wire.decodeBase64UrlStrict(it, it.length * 3 / 4)!!.decodeToString() }

    @Test
    fun aNoticeIsShownOnlyByTheVersionsAndThePlatformItNames() {
        if (!verifierUp()) return
        fun shows(name: String, version: String, platform: String, level: ProtectionLevel = ProtectionLevel.CASUAL): Boolean =
            RelayNotice.isFor(assertNotNull(RelayNotice.parse(aimedBody(name), "sv", now, devKeys), name), version, platform, level)

        // From 2.0.8, iPhone only.
        assertTrue(shows("ios", "2.0.8", "ios", ProtectionLevel.CASUAL))
        assertTrue(shows("ios", "3.1.0", "ios"))
        assertFalse(shows("ios", "2.0.8", "android", ProtectionLevel.CASUAL), "the other platform")
        assertFalse(shows("ios", "2.0.7", "ios"), "below the range")
        // Up to 2.0.7: an app that can read the range and is above it stays silent.
        assertTrue(shows("old", "2.0.7", "android"))
        assertTrue(shows("old", "1.9.9999", "ios"))
        assertFalse(shows("old", "2.0.8", "android", ProtectionLevel.CASUAL))
        assertFalse(shows("old", "2.1.0", "ios"))
        // 2.0.8 to 2.1.3, both ends included; numbers compare as numbers, not as text.
        for (inside in listOf("2.0.8", "2.0.10", "2.1.0", "2.1.3")) assertTrue(shows("range", inside, "android"), inside)
        for (outside in listOf("2.0.7", "2.1.4", "2.10.0", "3.0.0", "1.9.9")) assertFalse(shows("range", outside, "android"), outside)
        // A range, and an app whose own version cannot be read: not shown.
        for (unreadable in listOf("", "2.0", "2.0.8-debug", "v2.0.8")) assertFalse(shows("range", unreadable, "android"), "'$unreadable'")
        // No range and no platform (the first sample): everyone, whatever the app says of itself.
        val plain = assertNotNull(RelayNotice.parse(body, "sv", now, devKeys))
        assertTrue(RelayNotice.isFor(plain, "", "anything", null))
    }

    @Test
    fun aNoticeForOtherApps_isSkipped_withoutBeingRecordedAsShown() {
        if (!verifierUp()) return
        val vault = InMemoryVault()
        val relay = FakeRelayHttp(onGet = { HttpResult(200, aimedBody("ios"), true) })
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        assertNull(vault.getMeta(RelayNotice.META_KEY), "an app the notice is not for records nothing")
        val shown = assertNotNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "ios", ProtectionLevel.CASUAL))
        assertEquals(14L, shown.id)
        assertEquals("Riktat meddelande.\nAndra raden.", shown.text)
        // The request is the same one for every app: who the notice is for is decided on the phone.
        assertEquals(setOf("http://relay.test/notice"), relay.requests.map { it.url }.toSet())
        assertTrue(relay.requests.all { it.headers.isEmpty() })
    }

    @Test
    fun theAppsMadeBeforeANoticeCouldBeAimed_refuseWhatIsNotForThem() {
        // Rún 2.0.5–2.0.7 read the end date under `until` only and refuse a document without it.
        // The tool therefore names the date `ends` exactly when those apps are outside the range.
        for (notForThem in listOf("ios", "range")) {
            assertFalse(signedText(notForThem).contains("\"until\""), notForThem)
            assertTrue(signedText(notForThem).contains("\"ends\""), notForThem)
        }
        assertTrue(signedText("old").contains("\"until\""), "a notice for those apps keeps the name they read")
    }

    @Test
    fun aNoticeThisAppCannotFullyRead_isNotShown() {
        if (!verifierUp()) return
        for (name in listOf("bothDates", "noDate", "unknownField", "badFrom", "badUpto", "badPlatform", "emptyRange"))
            assertNull(RelayNotice.parse(aimedBody(name), "sv", now, devKeys), name)
        // A language this app does not ship is a text like any other, not an unknown field.
        assertEquals("E", RelayNotice.parse(aimedBody("newLanguage"), "sv", now, devKeys)?.text)
        assertEquals("P", RelayNotice.parse(aimedBody("newLanguage"), "pt", now, devKeys)?.text)
    }

    @Test
    fun aNoticeThatNamesProtectionLevels_isShownOnlyAtThoseLevels() {
        if (!verifierUp()) return
        val n = assertNotNull(RelayNotice.parse(aimedBody("level"), "sv", now, devKeys))
        // The notice says "secure,maximum": the names the app shows, for the stored PRIVATE and MAXIMUM.
        assertTrue(RelayNotice.isFor(n, "2.0.8", "android", ProtectionLevel.PRIVATE))
        assertTrue(RelayNotice.isFor(n, "2.0.8", "ios", ProtectionLevel.MAXIMUM))
        assertFalse(RelayNotice.isFor(n, "2.0.8", "android", ProtectionLevel.CASUAL))
        assertFalse(RelayNotice.isFor(n, "2.0.8", "android", null), "a level that cannot be read now: the notice waits")
        // Platform, version and level all have to fit.
        val full = assertNotNull(RelayNotice.parse(aimedBody("full"), "sv", now, devKeys))
        assertTrue(RelayNotice.isFor(full, "2.0.9", "android", ProtectionLevel.MAXIMUM))
        assertFalse(RelayNotice.isFor(full, "2.0.9", "ios", ProtectionLevel.MAXIMUM))
        assertFalse(RelayNotice.isFor(full, "2.0.9", "android", ProtectionLevel.PRIVATE))
        assertFalse(RelayNotice.isFor(full, "2.0.7", "android", ProtectionLevel.MAXIMUM))
        // No level named: every level, and an unreadable one too.
        val plain = assertNotNull(RelayNotice.parse(body, "sv", now, devKeys))
        for (level in ProtectionLevel.entries) assertTrue(RelayNotice.isFor(plain, "2.0.8", "android", level))
        // A level the app does not know, one named twice, none, or the stored name instead of the shown one: no notice.
        for (name in listOf("badLevel", "twiceLevel", "emptyLevel", "storedLevelName"))
            assertNull(RelayNotice.parse(aimedBody(name), "sv", now, devKeys), name)
        // A notice for another level is skipped without being recorded, and shown once the level fits.
        val vault = InMemoryVault()
        val relay = FakeRelayHttp(onGet = { HttpResult(200, aimedBody("level"), true) })
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL))
        assertNull(vault.getMeta(RelayNotice.META_KEY))
        assertNotNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.MAXIMUM))
    }

    @Test
    fun aNoticeForPhonesWithDebugModeOn_isShownOnlyThere() {
        if (!verifierUp()) return
        // "debug" is the tool's (`--from 2.0.8 --debug on`); "debugOff" and "badDebug" are signed for the test.
        val on = assertNotNull(RelayNotice.parse(aimedBody("debug"), "sv", now, devKeys))
        assertTrue(RelayNotice.isFor(on, "2.0.8", "android", ProtectionLevel.CASUAL, debugMode = true))
        assertFalse(RelayNotice.isFor(on, "2.0.8", "android", ProtectionLevel.CASUAL, debugMode = false))
        assertFalse(RelayNotice.isFor(on, "2.0.7", "android", ProtectionLevel.CASUAL, debugMode = true), "the version still has to fit")
        val off = assertNotNull(RelayNotice.parse(aimedBody("debugOff"), "sv", now, devKeys))
        assertTrue(RelayNotice.isFor(off, "2.0.8", "ios", null, debugMode = false))
        assertFalse(RelayNotice.isFor(off, "2.0.8", "ios", null, debugMode = true))
        assertNull(RelayNotice.parse(aimedBody("badDebug"), "sv", now, devKeys), "neither on nor off: no notice")
        // Nothing said about Debug mode: both.
        val plain = assertNotNull(RelayNotice.parse(body, "sv", now, devKeys))
        assertTrue(RelayNotice.isFor(plain, "2.0.8", "android", null, debugMode = true))
        assertTrue(RelayNotice.isFor(plain, "2.0.8", "android", null, debugMode = false))
        // Skipped without being recorded where Debug mode is off; shown once it is on.
        val vault = InMemoryVault()
        val relay = FakeRelayHttp(onGet = { HttpResult(200, aimedBody("debug"), true) })
        assertNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL, false))
        assertNull(vault.getMeta(RelayNotice.META_KEY))
        assertNotNull(RelayNotice.fetchToShow(relay, "http://relay.test", vault, "sv", devKeys, now, "2.0.8", "android", ProtectionLevel.CASUAL, true))
        assertTrue(relay.requests.all { it.url == "http://relay.test/notice" && it.headers.isEmpty() }, "the request never says which")
    }

    @Test
    fun theWindowsTitle_isTheSignedOneInTheLanguageOfTheText_orTheAppsOwn() {
        if (!verifierUp()) return
        assertEquals("Driftmeddelande", RelayNotice.parse(aimedBody("titled"), "sv", now, devKeys)?.title)
        val german = assertNotNull(RelayNotice.parse(aimedBody("titled"), "de", now, devKeys))
        assertEquals("Aimed notice.\nSecond line.", german.text, "no German text: English")
        assertEquals("Service notice", german.title, "and the English title with it")
        // No title signed: the app's own.
        assertNull(assertNotNull(RelayNotice.parse(body, "sv", now, devKeys)).title)
        // A title in English only, a text in Swedish: the Swedish text keeps the app's own title
        // (never one language's title over another one's text).
        val mixed = assertNotNull(RelayNotice.parse(aimedBody("titleEnglishOnly"), "sv", now, devKeys))
        assertEquals("S", mixed.text)
        assertNull(mixed.title)
        assertEquals("Title", RelayNotice.parse(aimedBody("titleEnglishOnly"), "fr", now, devKeys)?.title)
        // A title of two lines, one too long, or under a key that names no language: no notice.
        for (name in listOf("twoLineTitle", "longTitle", "badTitleKey"))
            assertNull(RelayNotice.parse(aimedBody(name), "sv", now, devKeys), name)
        assertNotNull(RelayNotice.plain("x".repeat(RelayNotice.MAX_TITLE_CHARS), RelayNotice.MAX_TITLE_CHARS, lineBreaks = false))
        assertNull(RelayNotice.plain("x".repeat(RelayNotice.MAX_TITLE_CHARS + 1), RelayNotice.MAX_TITLE_CHARS, lineBreaks = false))
        // The apps made before titles (2.0.5–2.0.7) skip keys they do not know: a titled notice is still theirs to show.
        assertTrue(signedText("titled").contains("\"until\""))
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
