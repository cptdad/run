package com.vg.run

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * `X-Proto: 3` on EVERY relay request of a 3.0 app (build spec 3.0, section 6; [RelayProto]).
 * Once the relay's gate is on, a request without it is answered 503, so a caller that left it
 * out (push registration, telemetry, the notice, the warm-up, the Debug-mode flush) would die
 * silently. The census:
 *  1. the name and value are defined once, in RelayProto.kt, and the literal appears in no
 *     other main source (Kotlin or Swift);
 *  2. every HTTP stack in the main sources is one of the two platform transports
 *     (OkHttp's request builder only in PlatformHttpClient.android.kt; NSURLSession /
 *     NSMutableURLRequest and the Swift bridge only in PlatformHttpClient.ios.kt; Swift's raw
 *     HTTP/1.1 only in SwiftTorHttp.swift, which sends exactly the headers Kotlin hands it);
 *     a new stack anywhere else fails this test;
 *  3. each transport adds the header on every request path it has;
 *  4. MessageManager reaches its transport only through its delegate, which adds it too.
 * The runtime side is RelayProtoHeaderTest.
 */
class RelayProtoHeaderSourceTest {
    private val root = MlKem768AcvpKatTest.repoRoot()

    private fun strip(src: String): String =
        src.replace(Regex("""/\*[\s\S]*?\*/"""), " ").replace(Regex("""(?m)^\s*//[^\n]*"""), " ")
            .replace(Regex("""\s//[^\n"]*$""", RegexOption.MULTILINE), " ")

    private fun code(path: String): String = strip(File(root, path).readText())

    /** Every main source file (Kotlin in the shared module and the app, Swift in the iOS app). */
    private fun mainSources(): List<Pair<String, String>> {
        val dirs = listOf(
            "shared/src/commonMain", "shared/src/androidMain", "shared/src/iosMain",
            "androidApp/src/main", "androidApp/src/google", "androidApp/src/foss", "iosApp/iosApp",
        )
        val out = mutableListOf<Pair<String, String>>()
        for (d in dirs) {
            val dir = File(root, d)
            if (!dir.isDirectory) continue
            dir.walkTopDown().filter { it.isFile && (it.name.endsWith(".kt") || it.name.endsWith(".swift")) }.forEach {
                out += it.relativeTo(root).path to strip(it.readText())
            }
        }
        assertTrue(out.size > 300, "sources not found — a census that scans nothing passes forever")
        return out
    }

    private fun filesMatching(re: Regex): Set<String> = mainSources().filter { re.containsMatchIn(it.second) }.map { it.first }.toSet()

    @Test
    fun theNameAndValueAreDefinedOnce_inRelayProto() {
        val proto = code(RELAY_PROTO)
        assertTrue(Regex("""const val HEADER: String = "X-Proto"""").containsMatchIn(proto))
        assertTrue(Regex("""const val VALUE: String = "3"""").containsMatchIn(proto))
        assertEquals(setOf(RELAY_PROTO), filesMatching(Regex(""""X-Proto"""", RegexOption.IGNORE_CASE)))
    }

    @Test
    fun everyHttpStack_isOneOfTheTwoTransports() {
        assertEquals(setOf(ANDROID_HTTP), filesMatching(Regex("""\bRequest\.Builder\(|\bOkHttpClient\b""")) - setOf(SOCKS5))
        assertEquals(emptySet(), filesMatching(Regex("""\bHttpURLConnection\b|\.openConnection\(|\bjava\.net\.URL\(""")))
        assertEquals(setOf(IOS_HTTP), filesMatching(Regex("""\bNSMutableURLRequest\b|\bNSURLSession\b""")))
        assertEquals(setOf(IOS_HTTP), filesMatching(Regex("""\bbridge\.(post|put|get|delete)\(""")))
        assertEquals(setOf(SWIFT_HTTP), filesMatching(Regex("""\bURLSession\b|\bURLRequest\b|\bNWConnection\b|HTTP/1\.1""")))
    }

    @Test
    fun theAndroidTransport_addsItOnEveryRequest() {
        val src = code(ANDROID_HTTP)
        val builders = Regex("""Request\.Builder\(\)""").findAll(src).count()
        assertTrue(builders >= 5)
        assertEquals(builders, Regex("""builder\.addSortedHeaders\(headers\)""").findAll(src).count(), "every request adds its headers through the one helper")
        assertTrue(Regex("""addSortedHeaders\(headers: Map<String, String>\): Request\.Builder =\s*apply \{ RelayProto\.withHeader\(headers\)""").containsMatchIn(src))
        assertEquals(1, Regex("""addHeader\(""").findAll(src).count(), "headers are added only inside the helper")
    }

    @Test
    fun theIosTransport_addsItOnEveryRequest() {
        val src = code(IOS_HTTP)
        val calls = Regex("""bridge\.(post|put|get|delete)\(([^\n]*)""").findAll(src).toList()
        assertEquals(4, calls.size)
        for (c in calls) assertTrue(c.value.contains("RelayProto.withHeader(headers)"), "a bridge request without X-Proto: ${c.value.take(80)}")
        assertTrue(src.contains("RelayProto.withHeader(headers).forEach"), "the URL-session request builder adds it")
        assertEquals(1, Regex("""forHTTPHeaderField = k\b""").findAll(src).count())
    }

    @Test
    fun messageManager_reachesTheTransportOnlyThroughItsDelegate_whichAddsItToo() {
        val src = code(MESSAGE_MANAGER)
        val start = src.indexOf("private val httpClient: RelayHttp = object : RelayHttp {")
        assertTrue(start >= 0, "the delegate must exist")
        var depth = 0; var end = -1
        for (i in src.indexOf('{', start) until src.length) {
            if (src[i] == '{') depth++
            if (src[i] == '}') { depth--; if (depth == 0) { end = i; break } }
        }
        assertTrue(end > start)
        val body = src.substring(start, end)
        val outside = src.substring(0, start) + src.substring(end)
        assertTrue(!Regex("""\btransport\s*\.""").containsMatchIn(outside), "the transport is named outside the delegate")
        val calls = Regex("""transport\.(post|put|get|delete)\(([^\n]*)\)""").findAll(body).toList()
        assertEquals(9, calls.size, "every request form of RelayHttp is forwarded")
        for (c in calls) assertTrue(c.value.contains("proto(headers)"), "a forwarded request without X-Proto: ${c.value}")
        assertTrue(body.contains("RelayProto.withHeader(headers)"))
    }

    private companion object {
        const val RELAY_PROTO = "shared/src/commonMain/kotlin/com/vg/run/RelayProto.kt"
        const val MESSAGE_MANAGER = "shared/src/commonMain/kotlin/com/vg/run/MessageManager.kt"
        const val ANDROID_HTTP = "shared/src/androidMain/kotlin/com/vg/run/PlatformHttpClient.android.kt"
        // The SOCKS5 helpers name OkHttp's DNS type only (no request is built there).
        const val SOCKS5 = "shared/src/androidMain/kotlin/com/vg/run/Socks5Sockets.kt"
        const val IOS_HTTP = "shared/src/iosMain/kotlin/com/vg/run/PlatformHttpClient.ios.kt"
        const val SWIFT_HTTP = "iosApp/iosApp/SwiftTorHttp.swift"
    }
}
