package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The relay must not be able to see how the user arranged the contact list
 * (docs/plan-contact-list-headings-2026-12-06.md, privacy rule 2): the unread prime
 * (`GroupManager.primeUnreadCounts`), the batch peek (`MessageManager.peekInboxesBatch`)
 * and every other relay request cover every inbox exactly as before, whatever is folded
 * in. So no code that builds or sends a relay request may even NAME the headings.
 *
 * SOURCE-LEVEL: comments are stripped first, so prose cannot trip (or satisfy) it. The
 * scanned set is MessageManager.kt, GroupManager.kt and the group-v2 relay code by name,
 * plus EVERY shared source that touches the relay HTTP seam (`RelayHttp` /
 * `PlatformHttpClient`), found by scanning, so a new relay-request file is covered
 * without editing this test. IosAppController.kt is the one exemption: it is the iOS
 * app's façade (it may expose vault edits to Swift); its relay requests all go through
 * MessageManager / GroupManager, which ARE scanned.
 */
class ListHeadingsRelayIsolationSourceTest {

    private val named = listOf(
        "shared/src/commonMain/kotlin/com/vg/run/MessageManager.kt",
        "shared/src/commonMain/kotlin/com/vg/run/GroupManager.kt",
        "shared/src/commonMain/kotlin/com/vg/run/GroupV2Manager.kt",
        "shared/src/commonMain/kotlin/com/vg/run/GroupV2Hookup.kt",
        "shared/src/commonMain/kotlin/com/vg/run/RelayGroupApi.kt",
    )

    private val exempt = setOf("IosAppController.kt")

    private fun relayRequestSources(): List<File> {
        val root = repoRoot()
        val scanned = listOf("commonMain", "androidMain", "iosMain").flatMap { set ->
            File(root, "shared/src/$set/kotlin").walkTopDown()
                .filter { it.isFile && it.extension == "kt" && it.name !in exempt }
                .filter { Regex("""\b(RelayHttp|PlatformHttpClient)\b""").containsMatchIn(stripComments(it.readText())) }
                .toList()
        }
        return (named.map { File(root, it) } + scanned).distinctBy { it.canonicalPath }
    }

    @Test
    fun noRelayRequestCode_namesTheHeadings() {
        val files = relayRequestSources()
        for (rel in named) assertTrue("scanned file is missing: $rel", File(repoRoot(), rel).isFile)
        assertTrue("the scan found too few relay files to be trusted: ${files.size}", files.size >= 10)
        for (f in files) {
            val src = stripComments(f.readText())
            assertFalse(
                "${f.name} must not read the contact-list headings (the relay would learn the arrangement)",
                src.contains("ListHeading") || src.contains("list_headings"),
            )
        }
    }

    @Test
    fun thePrimeAndThePeek_areAmongTheScannedCode() {
        val names = relayRequestSources().map { it.name }.toSet()
        assertTrue(names.contains("MessageManager.kt"))
        assertTrue(names.contains("GroupManager.kt"))
        val mm = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/MessageManager.kt").readText())
        val gm = stripComments(File(repoRoot(), "shared/src/commonMain/kotlin/com/vg/run/GroupManager.kt").readText())
        assertTrue("the batch peek moved: update this guard", mm.contains("fun peekInboxesBatch("))
        assertTrue("the unread prime moved: update this guard", gm.contains("fun primeUnreadCounts("))
    }

    @Test
    fun theDetectorDetects() {
        assertTrue(stripComments("val s = ListHeadings.read(vault)").contains("ListHeading"))
        assertFalse(stripComments("// ListHeadings is never read here").contains("ListHeading"))
    }
}
