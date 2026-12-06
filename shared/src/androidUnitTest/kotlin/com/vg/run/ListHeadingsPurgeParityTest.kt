package com.vg.run

import java.io.File
import java.util.concurrent.CountDownLatch
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// Contact-list headings (ListHeadings): a deleted contact or a left / deleted chat
// group leaves its heading in the SAME transaction as the delete, on BOTH platforms
// and in the test double, with the headings lock taken BEFORE the transaction.
//
// A SOURCE guard (same shape as GroupAdminTombstoneParityTest): the iOS actual cannot
// run in the JVM suite, and a purge present on one platform only would leave a deleted
// contact's id in one platform's vaults while the commonTest suite stays green. The
// behaviour itself is pinned by ListHeadingsTest through InMemoryVault. Plus one JVM
// concurrency check of the process-wide lock (two editors never lose each other's edit).
// ---------------------------------------------------------------------------
class ListHeadingsPurgeParityTest {

    @Test
    fun everyDeleteContactAndDeleteGroup_dropsTheIdFromTheHeadings() {
        for ((label, path) in SOURCES) {
            val src = source(path)
            for (fn in listOf("deleteContact", "deleteGroup")) {
                val body = body(src, fn, label)
                assertTrue(body.contains("purgeFromListHeadings("), "$label.$fn must take the id out of the headings")
                if (label != "InMemoryVault") {
                    assertTrue(
                        body.contains("ListHeadings.withDocumentLock { withTransaction {"),
                        "$label.$fn must take the headings lock BEFORE its transaction (lock order)",
                    )
                    val purge = body.indexOf("purgeFromListHeadings(")
                    val txnEnd = body.lastIndexOf("} }")
                    assertTrue(purge in 0 until txnEnd, "$label.$fn: the purge sits INSIDE the transaction")
                }
            }
            val helper = body(src, "purgeFromListHeadings", label, override = false)
            assertTrue(helper.contains("ListHeadings.purgeActionIn(this, memberId)"), "$label uses the shared rule")
            assertTrue(helper.contains("ListHeadingsPurge.Rewrite") && helper.contains("ListHeadingsPurge.DeleteDocument"))
        }
    }

    @Test
    fun twoEditors_neverLoseEachOthersEdit() {
        val v = SynchronizedVault()
        // An edit only places ids the vault holds: every writer's ids are real contacts.
        for (w in 0 until 4) for (i in 0 until 100) v.insertContact(ContactRecord("w${w}m$i", ByteArray(32) { 1 }, 1, "Quiet Fox", 0L))
        v.insertContact(ContactRecord("first", ByteArray(32) { 1 }, 1, "Quiet Fox", 0L))
        val h = ListHeadings.newHeading(v, "first")!!.headings[0].headingId
        val start = CountDownLatch(1)
        val workers = (0 until 4).map { w ->
            thread {
                start.await()
                repeat(100) { i -> ListHeadings.moveMember(v, "w${w}m$i", h) }
            }
        }
        start.countDown()
        workers.forEach { it.join() }
        assertEquals(401, ListHeadings.read(v).heading(h)!!.memberIds.size, "every concurrent edit landed")
    }

    // -----------------------------------------------------------------------

    /** An InMemoryVault whose map access is thread-safe (the real stores are). */
    private class SynchronizedVault : InMemoryVault() {
        @Synchronized override fun getMeta(key: String) = super.getMeta(key)
        @Synchronized override fun putMeta(key: String, value: String) = super.putMeta(key, value)
        @Synchronized override fun metaKeys(): List<String> = super.metaKeys()
        @Synchronized override fun insertContact(contact: ContactRecord): Long = super.insertContact(contact)
        @Synchronized override fun getContact(contactId: String): ContactRecord? = super.getContact(contactId)
        @Synchronized override fun getGroup(groupId: String): GroupRecord? = super.getGroup(groupId)
    }

    /** Text from `fun <name>(` to the next `fun` declaration at any depth. */
    private fun body(src: String, name: String, label: String, override: Boolean = true): String {
        val start = src.indexOf((if (override) "override fun " else "private fun ") + "$name(")
        assertTrue(start >= 0, "$label has no $name")
        val next = Regex("""\n\s*(override\s+)?(public\s+|internal\s+|private\s+)?fun\s""")
            .find(src, start + 1)?.range?.first ?: src.length
        return src.substring(start, next)
    }

    private fun source(path: String): String {
        val f = File(repoRoot(), path)
        assertTrue(f.isFile, "scanned source is missing: $path")
        return f.readText().replace(BLOCK_COMMENT, " ").replace(LINE_COMMENT, " ")
    }

    private fun repoRoot(): File {
        var d: File? = File("").absoluteFile
        while (d != null) {
            if (File(d, "settings.gradle.kts").isFile) return d
            d = d.parentFile
        }
        throw AssertionError("repo root not found above ${File("").absoluteFile}")
    }

    private companion object {
        val SOURCES = listOf(
            "DatabaseManager" to "shared/src/androidMain/kotlin/com/vg/run/DatabaseManager.kt",
            "IosVaultDatabase" to "shared/src/iosMain/kotlin/com/vg/run/IosVaultDatabase.kt",
            "InMemoryVault" to "shared/src/commonTest/kotlin/com/vg/run/support/InMemoryVault.kt",
        )
        val BLOCK_COMMENT = Regex("""/\*.*?\*/""", RegexOption.DOT_MATCHES_ALL)
        val LINE_COMMENT = Regex("""//[^\n]*""")
    }
}
