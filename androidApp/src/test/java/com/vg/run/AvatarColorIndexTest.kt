package com.vg.run

import com.vg.run.ui.theme.avatarColorIndex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import kotlin.math.absoluteValue

/**
 * The avatar colour index is computed from ids a peer or the relay chooses (group id,
 * contact id derived from an introduction id, member key). The old
 * `hashCode().absoluteValue % size` gave -8 for an id whose hash is Int.MIN_VALUE and
 * the list crashed inside composition at every launch (2026-12-01 review).
 */
class AvatarColorIndexTest {

    /** Valid-shape ids whose String.hashCode() is exactly Int.MIN_VALUE. */
    private val minValueIds = listOf(
        "AAAAAAAAAAAAAAAAAAAAAAAAAA6fjccz",   // group-id shape (32 chars)
        "00000000bee8714d",                   // member-key shape (16 hex)
        "oJH6Q7PSUzbkRZw6G7O_N2pe",           // contact-id shape (introduction-derived)
    )

    @Test
    fun minValueHash_isInRange() {
        for (id in minValueIds) {
            assertEquals("the vector must really hit Int.MIN_VALUE", Int.MIN_VALUE, id.hashCode())
            for (size in listOf(1, 7, 10, 16)) {
                assertTrue(avatarColorIndex(id, size) in 0 until size)
            }
        }
    }

    @Test
    fun everyOtherHash_keepsItsOldColour() {
        // Same index as the old expression wherever that one was defined, so no
        // existing contact or group changes colour.
        val ids = (0 until 5000).map { "id-$it-${it * 7919}" } + listOf("", "a", "Zz", "\u00e5\u00e4\u00f6")
        for (id in ids) {
            assertEquals(id.hashCode().absoluteValue % 10, avatarColorIndex(id, 10))
        }
    }

    @Test
    fun noScreenIndexesThePaletteByHand() {
        // The palette is private to Color.kt; this also catches a second palette or a
        // copy of the old expression appearing anywhere in the app.
        val mainDir = File(repoRoot(), "androidApp/src/main/java")
        val byHand = Regex("""hashCode\(\)\s*\.\s*absoluteValue|\babs\(\s*[A-Za-z0-9_.]+\.hashCode\(\)""")
        val offenders = mainDir.walkTopDown().filter { it.isFile && it.extension == "kt" }
            .filter { byHand.containsMatchIn(stripComments(it.readText())) }
            .map { it.name }.toList()
        assertTrue("index by hash only through avatarColor(): $offenders", offenders.isEmpty())
        val color = stripComments(File(mainDir, "com/vg/run/ui/theme/Color.kt").readText())
        assertTrue(color.contains("private val AvatarColors"))
    }
}
