package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** K-06: the app's own byte copies of message text are zeroed after their one use, also on errors. */
class PlaintextBuffersTest {
    private val text = "synthetic text åäö 🪨"

    private fun zeroed(b: ByteArray) = b.isNotEmpty() && b.all { it == 0.toByte() }

    @Test
    fun paddedBytes_areReadableInside_andZeroAfter() {
        var seen: ByteArray? = null
        val back = withPaddedText(text) { seen = it; unpadMessage(it).decodeToString() }
        assertEquals(text, back)
        assertTrue(zeroed(seen!!))
    }

    @Test
    fun paddedBytes_areZeroAfterAThrow() {
        var seen: ByteArray? = null
        assertFailsWith<IllegalStateException> { withPaddedText<Unit>(text) { seen = it; error("seal failed") } }
        assertTrue(zeroed(seen!!))
    }

    @Test
    fun openedBytes_areZeroed_onSuccessAndOnBadPadding() {
        val good = padMessage(text.encodeToByteArray())
        assertEquals(text, openPaddedText(good))
        assertTrue(zeroed(good))

        // A length prefix past the end: the text behind it must go as well.
        val bad = padMessage(text.encodeToByteArray()).also { it[0] = 0x7F }
        assertNull(openPaddedText(bad))
        assertTrue(zeroed(bad))
    }

    @Test
    fun aBatch_isReadInOrder_andZeroedToTheEndWhenOneThrows() {
        val buffers = listOf("a", null, "b", "c").map { it?.let { t -> padMessage(t.encodeToByteArray()) } }
        val seen = mutableListOf<Pair<Int, String?>>()
        assertFailsWith<IllegalStateException> {
            forEachOpenedText(buffers) { i, t -> seen.add(i to t); if (t == "b") error("routing failed") }
        }
        assertEquals(listOf<Pair<Int, String?>>(0 to "a", 2 to "b"), seen)
        assertTrue(buffers.filterNotNull().all { zeroed(it) }, "the one never reached as well")
    }

    @Test
    fun sizeIsTheUtf8Size() = assertEquals(text.encodeToByteArray().size, utf8SizeOf(text))
}
