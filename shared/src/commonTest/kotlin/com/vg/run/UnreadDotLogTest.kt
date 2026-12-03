package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

class UnreadDotLogTest {
    // Ids shaped like the real ones (24 base64url characters): none of them may reach a line.
    private val a = "AbCdEfGhIjKlMnOpQrStUvWx"
    private val b = "zYxWvUtSrQpOnMlKjIhGfEdC"
    private val c = "0123456789abcdefABCDEF-_"

    @Test
    fun aDotThatComesOn_isOneLineWithCountsOnly() {
        val l = UnreadDotLog.line(group = true, litBefore = emptySet(), litAfter = setOf(a), why = UnreadDotLog.PEEK, evenIfSame = false)
        assertEquals("dots: lit 1 group(s), cleared 0 group(s), now 1 group(s) (peek)", l)
    }

    @Test
    fun aDotThatGoes_andOneThatComes_areCountedApart() {
        val l = UnreadDotLog.line(group = false, litBefore = setOf(a, b), litAfter = setOf(b, c), why = UnreadDotLog.SWEEP, evenIfSame = false)
        assertEquals("dots: lit 1 contact(s), cleared 1 contact(s), now 2 contact(s) (sweep)", l)
    }

    @Test
    fun theSameRowsLit_isNoLine_unlessAskedFor() {
        assertNull(UnreadDotLog.line(true, setOf(a), setOf(a), UnreadDotLog.SWEEP, evenIfSame = false))
        assertEquals(
            "dots: lit 0 group(s), cleared 0 group(s), now 1 group(s) (prime done)",
            UnreadDotLog.line(true, setOf(a), setOf(a), UnreadDotLog.PRIME_DONE, evenIfSame = true),
        )
        assertEquals(
            "dots: lit 0 contact(s), cleared 0 contact(s), now 0 contact(s) (prime done)",
            UnreadDotLog.line(false, emptySet(), emptySet(), UnreadDotLog.PRIME_DONE, evenIfSame = true),
        )
    }

    @Test
    fun onlyRowsWithACountAboveZero_haveADot() {
        assertEquals(setOf(a), UnreadDotLog.lit(mapOf(a to 2, b to 0, c to -1)))
    }

    /** What the relay is sent: the wording survives the redactor, zero stays exact, counts are bucketed. */
    @Test
    fun theUploadedLine_keepsItsWords_andBucketsItsCounts() {
        val writers = listOf(
            UnreadDotLog.PRIME_DONE, UnreadDotLog.PEEK, UnreadDotLog.SWEEP,
            UnreadDotLog.OPENED, UnreadDotLog.SHOWN_ELSEWHERE, UnreadDotLog.MOVE,
        )
        for (why in writers) {
            val group = UnreadDotLog.line(true, setOf(a), setOf(b, c), why, evenIfSame = false)!!
            assertEquals(
                "dots: lit 1-5 group(s), cleared 1-5 group(s), now 1-5 group(s) ($why)",
                DebugLogRedactor.redactMessage(group), why,
            )
            val contact = UnreadDotLog.line(false, emptySet(), emptySet(), why, evenIfSame = true)!!
            assertEquals(
                "dots: lit 0 contact(s), cleared 0 contact(s), now 0 contact(s) ($why)",
                DebugLogRedactor.redactMessage(contact), why,
            )
        }
        val many = (1..25).map { "row$it" }.toSet()
        assertEquals(
            "dots: lit 20+ contact(s), cleared 0 contact(s), now 20+ contact(s) (sweep)",
            DebugLogRedactor.redactMessage(UnreadDotLog.line(false, emptySet(), many, UnreadDotLog.SWEEP, false)!!),
        )
    }

    /** Review of 8e2cd67: "1-5 group" against "1-5 groups" told one row from several. */
    @Test
    fun oneRowAndFiveRows_areTheSameUploadedText() {
        fun uploaded(n: Int): String {
            val rows = (1..n).map { "row$it" }.toSet()
            return DebugLogRedactor.redactMessage(UnreadDotLog.line(true, emptySet(), rows, UnreadDotLog.SWEEP, false)!!)
        }
        assertEquals(uploaded(1), uploaded(2))
        assertEquals(uploaded(1), uploaded(5))
        assertEquals("dots: lit 1-5 group(s), cleared 0 group(s), now 1-5 group(s) (sweep)", uploaded(1))
    }

    @Test
    fun noIdReachesTheLine() {
        val l = UnreadDotLog.line(true, setOf(a, b), setOf(c), UnreadDotLog.OPENED, evenIfSame = false)!!
        for (id in listOf(a, b, c)) assertFalse(l.contains(id) || l.contains(id.take(6)), l)
    }
}
