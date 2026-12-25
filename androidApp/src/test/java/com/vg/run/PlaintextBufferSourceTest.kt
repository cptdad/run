package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * K-06: the app's own byte copies of message text are zeroed after their one use. The helpers are
 * proven in PlaintextBuffersTest; this pins that the message paths go through them, and the wipes
 * on error paths whose arrays no test can reach. SOURCE-LEVEL; comments are stripped first.
 */
class PlaintextBufferSourceTest {
    private val dir = "shared/src/commonMain/kotlin/com/vg/run"
    private fun src(name: String) = SourcePins.stripped("$dir/$name.kt")

    @Test
    fun theMessagePathsPadAndUnpadOnlyThroughTheHelpers() {
        val mm = src("MessageManager")
        assertFalse("padMessage outside withPaddedText", mm.contains("padMessage("))
        assertFalse("unpadMessage outside openPaddedText", mm.contains("unpadMessage("))
        // 3.0: the static send is the channel-lost notice; the RAT2 send pads in Rat2Padding and
        // zeroes the payload itself (pinned below).
        assertEquals("the static send", 1, mm.split("withPaddedText(").size - 1)
        assertTrue("the RAT2 send zeroes its padded payload",
            functionBody(src("RatchetManager"), "fun tryEncryptRat2(").contains("payload?.secureWipe()"))
        assertFalse("the size probe holds the text too", mm.contains("sizeProbeEnvelope.encodeToByteArray()"))
    }

    @Test
    fun aRatchetDrainThatCannotBeSaved_zeroesWhatItOpened() {
        val batch = functionBody(src("RatchetManager"), "private fun decryptBatchLocked(")
        val failure = batch.substringAfter("} catch (e: Throwable) {", "").substringBefore("} finally {")
        assertTrue(failure.contains("results.forEach { it?.secureWipe() }"))
        assertTrue("and still fails", failure.contains("throw e"))
    }

    @Test
    fun relayGroups_zeroTheTextOnDropAndOnError() {
        assertTrue("a dropped message",
            src("GroupV2Crypto").contains("if (opened !is GroupV2OpenResult.Message) p?.payload?.secureWipe()"))
        assertTrue("text that is not valid UTF-8",
            Regex("""b\.secureWipe\(\)\s+return null""").containsMatchIn(functionBody(src("GroupV2Wire"), "fun utf8Exact(")))
        assertTrue("an item that could not be shown",
            Regex("""toItem\(ctx, copy, res, [^\n]+\n\s+\} finally \{\s+res\.payload\.secureWipe\(\)""").containsMatchIn(src("GroupV2Manager")))
    }
}
