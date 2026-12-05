package com.vg.run

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Android wiring of the relay notice (the startup info window). Source-level, same idiom as
 * [GroupInboxAndroidWiringTest]: the fetch and the dialog need a live transport / composition.
 */
class RelayNoticeWiringTest {

    private val viewModel: String by lazy { SourcePins.stripped(SourcePins.RUN_VIEW_MODEL) }
    private val screen: String by lazy { SourcePins.stripped(SourcePins.CONTACT_LIST_SCREEN) }

    @Test
    fun theFetchIsSessionGatedAndRunsOnce() {
        assertTrue(viewModel.contains("if (effective && handshook) fetchRelayNoticeOnce()"))
        val body = viewModel.substringAfter("private fun fetchRelayNoticeOnce()").substringBefore("\n    }\n")
        assertTrue("fetch runs once per session", body.contains("if (relayNoticeEvaluated) return"))
        assertTrue("fetch runs off the main thread", body.contains("Dispatchers.IO"))
        assertTrue(
            "a result that returns after a lock is dropped",
            body.contains("if (notice != null && sessionStillCurrent(epoch)) _relayNotice.value = notice"),
        )
    }

    @Test
    fun lockClearsTheNoticeWithoutMarkingItShown() {
        val clear = viewModel.substringAfter("private fun clearInMemoryIdentifierMaps()").substringBefore("\n    }\n")
        assertTrue(clear.contains("_relayNotice.value = null"))
        assertFalse("clearing at lock must not mark the notice shown", clear.contains("markShown"))
        val dismiss = viewModel.substringAfter("fun dismissRelayNotice()").substringBefore("\n    }\n")
        assertTrue(dismiss.indexOf("_relayNotice.value = null") < dismiss.indexOf("RelayNotice.markShown"))
        assertTrue(dismiss.contains("Dispatchers.IO"))
    }

    @Test
    fun theDialogIsPlainTextAndOnlyTheButtonClosesIt() {
        val block = screen.substringAfter("val noticeToShow = relayNotice").substringBefore("UpdateRequiredDialog(")
        assertTrue(block.contains("onDismissRequest = null"))
        assertTrue(block.contains("text = noticeToShow.text"))
        assertTrue("the signed title, else the app's own", block.contains("title = noticeToShow.title ?: stringResource(R.string.relay_notice_title)"))
        assertFalse("no markup, no links", block.contains("AnnotatedString") || block.contains("ClickableText") || block.contains("autoLink"))
        assertTrue(block.contains("!updateRequired"))
        for (tag in listOf("relay_notice_dialog", "relay_notice_text", "relay_notice_ok")) assertTrue(tag, block.contains("\"$tag\""))
    }
}
