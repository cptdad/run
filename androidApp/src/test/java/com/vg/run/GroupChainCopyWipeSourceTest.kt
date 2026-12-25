package com.vg.run

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * A drain and the unread look work on a COPY of the group's key chains and move the live state
 * only at a commit. The copy is made through the wire form, and that wire form holds every chain
 * key and every skipped message key: left to the garbage collector it stays readable in process
 * memory after the copy itself has been wiped. `GroupV2ChainState.deepCopy` wipes it on every
 * path; this pins that no caller makes the copy by hand again.
 *
 * Comments are stripped first so prose cannot satisfy a check. The behaviour of the copy is
 * unit-tested in GroupV2ChainsTest.
 */
class GroupChainCopyWipeSourceTest {

    private val common = "shared/src/commonMain/kotlin/com/vg/run/"

    private fun flat(rel: String): String = SourcePins.stripped(rel).replace(Regex("\\s+"), " ")
    private fun count(text: String, piece: String): Int = text.split(piece).size - 1

    @Test
    fun theCopyIsMadeInOnePlace_andItsWireFormIsWiped() {
        val chains = flat(common + "GroupV2Chains.kt")
        assertTrue(
            "deepCopy must wipe the wire form in a finally",
            chains.contains("fun deepCopy(): GroupV2ChainState? { val wire = serialize() return try { deserialize(wire) } finally { wire.secureWipe() } }"),
        )
    }

    @Test
    fun noCallerCopiesTheChainsByHand() {
        val manager = flat(common + "GroupV2Manager.kt")
        assertFalse(
            "a hand-made copy leaves the wire form unwiped",
            manager.contains("deserialize(ctx.chains.serialize())"),
        )
        assertEquals("the drain and the unread look each take one copy", 2, count(manager, "ctx.chains.deepCopy()"))
    }
}
