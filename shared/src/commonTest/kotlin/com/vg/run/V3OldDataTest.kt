package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * 3.0 no longer reads 2.0's relay-group records (formats 4 to 7) or invites (format 1): only
 * their format byte is still told apart ([V3OldData]) so the first unlock and the device-move
 * filter delete them. Pure codec, no crypto: the values are built by hand.
 */
class V3OldDataTest {

    private fun value(magic: String, format: Int, tail: Int = 40): String =
        encodeBase64(magic.encodeToByteArray() + byteArrayOf(format.toByte()) + ByteArray(tail) { 7 })

    private fun gid(c: Char) = c.toString().repeat(32)

    @Test
    fun formatBytes_areReadWithoutDecoding_andOnlyBelowEightIsOld() {
        for (f in 4..7) {
            assertEquals(f, V3OldData.stateFormatOf(value("RG2G", f)))
            assertTrue(V3OldData.isOldStateFormat(f), "format $f")
            assertNull(GroupV2Store.decodeState(gid('A'), value("RG2G", f)), "format $f is not read")
        }
        assertEquals(GroupV2Store.STATE_FMT_V8, V3OldData.stateFormatOf(value("RG2G", 8)))
        assertFalse(V3OldData.isOldStateFormat(8))
        assertFalse(V3OldData.isOldStateFormat(9), "a newer format is never treated as old")
        assertNull(V3OldData.stateFormatOf(value("RG2I", 5)), "another magic tells no record format")
        assertNull(V3OldData.stateFormatOf("not base64 !"))
        assertNull(V3OldData.stateFormatOf(encodeBase64("RG2G".encodeToByteArray())), "nothing after the magic")
    }

    @Test
    fun anInviteOfFormatOne_isOld_aFormat8InviteADeclineAndAnUnknownValueAreNot() {
        assertTrue(V3OldData.isOldInviteValue(value("RG2I", 1)))
        assertNull(GroupV2Store.decodeInvite(GroupV2MetaKeys.inviteKey(gid('I'), "c1"), value("RG2I", 1)), "2.0's invite is not read")
        assertFalse(V3OldData.isOldInviteValue(value("RG2I", GroupV2Store.INVITE_FMT)))
        assertFalse(V3OldData.isOldInviteValue(value("RG2D", 1)), "a decline tombstone stays")
        assertFalse(V3OldData.isOldInviteValue("garbage"))
        assertFalse(V3OldData.isOldInviteValue(value("RG2G", 1)))
    }

    @Test
    fun theFirstUnlock_removesEveryOlderRecordFormat_andKeepsFormat8EvenWhenItDoesNotDecode() {
        val v = V3TestVault()
        val old = (4..7).associateWith { gid(('a' + it)) }
        for ((f, g) in old) {
            v.putMeta(GroupV2MetaKeys.stateKey(g), value("RG2G", f))
            v.putMeta(GroupV2MetaKeys.stateKey(g) + "x", "residue")
        }
        val keep = gid('K')
        v.putMeta(GroupV2MetaKeys.stateKey(keep), value("RG2G", 8))
        val out = V3FirstUnlock.run(v)
        assertTrue(out.proven)
        assertEquals(4, out.removedGroups)
        for (g in old.values) assertTrue(v.inner.meta.keys.none { g in it }, "nothing names $g")
        assertEquals(value("RG2G", 8), v.inner.meta[GroupV2MetaKeys.stateKey(keep)], "the format-8 record stays as it was")
    }

    @Test
    fun aMoveBundleFrom20_dropsEveryOlderRecordAndInvite_andKeepsFormat8() {
        val oldG = gid('O'); val keep = gid('K'); val inviter = "c-inviter-0001"
        val meta = mapOf(
            GroupV2MetaKeys.stateKey(oldG) to value("RG2G", 6),
            GroupV2MetaKeys.stateKey(keep) to value("RG2G", 8),
            GroupV2MetaKeys.inviteKey(gid('I'), inviter) to value("RG2I", 1),
            GroupV2MetaKeys.inviteKey(gid('J'), inviter) to value("RG2I", GroupV2Store.INVITE_FMT),
            "other/$oldG" to "names the old group",
        )
        val f = V3FirstUnlock.filterSnapshot(VaultSnapshot(emptyList(), emptyList(), emptyList(), emptyList(), meta))
        assertEquals(1, f.removedGroups)
        val m = f.snapshot.meta
        assertTrue(m.keys.none { oldG in it })
        assertNotNull(m[GroupV2MetaKeys.stateKey(keep)])
        assertNull(m[GroupV2MetaKeys.inviteKey(gid('I'), inviter)], "2.0's parked invite is dropped")
        assertNotNull(m[GroupV2MetaKeys.inviteKey(gid('J'), inviter)], "a format-8 invite is carried")
    }
}
