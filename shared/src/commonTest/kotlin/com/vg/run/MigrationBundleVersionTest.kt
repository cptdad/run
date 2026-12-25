package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The move bundle's format version after 3.0's RAT2 states (ratchet serialization version 4).
 * A 2.0 phone reads ONLY bundle version 1 (the check at d9bb8978: `version != 1` → refuse);
 * LegacyMigrationBundleCodec is that reader, frozen. So:
 *  - 3.0 writes version 2, and the 2.0 reader refuses it cleanly, before anything is imported
 *    (otherwise every RAT2 state would fail to load there and latch the contact lost while the
 *    old phone is already frozen);
 *  - 3.0 still reads version 1, so a 2.0 → 3.0 move keeps working;
 *  - version 1 is never written with a RAT2 state in it.
 */
class MigrationBundleVersionTest {

    private fun rat2StateB64(): String? {
        if (!mlKemUp()) return null
        val bytes = Rat2Fixture.qr().alice.serialize()
        assertEquals(DoubleRatchet.SER_VERSION_RAT2, bytes[0])
        return encodeBase64(bytes)
    }

    private fun withState(b64: String): MigrationBundle {
        val base = migBundle()
        return base.copy(snapshot = base.snapshot.copy(meta = base.snapshot.meta + ("dr/c-rat2/text" to b64)))
    }

    @Test
    fun theExportVersion_isTwo_andTheOldVersionStillReads() {
        assertEquals(2, MigrationBundleCodec.CURRENT_VERSION)
        assertEquals(1, MigrationBundleCodec.LEGACY_VERSION)
    }

    @Test
    fun aThreePointOhBundle_isRefusedCleanly_byTheTwoPointOhReader() {
        val state = rat2StateB64() ?: return
        val bytes = MigrationBundleCodec.encode(withState(state).copy(version = MigrationBundleCodec.CURRENT_VERSION))
        assertTrue(bytes.decodeToString().startsWith("{\"v\":2,"))
        assertEquals("ERR:FormatException:unsupported bundle version 2", migOutcome { LegacyMigrationBundleCodec.decode(bytes) })
        // ...and this build reads its own bundle back, the RAT2 state intact.
        val back = MigrationBundleCodec.decode(bytes)
        assertEquals(2, back.version)
        assertEquals(state, back.snapshot.meta["dr/c-rat2/text"])
    }

    @Test
    fun aTwoPointOhBundle_stillImports() {
        val old = migBundle()   // version 1, older ratchet states only
        val bytes = LegacyMigrationBundleCodec.encode(old)
        assertTrue(bytes.decodeToString().startsWith("{\"v\":1,"))
        val read = MigrationBundleCodec.decode(bytes)
        assertEquals(1, read.version)
        assertEquals(renderMigBundle(migExpectedAfterDecode(old)), renderMigBundle(read))
    }

    @Test
    fun versionOne_isNeverWritten_withARat2StateInIt() {
        val state = rat2StateB64() ?: return
        val e = assertFailsWith<MigrationBundleCodec.FormatException> { MigrationBundleCodec.encode(withState(state)) }
        assertEquals("a RAT2 ratchet state needs bundle version 2", e.message)
        // A RAT1 state (or anything not a version-4 blob) still goes out as version 1 where asked.
        assertTrue(MigrationBundleCodec.encode(withState(encodeBase64(byteArrayOf(3, 0, 0)))).isNotEmpty())
    }
}
