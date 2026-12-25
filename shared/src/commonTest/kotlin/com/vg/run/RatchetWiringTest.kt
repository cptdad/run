package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The 2.0 ratchet-activation markers (`dr-legacyfb` and friends) are no longer written
// by 3.0, but a vault from 2.0 can still hold them: they stay in the single purge list
// ([ratchetMetaKeysForContact]) so a delete removes them with the contact. The RAT2
// wiring itself is pinned in Rat2WiringTest.
// ---------------------------------------------------------------------------
class RatchetWiringTest {

    private val CID = "c1"

    /** A 2.0 vault's fallback counter is per-contact `_meta`, so it must die with the contact. */
    @Test
    fun fallbackCounter_isPurgedWithTheContact() {
        val vault = InMemoryVault()
        vault.insertContact(ContactRecord(contactId = CID, sharedSecret = generateSecureRandom(32), trustLevel = 0, alias = "p", aliasLastRotated = 0))
        vault.putMeta(MessageManager.drLegacyFallbackKey(CID), "42")
        assertTrue(MessageManager.drLegacyFallbackKey(CID) in ratchetMetaKeysForContact(CID))
        vault.deleteContact(CID)
        assertEquals(null, vault.getMeta(MessageManager.drLegacyFallbackKey(CID)))
    }
}
