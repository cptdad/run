package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * 3.0 removes every older (pre-v3) contact ([V3FirstUnlock.removeOlderContacts]): only once
 * the first unlock has positively started (its marker is READ), through the manual delete,
 * nothing removed on doubt. Ported from OlderPairingSunsetTest (the deadline went with the
 * 2.0 notice) and ContactPairingKindTest (the row flag the decision reads).
 */
class V3FirstUnlockOlderContactsTest {

    private fun older(id: String) = ContactRecord(id, ByteArray(32) { 3 }, 1, "o-$id", 0L)
    private fun current(id: String) = older(id).copy(alias = "c-$id", ratchetBootstrapV3 = true)

    /** A vault the first unlock has started on, holding [c]. */
    private fun vaultWith(vararg c: ContactRecord): InMemoryVault = InMemoryVault().also { v ->
        c.forEach { v.insertContact(it) }
        v.putMeta(V3FirstUnlock.MARKER_KEY, V3FirstUnlock.MARKER_STARTED)
    }

    private fun remove(v: VaultDatabase, hook: ((String) -> Unit)? = null) =
        V3FirstUnlock.removeOlderContacts(v, null, null, hook)

    /** A decorator whose reads can fail (a throw = Android shape) or answer null (iOS shape). */
    private class FlakyVault(val inner: InMemoryVault) : VaultDatabase by inner {
        var metaReadThrows: Set<String> = emptySet()
        var metaReadNull: Set<String> = emptySet()
        var listFails = false
        var contactReadThrows: Set<String> = emptySet()
        var contactReadAnswers: Map<String, ContactRecord?> = emptyMap()
        override fun getMeta(key: String): String? {
            if (key in metaReadThrows) throw IllegalStateException("read failed")
            if (key in metaReadNull) return null
            return inner.getMeta(key)
        }
        override fun getAllContactsOrNull(): List<ContactRecord>? = if (listFails) null else inner.getAllContactsOrNull()
        override fun getContact(contactId: String): ContactRecord? {
            if (contactId in contactReadThrows) throw IllegalStateException("read failed")
            if (contactId in contactReadAnswers) return contactReadAnswers[contactId]
            return inner.getContact(contactId)
        }
    }

    @Test
    fun removesEveryOlderContact_onlyThem_throughTheFullDelete_andCountsThem() {
        val v = vaultWith(older("aaaaaaaa"), older("bbbbbbbb"), current("cccccccc"))
        v.insertInboxId(InboxIdRecord("A".repeat(32), "aaaaaaaa", 1L, Long.MAX_VALUE, "inbound", "C".repeat(43)))
        v.putMeta(MessageManager.drOnKey("aaaaaaaa"), "1")
        val hooked = mutableListOf<String>()
        assertEquals(2, remove(v) { hooked += it })
        assertNull(v.getContact("aaaaaaaa")); assertNull(v.getContact("bbbbbbbb"))
        assertNotNull(v.getContact("cccccccc"), "a v3 contact is never touched")
        assertEquals(setOf("aaaaaaaa", "bbbbbbbb"), hooked.toSet(), "the local-delete hook fires per contact")
        assertTrue(v.inboxes.none { it.contactId == "aaaaaaaa" })
        assertNull(v.getMeta(MessageManager.drOnKey("aaaaaaaa")))
        assertEquals(2, V3FirstUnlock.removedContactsPending(v))
        assertEquals(0, remove(v), "a second run removes and counts nothing")
        assertEquals(2, V3FirstUnlock.removedContactsPending(v))
    }

    /** Brick-safety: without POSITIVE evidence that 3.0 has started on this vault, nothing goes. */
    @Test
    fun withoutTheFirstUnlockMarker_orWhenItCannotBeRead_nothingIsRemoved() {
        val none = InMemoryVault().also { it.insertContact(older("aaaaaaaa")) }
        assertEquals(0, remove(none))
        assertNotNull(none.getContact("aaaaaaaa"))

        val inner = vaultWith(older("aaaaaaaa"))
        val nullRead = FlakyVault(inner).also { it.metaReadNull = setOf(V3FirstUnlock.MARKER_KEY) }
        assertEquals(0, remove(nullRead), "a null read (iOS failed read) is not evidence")
        val thrown = FlakyVault(inner).also { it.metaReadThrows = setOf(V3FirstUnlock.MARKER_KEY) }
        assertEquals(0, remove(thrown), "a failed read is not evidence")
        assertNotNull(inner.getContact("aaaaaaaa"))
        assertEquals(0, V3FirstUnlock.removedContactsPending(inner))
    }

    @Test
    fun anUnreadableContactList_removesNothing_andWritesNothing() {
        val inner = vaultWith(older("aaaaaaaa"))
        val v = FlakyVault(inner).also { it.listFails = true }
        val before = inner.meta.toMap()
        assertEquals(0, remove(v))
        assertEquals(before, inner.meta)
        assertNotNull(inner.getContact("aaaaaaaa"))
    }

    @Test
    fun aContactWhoseReReadFailsOrNowReadsV3_isSkipped_theOthersGo_andTheNextRunFinishes() {
        val inner = vaultWith(older("aaaaaaaa"), older("bbbbbbbb"), older("cccccccc"), older("dddddddd"))
        val v = FlakyVault(inner)
        v.contactReadThrows = setOf("aaaaaaaa")
        v.contactReadAnswers = mapOf("bbbbbbbb" to null, "dddddddd" to current("dddddddd"))
        assertEquals(1, remove(v))
        assertNotNull(inner.getContact("aaaaaaaa")); assertNotNull(inner.getContact("bbbbbbbb"))
        assertNotNull(inner.getContact("dddddddd"), "a record that now reads v3 is never deleted")
        assertNull(inner.getContact("cccccccc"))
        v.contactReadThrows = emptySet(); v.contactReadAnswers = emptyMap()
        assertEquals(3, remove(v))
        assertEquals(4, V3FirstUnlock.removedContactsPending(v))
    }

    @Test
    fun aRunStartedWhileOneRuns_returnsZero() {
        val v = vaultWith(older("aaaaaaaa"), older("bbbbbbbb"))
        var inner = -1
        val n = remove(v) { if (inner < 0) inner = remove(v) }
        assertEquals(2, n)
        assertEquals(0, inner, "the second run does nothing while the first runs")
        assertEquals(2, V3FirstUnlock.removedContactsPending(v), "counted once")
    }

    @Test
    fun acknowledge_clearsTheCount_andAGarbageOrUnreadableCountReadsZero() {
        val v = vaultWith(older("aaaaaaaa"))
        remove(v)
        assertEquals(1, V3FirstUnlock.removedContactsPending(v))
        V3FirstUnlock.acknowledgeRemovedContacts(v)
        assertEquals(0, V3FirstUnlock.removedContactsPending(v))
        assertNull(v.getMeta(V3FirstUnlock.REMOVED_CONTACTS_KEY))
        v.putMeta(V3FirstUnlock.REMOVED_CONTACTS_KEY, "x1")
        assertEquals(0, V3FirstUnlock.removedContactsPending(v))
        val f = FlakyVault(v).also { it.metaReadThrows = setOf(V3FirstUnlock.REMOVED_CONTACTS_KEY) }
        assertEquals(0, V3FirstUnlock.removedContactsPending(f))
    }

    /** The count and the 2.0 leftovers: vault singletons, never purged per contact, never moved, gone with a wipe. */
    @Test
    fun theKeys_areVaultSingletons_neverMoved_andDieWithTheWipe() {
        for (k in V3FirstUnlock.LEFTOVER_KEYS + V3FirstUnlock.REMOVED_CONTACTS_KEY) {
            for (id in listOf("c1", "", "older", "v1", "sunset")) {
                assertFalse(isGroupMetaResidueForContact(k, id), "$k / $id")
                assertFalse(isGroupV2ResidueForContact(k, id), "$k / $id")
                assertFalse(k in ratchetMetaKeysForContact(id), "$k / $id")
            }
            assertFalse(MoveMetaPolicy.isAllowedKey(k), "$k never travels in a move")
        }
        assertEquals("older_pairing_removed_v1", V3FirstUnlock.REMOVED_CONTACTS_KEY, "the 2.0 key: a pending count survives the update")
        val v = vaultWith(older("aaaaaaaa"))
        v.putMeta(V3FirstUnlock.REMOVED_CONTACTS_KEY, "2")
        assertTrue(deleteContactAndPurgeRelay(v, null, "aaaaaaaa"))
        assertEquals("2", v.getMeta(V3FirstUnlock.REMOVED_CONTACTS_KEY), "a manual delete keeps the count")
        v.wipeAllTables()
        assertNull(v.getMeta(V3FirstUnlock.REMOVED_CONTACTS_KEY))
    }

    /** Ported from ContactPairingKindTest: the row flag the removal reads survives every rewrite of the row and a move. */
    @Test
    fun aV3Contact_staysV3ThroughEditsAndAMove_soItIsNeverRemoved() {
        if (!(aeadUp() && x25519Up())) return
        val p = V3Messaging.pair()
        val v = p.a.vault
        val cid = V3Messaging.CID
        fun isOlder(db: VaultDatabase) = V3FirstUnlock.isOlderContact(db.getContact(cid)!!)
        assertFalse(isOlder(v))
        ContactEdits.updateMnemonic(v, cid, "met at the market")
        ContactEdits.rollAlias(v, cid)
        assertFalse(isOlder(v), "edits keep the flag")
        val snapshot = VaultSnapshotIo.export(v)
        val bundle = MigrationBundle(
            version = MigrationBundleCodec.CURRENT_VERSION,
            schema = MigrationBundleCodec.exportSchemaFor(snapshot), from = MigrationBundle.FROM_ANDROID,
            createdMs = 1L, bundleId = MoveHandleCodec.newBundleId(), snapshot = snapshot,
        )
        val decoded = MigrationBundleCodec.decodeFromString(MigrationBundleCodec.encodeToString(bundle))
        val to = V3TestVault()
        VaultSnapshotIo.import(to, decoded.snapshot, MoveConstants.COUNTER_JUMP, decoded.bundleId)
        assertFalse(isOlder(to), "a phone move keeps the flag")
        assertEquals(0, V3FirstUnlock.removeOlderContacts(to, null, null))
        assertNotNull(to.getContact(cid))
    }
}
