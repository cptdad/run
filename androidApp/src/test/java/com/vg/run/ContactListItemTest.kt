package com.vg.run

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.Proxy

/**
 * 4D-1: locks down the secret-free projection ContactListScreen must use
 * instead of retaining a bare ContactRecord (which carries the raw 32-byte
 * sharedSecret) in Compose state.
 */
class ContactListItemTest {

    private fun sampleRecord(
        contactId: String = "contact-1",
        secret: ByteArray = byteArrayOf(1, 2, 3, 4, 5),
        vouchedByContactId: String? = "introducer-1",
    ) = ContactRecord(
        contactId = contactId,
        sharedSecret = secret,
        trustLevel = 3,
        alias = "Rune Fox",
        aliasLastRotated = 1_000L,
        mnemonic = "met at the meetup",
        outboundCounter = 7,
        inboundCounter = 9,
        inboundEpoch = "epoch-1",
        outboundCtlCounter = 2,
        inboundCtlCounter = 4,
        vouchedByContactId = vouchedByContactId,
        vouchedAt = 500L,
    )

    @Test
    fun toListItem_copiesOnlyTheNonSecretFields() {
        val record = sampleRecord()

        val item = record.toListItem()

        assertEquals(record.contactId, item.contactId)
        assertEquals(record.alias, item.alias)
        assertEquals(record.mnemonic, item.mnemonic)
        assertEquals(record.vouchedByContactId, item.vouchedByContactId)
    }

    @Test
    fun toListItem_preservesNullVouchedBy() {
        val record = sampleRecord(vouchedByContactId = null)

        val item = record.toListItem()

        assertNull(item.vouchedByContactId)
    }

    @Test
    fun sourceRecordSecretIsZeroedAfterProjection() {
        // Mirrors loadContactListSnapshot (ContactListEdits.kt):
        // project first, then wipe every source record's secret.
        val secret = byteArrayOf(9, 8, 7, 6, 5, 4, 3, 2, 1)
        val record = sampleRecord(secret = secret)

        val item = record.toListItem()
        record.sharedSecret.secureWipe()

        // The projection never referenced the secret in the first place...
        assertEquals("Rune Fox", item.alias)
        // ...and the ORIGINAL ByteArray backing the record is now all zeros —
        // proving the wipe actually reached the live buffer, not a copy.
        assertArrayEquals(ByteArray(secret.size), secret)
        assertArrayEquals(ByteArray(secret.size), record.sharedSecret)
    }

    @Test
    fun projectingAListWipesEverySourceSecretExactlyOnceEach() {
        val secrets = List(3) { i -> ByteArray(4) { (i + 1).toByte() } }
        val records = secrets.mapIndexed { i, s -> sampleRecord(contactId = "c$i", secret = s) }

        // Same shape as loadContactListSnapshot's projection.
        val projected = records.map { it.toListItem() }
        records.forEach { it.sharedSecret.secureWipe() }

        assertEquals(listOf("c0", "c1", "c2"), projected.map { it.contactId })
        records.forEach { r -> assertArrayEquals(ByteArray(4), r.sharedSecret) }
    }

    /**
     * A VaultDatabase answering only what the contact-list load reads (the interface
     * is large and androidApp's tests cannot see the commonTest InMemoryVault). Any
     * other call returns null / false / an empty list, i.e. "no inbox rows".
     */
    private fun fakeVault(records: () -> List<ContactRecord>, meta: MutableMap<String, String>): VaultDatabase =
        Proxy.newProxyInstance(VaultDatabase::class.java.classLoader, arrayOf(VaultDatabase::class.java)) { _, m, args ->
            when (m.name) {
                "getAllContacts" -> records()
                "getContact" -> records().firstOrNull { it.contactId == args?.get(0) }
                "getAllGroups" -> emptyList<GroupRecord>()
                "getMeta" -> meta[args?.get(0) as String]
                "putMeta" -> { meta[args?.get(0) as String] = args[1] as String; Unit }
                "deleteMeta" -> { meta.remove(args?.get(0) as String); Unit }
                "metaKeys", "metaKeysOrNull" -> meta.keys.toList()
                "insertContact" -> 1L
                "withTransaction" -> { @Suppress("UNCHECKED_CAST") (args?.get(0) as () -> Unit)(); Unit }
                else -> when (m.returnType) {
                    java.lang.Boolean.TYPE -> false
                    java.lang.Long.TYPE -> 0L
                    java.lang.Integer.TYPE -> 0
                    java.util.List::class.java -> emptyList<Any>()
                    else -> null
                }
            }
        } as VaultDatabase

    @Test
    fun loadContactListSnapshot_carriesTheRemovedCount_andWipesTheSecrets() {
        val secrets = List(2) { ByteArray(32) { 7 } }
        val records = listOf(
            sampleRecord(contactId = "new-1", secret = secrets[0]).copy(ratchetBootstrapV3 = true),
            sampleRecord(contactId = "new-2", secret = secrets[1]).copy(ratchetBootstrapV3 = true),
        )
        val meta = mutableMapOf(V3FirstUnlock.REMOVED_CONTACTS_KEY to "3")
        val snap = loadContactListSnapshot(fakeVault({ records }, meta))
        assertEquals(listOf("new-1", "new-2"), snap.contacts.map { it.contactId })
        assertEquals(3, snap.olderRemovedCount)
        secrets.forEach { assertArrayEquals("every source secret is wiped", ByteArray(32), it) }
    }

    /** The row flag the older-contact removal reads survives a new name. */
    @Test
    fun rollContactAlias_keepsTheRowFlag() {
        var row = sampleRecord().copy(ratchetBootstrapV3 = true)
        val vault = Proxy.newProxyInstance(VaultDatabase::class.java.classLoader, arrayOf(VaultDatabase::class.java)) { _, m, args ->
            when (m.name) {
                "getContact" -> row.copy(sharedSecret = row.sharedSecret.copyOf())
                "insertContact" -> { row = args?.get(0) as ContactRecord; 1L }
                "withTransaction" -> { @Suppress("UNCHECKED_CAST") (args?.get(0) as () -> Unit)(); Unit }
                else -> when (m.returnType) {
                    java.lang.Boolean.TYPE -> false
                    java.lang.Long.TYPE -> 0L
                    java.lang.Integer.TYPE -> 0
                    java.util.List::class.java -> emptyList<Any>()
                    else -> null
                }
            }
        } as VaultDatabase
        val before = row.toListItem()
        val after = rollContactAlias(vault, before)
        assertTrue("the name really changed", after.alias != before.alias)
        assertTrue("the row keeps its one-time key exchange flag", row.ratchetBootstrapV3)
    }
}
