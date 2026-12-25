package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A 2.0 move bundle's older (pre-v3) contacts are dropped before the import writes anything
 * (build spec 5.1). Their OWN inboxes get their relay delete queued inside the import
 * transaction ([RelayPurgeQueue]), as the first unlock's [deleteContactAndPurgeRelay] does
 * for an older contact already in the vault; the peer's inboxes are only dropped.
 */
class V3MoveOlderContactPurgeTest {

    private fun cap(seed: Int): String = encodeBase64Url(ByteArray(32) { (it * 5 + seed).toByte() })

    private val older = "older-contact-0001"
    private val ownText = "T".repeat(32)
    private val ownCtl = "U".repeat(32)
    private val ownGrp = "V".repeat(32)
    private val peerText = "W".repeat(32)
    private val superseded = "X".repeat(32)

    private fun bundle(): VaultSnapshot = VaultSnapshot(
        contacts = listOf(ContactRecord(older, ByteArray(32) { 3 }, 0, "Old", 1L)),
        inboxes = listOf(
            InboxIdRecord(ownText, older, 1L, 2L, "inbound", cap(1)),
            InboxIdRecord(superseded, older, 0L, 2L, "inbound", cap(5)),
            InboxIdRecord(ownCtl, older, 1L, 2L, MessageManager.DIR_INBOUND_CTL, cap(2)),
            InboxIdRecord(ownGrp, older, 1L, 2L, MessageManager.DIR_INBOUND_GRP, cap(3)),
            InboxIdRecord(peerText, older, 1L, 2L, "outbound", cap(4)),
            InboxIdRecord("Y".repeat(32), older, 1L, 2L, MessageManager.DIR_INBOUND_CTL, "not a capability"),
        ),
        groups = emptyList(),
        members = emptyList(),
        meta = emptyMap(),
    )

    private fun queued(v: V3TestVault): Map<String, String> =
        v.inner.meta.filterKeys { it.startsWith(RelayPurgeQueue.PREFIX) }
            .map { (k, value) -> k.removePrefix(RelayPurgeQueue.PREFIX) to value.substringAfter('|') }.toMap()

    private val own = mapOf(ownText to cap(1), superseded to cap(5), ownCtl to cap(2), ownGrp to cap(3))

    @Test
    fun theFilter_listsEveryOwnInboxOfADroppedOlderContact_andNoneOfThePeers() {
        val f = V3FirstUnlock.filterSnapshot(bundle())
        assertEquals(1, f.removedContacts)
        assertTrue(f.snapshot.contacts.isEmpty() && f.snapshot.inboxes.isEmpty())
        assertEquals(own, f.groupInboxPurges.toMap())
    }

    @Test
    fun theImport_queuesThemInsideItsTransaction_andTheSweepDeletesThemOnce() {
        val fresh = V3TestVault()
        var depth = 0
        val inTx = mutableListOf<Boolean>()
        val db = object : VaultDatabase by fresh {
            override fun withTransaction(block: () -> Unit) { depth++; try { fresh.withTransaction(block) } finally { depth-- } }
            override fun putMeta(key: String, value: String) {
                if (key.startsWith(RelayPurgeQueue.PREFIX)) inTx.add(depth > 0)
                fresh.putMeta(key, value)
            }
        }
        VaultSnapshotIo.import(db, bundle(), MoveConstants.COUNTER_JUMP, "bundle-older", firstUnlockWork = true)
        assertNull(fresh.inner.contacts[older])
        assertEquals(own, queued(fresh))
        assertTrue(inTx.isNotEmpty() && inTx.all { it }, "written inside the import transaction")
        val relay = RecordingRelayHttp().apply { repeat(own.size) { script(HttpResult(204, "", true)) } }
        val mm = MessageManager(fresh, "http://relay.test", relay)
        var settled = 0
        repeat(own.size) { settled += mm.runQueuedRelayPurges() }
        assertEquals(own.size, settled)
        val deleted = relay.calls.filter { it.method == "DELETE" }.map { it.url.substringAfter("/inbox/").substringBefore('/').substringBefore('?') }
        assertEquals(own.keys, deleted.toSet())
        assertTrue(peerText !in deleted, "the peer's inbox is never ours to delete")
        assertTrue(queued(fresh).isEmpty())
    }

    @Test
    fun aThreePointOhBundle_isNotFiltered_andQueuesNothingForItsContacts() {
        val fresh = V3TestVault()
        VaultSnapshotIo.import(fresh, bundle().copy(inboxes = bundle().inboxes.filter { it.direction != MessageManager.DIR_INBOUND_GRP }), MoveConstants.COUNTER_JUMP, "bundle-30")
        assertTrue(queued(fresh).isEmpty())
    }
}
