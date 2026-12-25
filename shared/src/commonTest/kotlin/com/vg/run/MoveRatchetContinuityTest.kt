package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// MOVE → MESSAGE CONTINUITY, end to end (docs/device-move.md D1/D3).
//
// WHY THIS FILE EXISTS. `cross:move-i2i` (old=iPhone, fresh=iPhone, peer=Pixel,
// 2026-09-11) failed at "peer: only 2/3 received 1:1 bubbles": the relay log
// proves the MIGRATED phone's first 1:1 message was POSTed and that the Android
// peer DRAINED it (blobsReturned=1), yet no bubble ever rendered. The sibling
// suites — which run the IDENTICAL protocol sequence, byte sizes included —
// passed the same night, so nothing above the transport distinguishes them
// except the receiving platform. Until now nothing pinned the property itself:
// MoveManagerTest covers the export/import mechanics and RatchetWiringTest
// covers the ratchet over the relay, but NO test ever put a MIGRATED sender back
// on the wire and required the untouched peer to accept its next message.
//
// These tests do exactly that, through the REAL pieces:
//   VaultSnapshotIo.export → MigrationBundleCodec.encode/decode →
//   VaultSnapshotIo.import(+MoveConstants.COUNTER_JUMP) → MessageManager.send →
//   peer MessageManager.pollMessages.
// They run on every target, so they also exercise each platform's crypto
// `actual`s (Tink X25519 / AES-GCM on the JVM-Android side) against the exact
// state transition the failing run performed — a migrated ratchet whose next
// DH step is computed from a private key that has round-tripped the vault.
//
// The pair is a 3.0 contact (support/Rat2Births): the RAT2 state, ML-KEM keys and all,
// must travel byte-for-byte and keep working in both directions.
// ---------------------------------------------------------------------------

/** Exposes [getAllInboxIds] (the interface default throws) so export works. */
private class MoveContinuityVault(val inner: InMemoryVault = InMemoryVault()) : VaultDatabase by inner {
    override fun getAllInboxIds(): List<InboxIdRecord> = inner.inboxes.toList()
}

/** Storing relay double: POST appends, GET drains, base64 into `{"blobs":[…]}`. */
private class MoveContinuityRelay : InboxQueueRelay()

class MoveRatchetContinuityTest {

    private val idPeer = "P".repeat(32)   // peer inbound / old outbound
    private val idOld  = "W".repeat(32)   // old inbound  / peer outbound ("W" > "P" ⇒ old = Alice)
    private val capR = "C".repeat(43)
    private val capW = "D".repeat(43)
    private val cid = "c1"

    private fun provision(vault: VaultDatabase, secret: ByteArray, inId: String, outId: String) {
        vault.insertContact(
            ContactRecord(contactId = cid, sharedSecret = secret, trustLevel = 0, alias = "p", aliasLastRotated = 0)
        )
        vault.insertInboxId(InboxIdRecord(inId, cid, 0L, 1L, "inbound", capR))
        vault.insertInboxId(InboxIdRecord(outId, cid, 0L, 1L, "outbound", capW))
    }

    /**
     * The move itself, through the production codec: export `from`, encode, decode,
     * import into `to` with the D3 counter jump. Returns the bundleId.
     */
    private fun move(from: VaultDatabase, to: VaultDatabase): String {
        val bundleId = MoveHandleCodec.newBundleId()
        val bundle = MigrationBundle(
            version = MigrationBundleCodec.CURRENT_VERSION,
            schema = MigrationBundleCodec.CURRENT_SCHEMA,
            from = MigrationBundle.FROM_IOS,
            createdMs = 1_700_000_000_000L,
            bundleId = bundleId,
            snapshot = VaultSnapshotIo.export(from),
        )
        val decoded = MigrationBundleCodec.decodeFromString(MigrationBundleCodec.encodeToString(bundle))
        VaultSnapshotIo.import(to, decoded.snapshot, MoveConstants.COUNTER_JUMP, decoded.bundleId)
        // Every import arms the 3.0 first unlock again (V3FirstUnlock.MARKER_KEY). This test pins the
        // move mechanics of a vault in the form before 3.0, so the marker is taken off again; what
        // 3.0 does after a move (upgrade, removal, refusals) is in Rat2UpgradeTest.
        to.deleteMeta(V3FirstUnlock.MARKER_KEY)
        return bundleId
    }

    /**
     * THE PROPERTY the failing suite asserts on hardware: after `old` exports its
     * vault to `fresh`, the untouched `peer` — same contactId, same sharedSecret,
     * same Double-Ratchet chain — must still decrypt `fresh`'s FIRST outbound
     * message. That message is a ratchet blob carrying a brand-new DH public key
     * and `pn` = the chain length the MIGRATED state contributed, so it drives the
     * peer's SECOND receiving DH step against state that has never been re-derived
     * on this device.
     */
    @Test
    fun migratedSender_firstRatchetMessage_isAcceptedByTheUntouchedPeer() {
        val relay = MoveContinuityRelay()
        val secret = generateSecureRandom(32)
        val vaultOld = MoveContinuityVault()
        val vaultPeer = MoveContinuityVault()
        provision(vaultOld, secret, inId = idOld, outId = idPeer)    // Alice
        provision(vaultPeer, secret, inId = idPeer, outId = idOld)   // Bob
        val mgrOld = MessageManager(vaultOld, "http://relay.test", relay)
        val mgrPeer = MessageManager(vaultPeer, "http://relay.test", relay)
        Rat2Births.adopt(vaultOld, vaultPeer, cid)
        Rat2Births.settle(mgrOld, vaultOld, cid, mgrPeer, vaultPeer)

        // --- pre-move: one text each way on the settled RAT2 state.
        assertTrue(mgrOld.sendMessage(cid, "arm old"))
        assertEquals(listOf("arm old"), mgrPeer.pollMessages(cid).map { it.text })
        assertTrue(mgrPeer.sendMessage(cid, "arm peer"))
        assertEquals(listOf("arm peer"), mgrOld.pollMessages(cid).map { it.text })

        // --- the move. `old` is now frozen; `fresh` carries its logical identity.
        val vaultFresh = MoveContinuityVault()
        val bundleId = move(vaultOld, vaultFresh)
        assertEquals(bundleId, vaultFresh.getMeta(MoveMetaKeys.IMPORTED), "import must commit last")
        assertEquals(
            vaultOld.getContact(cid)!!.outboundCounter + MoveConstants.COUNTER_JUMP,
            vaultFresh.getContact(cid)!!.outboundCounter,
            "the outbound counter jumps exactly once",
        )
        assertEquals(
            vaultOld.getMeta("dr/$cid/${MessageManager.RATCHET_TEXT_CHANNEL}"),
            vaultFresh.getMeta("dr/$cid/${MessageManager.RATCHET_TEXT_CHANNEL}"),
            "the serialized ratchet state must travel byte-for-byte",
        )
        val mgrFresh = MessageManager(vaultFresh, "http://relay.test", relay)

        // --- continuity, direction 1: peer → fresh (this leg passed on hardware).
        assertTrue(mgrPeer.sendMessage(cid, "post-move: hello from peer"))
        assertEquals(
            listOf("post-move: hello from peer"),
            mgrFresh.pollMessages(cid).map { it.text },
            "the migrated vault must still decrypt the peer's ratchet blob",
        )

        // --- continuity, direction 2: fresh → peer. THIS is the leg that failed.
        val before = relay.posted.size
        assertTrue(mgrFresh.sendMessage(cid, "post-move: hello from fresh"))
        assertTrue(
            MessageManager.isRat2Wire(relay.posted[before]),
            "the migrated sender must ship over the ratchet",
        )
        assertEquals(
            listOf("post-move: hello from fresh"),
            mgrPeer.pollMessages(cid).map { it.text },
            "the untouched peer must accept the MIGRATED sender's first message",
        )

        // --- and the channel keeps working in both directions afterwards.
        repeat(3) { i ->
            assertTrue(mgrFresh.sendMessage(cid, "f$i"))
            assertEquals(listOf("f$i"), mgrPeer.pollMessages(cid).map { it.text })
            assertTrue(mgrPeer.sendMessage(cid, "p$i"))
            assertEquals(listOf("p$i"), mgrFresh.pollMessages(cid).map { it.text })
        }
    }
}
