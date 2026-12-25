package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

// ---------------------------------------------------------------------------
// GroupV2Crypto — known-answer vectors (computed independently from the raw
// primitives AND pinned as hex so a refactor cannot silently move the wire),
// roster seal/accept incl. the hand-off walk, admin-capability wrap, message
// seal/open, forgery and tamper rejection, truncation safety and size limits.
// Contract: docs/relay-groups-wire.md section 3.
// ---------------------------------------------------------------------------

internal fun gv2Hex(s: String): ByteArray {
    val c = s.replace(" ", "")
    return ByteArray(c.length / 2) { i -> c.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}

internal fun ByteArray.gv2ToHex(): String = joinToString("") { ((it.toInt() and 0xFF) + 0x100).toString(16).substring(1) }

internal fun gv2Up(): Boolean = aeadUp() && x25519Up()

internal val GV2_GID: ByteArray = ByteArray(24) { it.toByte() }

// RFC 7748 section 6.1 key pairs: fixed, so derivations are reproducible.
internal val GV2_A_PRIV = gv2Hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
internal val GV2_A_PUB = gv2Hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
internal val GV2_B_PRIV = gv2Hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
internal val GV2_B_PUB = gv2Hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

/** [label] names the peer in a test only; contract 6.1: a roster member carries no name. */
internal class Gv2Peer(val slot: Int, val priv: ByteArray, val pub: ByteArray, val label: String = "") {
    fun member() = GroupV2Member(slot, pub)
    fun cache(gid: ByteArray = GV2_GID) = GroupV2PairKeyCache(gid, priv, pub)
}

internal fun gv2Peers(n: Int, firstSlot: Int = 0): List<Gv2Peer> = (0 until n).map {
    val kp = x25519GenerateKeypair()
    Gv2Peer(firstSlot + it, kp.privateKey, kp.publicKey, "m${firstSlot + it}")
}

/**
 * Format 8: every test key's member chain starts from a `ps` fixed by (group, key), so a seal and
 * an accept made independently agree without passing chain state around.
 */
internal fun gv2TestPs(gid: ByteArray, pub: ByteArray): ByteArray = sha256("gv2-test-ps".encodeToByteArray() + gid + pub)

/** The chain value a member holds right after joining: `(pub, 0, t(0))`. */
internal fun gv2Held(pub: ByteArray, gid: ByteArray = GV2_GID): GroupV3MemberChainValue =
    GroupV3MemberChainValue.fromPs(gid, pub, gv2TestPs(gid, pub)) ?: fail("no chain for this key")

/** An admin table holding a chain for each of [members] (keys without a valid chain are left out). */
internal fun gv2Table(members: List<GroupV2Member>, gid: ByteArray = GV2_GID): GroupV3AdminChains {
    val t = GroupV3AdminChains.empty()
    for (m in members) {
        val v = GroupV3MemberChainValue.fromPs(gid, m.pub, gv2TestPs(gid, m.pub)) ?: continue
        try { t.take(gid, m.pub, v.encodeWire(), GroupV2Wire.MAX_VERSION.toLong()) } finally { v.wipe() }
    }
    return t
}

/** A format-8 seal; null when it is refused (bad input, or a member that cannot be wrapped for). */
internal fun gv2SealOrNull(
    gid: ByteArray, version: Int, authorPriv: ByteArray, authorPub: ByteArray, authorSlot: Int, adminSlot: Int,
    name: String, members: List<GroupV2Member>, cap: String?, handoffs: List<GroupV2HandoffRecord>, ts: Long,
): GroupV2SealedRoster? =
    (GroupV2Crypto.sealRosterV3(gid, version, authorPriv, authorPub, authorSlot, adminSlot, name, members, cap, handoffs, ts, gv2Table(members, gid))
        as? GroupV3RosterSeal.Sealed)?.roster

internal fun gv2Seal(
    author: Gv2Peer,
    version: Int,
    members: List<Gv2Peer>,
    adminSlot: Int = author.slot,
    cap: String? = null,
    handoffs: List<GroupV2HandoffRecord> = emptyList(),
    name: String = "Group",
    gid: ByteArray = GV2_GID,
): GroupV2SealedRoster = gv2SealOrNull(
    gid, version, author.priv, author.pub, author.slot, adminSlot, name,
    members.sortedBy { it.slot }.map { it.member() }, cap, handoffs, 1_700_000_000_000L,
) ?: fail("seal failed")

internal fun gv2Accept(me: Gv2Peer, blob: ByteArray, pin: ByteArray, held: Int, gid: ByteArray = GV2_GID): GroupV2RosterResult =
    GroupV2Crypto.acceptRosterV3(gid, blob, me.priv, me.pub, me.slot, pin, held, gv2Held(me.pub, gid))

internal fun gv2Accepted(r: GroupV2RosterResult): GroupV2AcceptedRoster = when (r) {
    is GroupV2RosterResult.Accepted -> r.roster
    is GroupV2RosterResult.Rejected -> fail("rejected: ${r.reason}")
}

internal fun gv2Reason(r: GroupV2RosterResult): GroupV2RosterReject? = (r as? GroupV2RosterResult.Rejected)?.reason

/** A chain state for [me] with [roster] installed. */
internal fun gv2Chains(me: Gv2Peer, roster: GroupV2AcceptedRoster, nowMs: Long = 0L): GroupV2ChainState {
    val c = GroupV2ChainState.empty(me.slot)!!
    assertTrue(roster.installInto(c, nowMs))
    return c
}

internal val GV2_CAP = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" // 32 bytes 0..31, canonical b64url

class GroupV2CryptoTest {

    private val gs = ByteArray(32) { (0x20 + it).toByte() }

    // ------------------------------------------------------- known answers

    @Test
    fun pairKey_knownAnswer_independentAndPinned() {
        if (!gv2Up()) return
        val shared = x25519Ecdh(GV2_A_PRIV, GV2_B_PUB)
        // A's pub (0x85…) sorts below B's (0xde…).
        val info = "run-grp2-pair".encodeToByteArray() + GV2_A_PUB + GV2_B_PUB
        val k = hkdfSha256(shared, GV2_GID, info, 32)
        val ab = GroupV2Crypto.pairKey(GV2_GID, GV2_A_PRIV, GV2_A_PUB, GV2_B_PUB)!!
        val ba = GroupV2Crypto.pairKey(GV2_GID, GV2_B_PRIV, GV2_B_PUB, GV2_A_PUB)!!
        assertEquals(k.gv2ToHex(), ab.gv2ToHex())
        assertEquals(k.gv2ToHex(), ba.gv2ToHex())
        assertEquals(PIN_PAIR_K, k.gv2ToHex())

        val keys = GroupV2Crypto.derivePairKeys(GV2_GID, GV2_B_PRIV, GV2_B_PUB, GV2_A_PUB)!!
        assertEquals(hmacSha256(k, "wrap".encodeToByteArray()).gv2ToHex(), keys.wrapKey.gv2ToHex())
        assertEquals(hmacSha256(k, "tag".encodeToByteArray()).gv2ToHex(), keys.tagKey.gv2ToHex())
        assertEquals(hmacSha256(k, "handoff".encodeToByteArray()).gv2ToHex(), keys.handoffKey.gv2ToHex())
        assertEquals(PIN_KWRAP, keys.wrapKey.gv2ToHex())
        assertEquals(PIN_KTAG, keys.tagKey.gv2ToHex())
        assertEquals(PIN_KHO, keys.handoffKey.gv2ToHex())
    }

    @Test
    fun pairKey_withSelf_knownAnswer() {
        if (!gv2Up()) return
        val shared = x25519Ecdh(GV2_A_PRIV, GV2_A_PUB)
        val k = hkdfSha256(shared, GV2_GID, "run-grp2-pair".encodeToByteArray() + GV2_A_PUB + GV2_A_PUB, 32)
        assertEquals(k.gv2ToHex(), GroupV2Crypto.pairKey(GV2_GID, GV2_A_PRIV, GV2_A_PUB, GV2_A_PUB)!!.gv2ToHex())
        assertEquals(PIN_PAIR_SELF, k.gv2ToHex())
    }

    @Test
    fun pairKey_groupIdIsTheSalt() {
        if (!gv2Up()) return
        val other = ByteArray(24) { 7 }
        assertFalse(
            GroupV2Crypto.pairKey(GV2_GID, GV2_A_PRIV, GV2_A_PUB, GV2_B_PUB)!!
                .contentEquals(GroupV2Crypto.pairKey(other, GV2_A_PRIV, GV2_A_PUB, GV2_B_PUB)!!)
        )
        assertNull(GroupV2Crypto.pairKey(ByteArray(23), GV2_A_PRIV, GV2_A_PUB, GV2_B_PUB))
    }

    @Test
    fun pairKey_lowOrderPeerKeys_rejected() {
        if (!gv2Up()) return
        val lowOrder = listOf(
            ByteArray(32), // u = 0
            ByteArray(32).also { it[0] = 1 }, // u = 1
            gv2Hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"), // order 8
            gv2Hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"), // order 8
            gv2Hex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"), // p - 1
        )
        for (p in lowOrder) {
            assertNull(GroupV2Crypto.pairKey(GV2_GID, GV2_A_PRIV, GV2_A_PUB, p), "low-order ${p.gv2ToHex()}")
            assertNull(GroupV2Crypto.derivePairKeys(GV2_GID, GV2_A_PRIV, GV2_A_PUB, p))
        }
    }

    @Test
    fun chain_knownAnswer() {
        if (!gv2Up()) return
        val ck0 = hmacSha256(gs, "RG2C".encodeToByteArray() + byteArrayOf(0, 0, 0, 7) + byteArrayOf(3))
        assertEquals(ck0.gv2ToHex(), GroupV2Crypto.chainStart(gs, 7, 3).gv2ToHex())
        val mk0 = hmacSha256(ck0, byteArrayOf(1))
        val ck1 = hmacSha256(ck0, byteArrayOf(2))
        assertEquals(mk0.gv2ToHex(), GroupV2Crypto.messageKey(ck0).gv2ToHex())
        assertEquals(ck1.gv2ToHex(), GroupV2Crypto.nextChainKey(ck0).gv2ToHex())
        assertEquals(PIN_CK0, ck0.gv2ToHex())
        assertEquals(PIN_MK0, mk0.gv2ToHex())
        assertEquals(PIN_CK1, ck1.gv2ToHex())
    }

    @Test
    fun handoffTag_knownAnswer() {
        if (!gv2Up()) return
        val kho = GroupV2Crypto.derivePairKeys(GV2_GID, GV2_A_PRIV, GV2_A_PUB, GV2_B_PUB)!!.handoffKey
        val input = "RG2H".encodeToByteArray() + GV2_GID + byteArrayOf(0, 0, 0, 5) + byteArrayOf(0) + GV2_A_PUB +
            byteArrayOf(1) + GV2_B_PUB
        val expected = hmacSha256(kho, input).copyOf(16)
        val tag = GroupV2Crypto.handoffTag(kho, GV2_GID, 5, 0, GV2_A_PUB, 1, GV2_B_PUB)!!
        assertEquals(expected.gv2ToHex(), tag.gv2ToHex())
        assertEquals(PIN_HANDOFF_TAG, tag.gv2ToHex())
    }

    @Test
    fun messageTag_knownAnswer() {
        if (!gv2Up()) return
        val ktag = GroupV2Crypto.derivePairKeys(GV2_GID, GV2_A_PRIV, GV2_A_PUB, GV2_B_PUB)!!.tagKey
        val ct = ByteArray(284) { (it * 7).toByte() }
        val input = "RG2T".encodeToByteArray() + GV2_GID + byteArrayOf(1) + byteArrayOf(0, 0, 0, 9) + byteArrayOf(2) +
            byteArrayOf(0, 0, 1, 0) + sha256(ct)
        val expected = hmacSha256(ktag, input).copyOf(16)
        val tag = GroupV2Crypto.messageTag(ktag, GV2_GID, 9, 2, 256L, ct)!!
        assertEquals(expected.gv2ToHex(), tag.gv2ToHex())
        assertEquals(PIN_MESSAGE_TAG, tag.gv2ToHex())
    }

    // ---------------------------------------------- pinned whole-blob vectors
    // PIN_ROSTER_BLOB_V8 was produced once (2026-12-23) from fixed inputs: gid 00..17, version 1,
    // author A (RFC 7748 key, slot 0, admin), members A / B (slot 1), name "Pinned", ts
    // 1 700 000 000 000, group secret 20..3f, member chains from gv2TestPs. Sealing is NOT
    // deterministic (random content key and AES-GCM nonces), so this pins the OPEN side: header
    // layout, the "RG2B" body AAD and body layout, the format-8 wraps and the chain starts.
    // The message blob was sealed by A at version 1 under the same group secret (sealMessage, text
    // "hej", ts 1 700 000 000 123). PIN_KWRAP_AB / PIN_T0_B / PIN_T1_B / PIN_WRAPKEY_B_V1 were
    // recomputed independently of this code (Python hmac/hashlib, from the RFC 7748 shared secret):
    // Kwrap = HMAC(HKDF(shared, gid, "run-grp2-pair" ‖ lo ‖ hi), "wrap"); t(0) = HMAC(ps, "RG3A" ‖ gid ‖ pub);
    // t(1) = HMAC(t(0), "RG3T" ‖ u32(1) ‖ gid ‖ pub); s(1) = HMAC(t(1), "RG3S");
    // wrap key = HKDF(s(1) ‖ Kwrap, gid, "run-grp3-wrap").

    private val alice = Gv2Peer(0, GV2_A_PRIV, GV2_A_PUB, "Alice")
    private val bob = Gv2Peer(1, GV2_B_PRIV, GV2_B_PUB, "Bob")

    private fun pinnedRoster(): GroupV2AcceptedRoster = gv2Accepted(gv2Accept(bob, gv2Hex(PIN_ROSTER_BLOB_V8), GV2_A_PUB, 0))

    @Test
    fun pinnedRosterBlobV8_stillOpens() {
        if (!gv2Up()) return
        val blob = gv2Hex(PIN_ROSTER_BLOB_V8)
        // Header: "RG2R", format 8, u32 version, u8 author slot, author key.
        assertEquals("RG2R", blob.copyOfRange(0, 4).decodeToString())
        assertEquals(GroupV2Wire.ROSTER_FMT_V3, blob[4].toInt())
        assertEquals("00000001", blob.copyOfRange(5, 9).gv2ToHex())
        assertEquals(0, blob[9].toInt())
        assertEquals(GV2_A_PUB.gv2ToHex(), blob.copyOfRange(10, 42).gv2ToHex())
        for (who in listOf(alice, bob)) {
            val acc = gv2Accepted(gv2Accept(who, blob, GV2_A_PUB, 0))
            assertEquals(1, acc.version)
            assertEquals("Pinned", acc.name)
            assertEquals(listOf(GV2_A_PUB.gv2ToHex(), GV2_B_PUB.gv2ToHex()), acc.members.map { it.pub.gv2ToHex() })
            assertEquals(0, acc.adminSlot)
            assertEquals(GroupV2Crypto.chainStart(gs, 1, 0).gv2ToHex(), acc.chainStarts[0]!!.gv2ToHex())
            assertEquals(GroupV2Crypto.chainStart(gs, 1, 1).gv2ToHex(), acc.chainStarts[1]!!.gv2ToHex())
            assertEquals(1_700_000_000_000L, acc.timestampMs)
            assertEquals(2L, acc.chainNext!!.index, "the chain to commit with the install is at version + 1")
        }
        // The independently computed values: Bob's chain and wrap key open Bob's wrap, and the content
        // key opens the body under the "RG2B" AAD.
        assertEquals(PIN_KWRAP_AB, GroupV2Crypto.derivePairKeys(GV2_GID, GV2_B_PRIV, GV2_B_PUB, GV2_A_PUB)!!.wrapKey.gv2ToHex())
        val held = gv2Held(GV2_B_PUB)
        assertEquals(PIN_T0_B, held.valueCopy().gv2ToHex())
        val t1 = gv3Stepped(held.stepTo(GV2_GID, 1)).valueCopy()
        assertEquals(PIN_T1_B, t1.gv2ToHex())
        val wk = GroupV3Chain.wrapKey(GV2_GID, GroupV3Chain.secret(t1)!!, gv2Hex(PIN_KWRAP_AB))!!
        assertEquals(PIN_WRAPKEY_B_V1, wk.gv2ToHex())
        val rb = GroupV2Wire.decodeRosterBlob(blob)!!
        val ck = assertNotNull(GroupV3Chain.openWrap(GV2_GID, gv2Hex(PIN_WRAPKEY_B_V1), rb.wraps.single { it.slot == 1 }.wrap, rb.headerBytes, 1, sha256(rb.bodyCiphertext)))
        val body = GroupV2Wire.decodeRosterBody(aesGcmDecrypt(rb.bodyCiphertext, ck, "RG2B".encodeToByteArray() + GV2_GID + rb.headerBytes))!!
        assertEquals("Pinned", body.name)
        assertEquals(gs.gv2ToHex(), body.groupSecret.gv2ToHex())
        // A copy of Bob's chain already past version 1 cannot open it.
        assertEquals(GroupV2RosterReject.CHAIN_PAST, gv2Reason(GroupV2Crypto.acceptRosterV3(
            GV2_GID, blob, GV2_B_PRIV, GV2_B_PUB, 1, GV2_A_PUB, 0, gv3Stepped(held.stepTo(GV2_GID, 2)))))
    }

    /** Where the three (always empty) revision-8 wrap-secret bytes sit in a format-8 record. */
    private fun wrapSecretBytesAt(bytes: ByteArray, st: GroupV2State): Int =
        bytes.size - (4 + st.chains.size) - GroupV3Record.encode(st.v3!!).size - 3

    @Test
    fun pinnedGroupRecordV8_decodes_andEncodesToTheSameBytes() {
        if (!gv2Up()) return
        val gid = encodeBase64Url(GV2_GID)
        val st = assertNotNull(GroupV2Store.decodeState(gid, PIN_RECORD_V8))
        assertEquals(GroupV2Store.STATE_FMT_V8, decodeBase64(PIN_RECORD_V8)[4].toInt())
        assertEquals(GroupV2Status.ACTIVE, st.status)
        assertEquals(1, st.ownSlot)
        assertEquals(GV2_B_PUB.gv2ToHex(), st.ownPub.gv2ToHex())
        assertEquals(GV2_B_PRIV.gv2ToHex(), st.ownPriv.gv2ToHex())
        assertEquals("Pinned", st.name)
        assertEquals(1, st.version)
        assertEquals(0, st.adminSlot)
        assertEquals(listOf(GV2_A_PUB.gv2ToHex(), GV2_B_PUB.gv2ToHex()), st.members.map { it.pub.gv2ToHex() })
        assertEquals(listOf("contact-a"), st.contacts.map { it.contactId })
        val own = st.v3!!.ownChain!!
        assertEquals(2L, own.index)
        assertEquals(gv3Stepped(gv2Held(GV2_B_PUB).stepTo(GV2_GID, 2)).valueCopy().gv2ToHex(), own.valueCopy().gv2ToHex())
        assertEquals(PIN_RECORD_V8, GroupV2Store.encodeState(st), "encode reproduces the stored bytes")
    }

    @Test
    fun pinnedGroupRecordV8_withAnyWrapSecretByteSet_doesNotDecode() {
        if (!gv2Up()) return
        val gid = encodeBase64Url(GV2_GID)
        val st = GroupV2Store.decodeState(gid, PIN_RECORD_V8)!!
        val bytes = decodeBase64(PIN_RECORD_V8)
        val at = wrapSecretBytesAt(bytes, st)
        assertEquals(listOf(0, 0, 0), (at until at + 3).map { bytes[it].toInt() }, "the three bytes are empty")
        for (i in at until at + 3) for (v in listOf(1, 0xff)) {
            val bad = bytes.copyOf().also { it[i] = v.toByte() }
            assertNull(GroupV2Store.decodeState(gid, encodeBase64(bad)), "byte ${i - at} = $v")
        }
    }

    @Test
    fun pinnedMessageBlob_stillOpens() {
        if (!gv2Up()) return
        val chains = gv2Chains(bob, pinnedRoster())
        val r = GroupV2Crypto.openMessage(GV2_GID, gv2Hex(PIN_MESSAGE_BLOB), chains, bob.cache(), 0L)
        r as? GroupV2OpenResult.Message ?: fail("not opened: $r")
        assertEquals(GroupV2Wire.KIND_TEXT, r.kind)
        assertEquals("hej", r.payload.decodeToString())
        assertEquals(1_700_000_000_123L, r.timestampMs)
        assertEquals(0, r.senderSlot)
        assertEquals(0L, r.counter)
    }

    // ---------------------------------------------------- roster round trips

    private fun roundTrip(n: Int) {
        val peers = gv2Peers(n)
        val admin = peers[0]
        val sealed = gv2Seal(admin, 1, peers, name = "Round $n")
        assertEquals(peers.map { it.slot }, sealed.slots)
        for (p in peers) {
            val acc = gv2Accepted(gv2Accept(p, sealed.blob, admin.pub, 0))
            assertEquals("Round $n", acc.name)
            assertEquals(n, acc.members.size)
            assertEquals(admin.slot, acc.adminSlot)
            assertTrue(acc.adminPub.contentEquals(admin.pub))
            assertNull(acc.adminCapability)
            for (q in peers) assertEquals(sealed.chainStarts[q.slot]!!.gv2ToHex(), acc.chainStarts[q.slot]!!.gv2ToHex())
        }
    }

    @Test fun roster_roundTrip_1() { if (gv2Up()) roundTrip(1) }
    @Test fun roster_roundTrip_2() { if (gv2Up()) roundTrip(2) }
    @Test fun roster_roundTrip_64() { if (gv2Up()) roundTrip(64) }

    @Test
    fun roster_staleVersion_and_wrongPin_rejected() {
        if (!gv2Up()) return
        val peers = gv2Peers(3)
        val sealed = gv2Seal(peers[0], 5, peers)
        assertEquals(GroupV2RosterReject.STALE_VERSION, gv2Reason(gv2Accept(peers[1], sealed.blob, peers[0].pub, 5)))
        assertEquals(GroupV2RosterReject.STALE_VERSION, gv2Reason(gv2Accept(peers[1], sealed.blob, peers[0].pub, 6)))
        gv2Accepted(gv2Accept(peers[1], sealed.blob, peers[0].pub, 4))
        // Pinned to someone else: the author is not trusted.
        assertEquals(GroupV2RosterReject.AUTHOR_NOT_TRUSTED, gv2Reason(gv2Accept(peers[1], sealed.blob, peers[2].pub, 0)))
    }

    @Test
    fun roster_nonMember_cannotOpen() {
        if (!gv2Up()) return
        val peers = gv2Peers(3)
        val outsider = gv2Peers(1, firstSlot = 9)[0]
        val sealed = gv2Seal(peers[0], 1, peers)
        assertEquals(GroupV2RosterReject.NO_OWN_WRAP, gv2Reason(gv2Accept(outsider, sealed.blob, peers[0].pub, 0)))
        // An outsider claiming a member's slot cannot open that member's wrap.
        val impostor = Gv2Peer(1, outsider.priv, outsider.pub, "x")
        assertEquals(GroupV2RosterReject.WRAP_OPEN_FAILED, gv2Reason(gv2Accept(impostor, sealed.blob, peers[0].pub, 0)))
    }

    /**
     * Every single-byte flip is rejected by at least one member (a member can authenticate only
     * its OWN wrap, so a flip inside another member's wrap is caught by that member), and any
     * member that still accepts sees exactly the original roster.
     */
    @Test
    fun roster_everySingleByteFlip_rejected() {
        if (!gv2Up()) return
        val sealed = gv2Seal(alice, 1, listOf(alice, bob), name = "G")
        val blob = sealed.blob
        val ownWrapBob = 43 + 61 + 1 until 43 + 61 + 61       // Bob's wrap bytes (slot 1)
        for (i in blob.indices) {
            val t = blob.copyOf()
            t[i] = (t[i].toInt() xor 0x01).toByte()
            val results = listOf(alice, bob).map { gv2Accept(it, t, GV2_A_PUB, 0) }
            assertTrue(results.any { it is GroupV2RosterResult.Rejected }, "flip at $i accepted by every member")
            if (i in ownWrapBob) assertTrue(results[1] is GroupV2RosterResult.Rejected, "flip in Bob's wrap at $i")
            for (r in results) if (r is GroupV2RosterResult.Accepted) {
                assertEquals("G", r.roster.name)
                assertEquals(sealed.chainStarts[0]!!.gv2ToHex(), r.roster.chainStarts[0]!!.gv2ToHex())
                assertEquals(sealed.chainStarts[1]!!.gv2ToHex(), r.roster.chainStarts[1]!!.gv2ToHex())
            }
        }
    }

    /**
     * Insider forgery: a member of version n knows the content key and re-encrypts a different body
     * (naming itself admin, choosing the secret) under the original header and wraps. The wrap's
     * binding of the body hash (the reported 3.1 deviation) must make every other member reject it.
     */
    @Test
    fun roster_insiderBodySubstitution_rejected() {
        if (!gv2Up()) return
        val peers = gv2Peers(3)
        val admin = peers[0]
        val insider = peers[1]
        val victim = peers[2]
        val sealed = gv2Seal(admin, 1, peers)
        val rb = GroupV2Wire.decodeRosterBlob(sealed.blob)!!
        // The insider recovers the content key from its own wrap (with its own chain).
        val ik = GroupV2Crypto.derivePairKeys(GV2_GID, insider.priv, insider.pub, admin.pub)!!
        val bodyHash = sha256(rb.bodyCiphertext)
        val ownWrap = rb.wraps.first { it.slot == insider.slot }.wrap
        val opened = GroupV3MemberSide.open(GV2_GID, gv2Held(insider.pub), rb.version, ik.wrapKey, rb.headerBytes, insider.slot, bodyHash, ownWrap)
        val ck = (opened as? GroupV3MemberOpenResult.Opened)?.contentKey ?: fail("the insider's own wrap did not open: $opened")
        val forged = GroupV2RosterBody(insider.slot, "Forged", ByteArray(32) { 9 }, peers.map { it.member() }, null, emptyList(), 2L)
        val forgedCt = aesGcmEncrypt(GroupV2Wire.encodeRosterBody(forged)!!, ck, "RG2B".encodeToByteArray() + GV2_GID + rb.headerBytes)
        val forgedBlob = GroupV2Wire.encodeRosterBlob(GroupV2RosterBlob(rb.version, rb.authorSlot, rb.authorPub, rb.headerBytes, rb.wraps, forgedCt))!!
        assertEquals(GroupV2RosterReject.WRAP_OPEN_FAILED, gv2Reason(gv2Accept(victim, forgedBlob, admin.pub, 0)))
        // Sanity: the genuine blob still opens for the victim.
        gv2Accepted(gv2Accept(victim, sealed.blob, admin.pub, 0))
    }

    @Test
    fun roster_wrapListMustMatchMembers_and_authorMustBeMember() {
        if (!gv2Up()) return
        val peers = gv2Peers(3)
        // Author not in the member list is refused at seal time.
        assertNull(
            gv2SealOrNull(GV2_GID, 1, peers[0].priv, peers[0].pub, 0, 1, "G",
                listOf(peers[1].member(), peers[2].member()), null, emptyList(), 1L)
        )
        // Admin slot outside the member list is refused at seal time.
        assertNull(
            gv2SealOrNull(GV2_GID, 1, peers[0].priv, peers[0].pub, 0, 5, "G",
                peers.map { it.member() }, null, emptyList(), 1L)
        )
        // A member list that drops the own key (substituted pub) is rejected by that member.
        val swapped = listOf(peers[0].member(), GroupV2Member(1, gv2Peers(1)[0].pub), peers[2].member())
        val blob = gv2SealOrNull(GV2_GID, 1, peers[0].priv, peers[0].pub, 0, 0, "G", swapped, null, emptyList(), 1L)!!.blob
        assertTrue(gv2Reason(gv2Accept(peers[1], blob, peers[0].pub, 0)) in
            setOf(GroupV2RosterReject.WRAP_OPEN_FAILED, GroupV2RosterReject.OWN_MEMBER_MISSING))
    }

    // ------------------------------------------------------------ hand-offs

    /**
     * Builds a chain of [n] hand-offs among admins A0..An (slots 0..n) with a lagging member M
     * (slot 20) that accepted only version 1. Returns (M, A0 pub, final roster blob, final author).
     */
    private class HandoffWorld(val m: Gv2Peer, val admins: List<Gv2Peer>, val finalBlob: ByteArray, val rosters: List<ByteArray>, val records: List<GroupV2HandoffRecord>)

    private fun handoffChain(n: Int): HandoffWorld {
        val admins = gv2Peers(n + 1)
        val m = gv2Peers(1, firstSlot = 20)[0]
        val everyone = admins + m
        val rosters = ArrayList<ByteArray>()
        rosters.add(gv2Seal(admins[0], 1, everyone).blob)
        var handoffs: List<GroupV2HandoffRecord> = emptyList()
        for (k in 1..n) {
            val from = admins[k - 1]
            val to = admins[k]
            val version = k + 1
            val rec = GroupV2Crypto.createHandoffRecord(GV2_GID, version, from.priv, from.pub, from.slot, to.slot, to.pub,
                everyone.sortedBy { it.slot }.map { it.member() })!!
            handoffs = GroupV2Crypto.appendHandoff(handoffs, rec)!!
            rosters.add(gv2Seal(from, version, everyone, adminSlot = to.slot, cap = GV2_CAP, handoffs = handoffs).blob)
        }
        val last = admins[n]
        val finalBlob = gv2Seal(last, n + 2, everyone, handoffs = handoffs).blob
        return HandoffWorld(m, admins, finalBlob, rosters, handoffs)
    }

    private fun lagging(n: Int): GroupV2RosterResult {
        val w = handoffChain(n)
        gv2Accepted(gv2Accept(w.m, w.rosters[0], w.admins[0].pub, 0))
        return gv2Accept(w.m, w.finalBlob, w.admins[0].pub, 1)
    }

    @Test fun handoff_1_accepted() { if (gv2Up()) assertEquals(1, gv2Accepted(lagging(1)).adminSlot) }
    @Test fun handoff_2_accepted() { if (gv2Up()) assertEquals(2, gv2Accepted(lagging(2)).adminSlot) }
    @Test fun handoff_8_accepted() { if (gv2Up()) assertEquals(8, gv2Accepted(lagging(8)).adminSlot) }

    @Test
    fun handoff_9_rejected_oldestRecordDropped() {
        if (!gv2Up()) return
        val w = handoffChain(9)
        assertEquals(8, w.records.size)
        assertEquals(3, w.records.first().version) // the version-2 record (A0 → A1) is gone
        assertEquals(GroupV2RosterReject.AUTHOR_NOT_TRUSTED, gv2Reason(gv2Accept(w.m, w.finalBlob, w.admins[0].pub, 1)))
        // A member that kept up (pinned A1 at version 2) still accepts.
        gv2Accepted(gv2Accept(w.m, w.finalBlob, w.admins[1].pub, 2))
    }

    @Test
    fun handoff_successorOpensCapability_othersDoNot() {
        if (!gv2Up()) return
        val w = handoffChain(1)
        val handoffRoster = w.rosters[1]
        val successor = gv2Accepted(gv2Accept(w.admins[1], handoffRoster, w.admins[0].pub, 1))
        assertEquals(GV2_CAP, successor.adminCapability)
        assertTrue(successor.adminPub.contentEquals(w.admins[1].pub))
        val member = gv2Accepted(gv2Accept(w.m, handoffRoster, w.admins[0].pub, 1))
        assertNull(member.adminCapability)
        assertEquals(1, member.adminSlot)
        // The cap wrap does not open under the member's own wrap key.
        val rb = GroupV2Wire.decodeRosterBlob(handoffRoster)!!
        val mk = GroupV2Crypto.derivePairKeys(GV2_GID, w.m.priv, w.m.pub, rb.authorPub)!!
        val ownWrap = rb.wraps.first { it.slot == w.m.slot }.wrap
        val opened0 = GroupV3MemberSide.open(GV2_GID, gv2Held(w.m.pub), rb.version, mk.wrapKey, rb.headerBytes, w.m.slot, sha256(rb.bodyCiphertext), ownWrap)
        val ck = (opened0 as? GroupV3MemberOpenResult.Opened)?.contentKey ?: fail("own wrap did not open: $opened0")
        val body = GroupV2Wire.decodeRosterBody(aesGcmDecrypt(rb.bodyCiphertext, ck, "RG2B".encodeToByteArray() + GV2_GID + rb.headerBytes))!!
        val capWrap = body.adminCapWrap!!
        val opened = try { aesGcmDecrypt(capWrap, mk.wrapKey, "RG2A".encodeToByteArray() + GV2_GID + byteArrayOf(0, 0, 0, 2)) } catch (_: Exception) { null }
        assertNull(opened)
    }

    @Test
    fun handoff_forgedTag_rejected() {
        if (!gv2Up()) return
        val w = handoffChain(1)
        val rec = w.records[0]
        val forgedTags = rec.tags.map { if (it.slot == w.m.slot) GroupV2SlotTag(it.slot, ByteArray(16) { 0x5A }) else it }
        val forged = GroupV2HandoffRecord(rec.version, rec.fromSlot, rec.fromPub, rec.toSlot, rec.toPub, forgedTags)
        val everyone = w.admins + w.m
        val blob = gv2Seal(w.admins[1], 3, everyone, handoffs = listOf(forged)).blob
        assertEquals(GroupV2RosterReject.HANDOFF_TAG_INVALID, gv2Reason(gv2Accept(w.m, blob, w.admins[0].pub, 1)))
    }

    @Test
    fun handoff_retargetedRecord_rejected() {
        if (!gv2Up()) return
        val w = handoffChain(1)
        val rec = w.records[0]
        val mallory = gv2Peers(1, firstSlot = 30)[0]
        // Mallory copies A0's genuine tags into a record that hands to her instead.
        val retargeted = GroupV2HandoffRecord(rec.version, rec.fromSlot, rec.fromPub, mallory.slot, mallory.pub, rec.tags)
        val everyone = listOf(w.admins[0], w.m, mallory)
        val blob = gv2Seal(mallory, 3, everyone, handoffs = listOf(retargeted)).blob
        assertEquals(GroupV2RosterReject.HANDOFF_TAG_INVALID, gv2Reason(gv2Accept(w.m, blob, w.admins[0].pub, 1)))
        // Re-targeting the version (replaying the record as a later hand-off) fails too.
        val reVersioned = GroupV2HandoffRecord(3, rec.fromSlot, rec.fromPub, rec.toSlot, rec.toPub, rec.tags)
        val blob2 = gv2Seal(w.admins[1], 4, w.admins + w.m, handoffs = listOf(reVersioned)).blob
        assertEquals(GroupV2RosterReject.HANDOFF_TAG_INVALID, gv2Reason(gv2Accept(w.m, blob2, w.admins[0].pub, 1)))
    }

    @Test
    fun handoff_memberJoinedAfterHandoff_acceptsDirectly() {
        if (!gv2Up()) return
        val w = handoffChain(2)
        val newcomer = gv2Peers(1, firstSlot = 40)[0]
        val everyone = w.admins + w.m + newcomer
        val blob = gv2Seal(w.admins[2], 5, everyone, handoffs = w.records).blob
        // Invite pinned the current admin; it holds no tags in the old records and needs none.
        val acc = gv2Accepted(gv2Accept(newcomer, blob, w.admins[2].pub, 0))
        assertEquals(2, acc.adminSlot)
        // The lagging member still walks the chain to the same author.
        gv2Accepted(gv2Accept(w.m, blob, w.admins[0].pub, 1))
    }

    @Test
    fun handoff_recordsAlreadySeenAreSkipped() {
        if (!gv2Up()) return
        // A0 → A1 at v2, A1 → A0 at v3, then A0 authors v4. A member pinned A0 at v3 must accept
        // directly; one pinned A0 at v1 walks A0→A1→A0.
        val a = gv2Peers(2)
        val m = gv2Peers(1, firstSlot = 10)[0]
        val all = a + m
        val mem = all.sortedBy { it.slot }.map { it.member() }
        val r1 = GroupV2Crypto.createHandoffRecord(GV2_GID, 2, a[0].priv, a[0].pub, 0, 1, a[1].pub, mem)!!
        val r2 = GroupV2Crypto.createHandoffRecord(GV2_GID, 3, a[1].priv, a[1].pub, 1, 0, a[0].pub, mem)!!
        val a1Blob = gv2Seal(a[1], 4, all, handoffs = listOf(r1, r2), adminSlot = 0, cap = GV2_CAP).blob
        val acc = gv2Accepted(gv2Accept(m, a1Blob, a[0].pub, 1))
        assertEquals(0, acc.adminSlot)
        val blob = gv2Seal(a[0], 5, all, handoffs = listOf(r1, r2)).blob
        gv2Accepted(gv2Accept(m, blob, a[0].pub, 3))
        gv2Accepted(gv2Accept(m, blob, a[0].pub, 1))
    }

    @Test
    fun appendHandoff_keepsNewestEight_andRefusesOutOfOrder() {
        if (!gv2Up()) return
        val a = gv2Peers(2)
        val mem = a.map { it.member() }
        var list: List<GroupV2HandoffRecord> = emptyList()
        for (v in 2..12) {
            val r = GroupV2Crypto.createHandoffRecord(GV2_GID, v, a[0].priv, a[0].pub, 0, 1, a[1].pub, mem)!!
            list = GroupV2Crypto.appendHandoff(list, r)!!
        }
        assertEquals(8, list.size)
        assertEquals((5..12).toList(), list.map { it.version })
        val old = GroupV2Crypto.createHandoffRecord(GV2_GID, 4, a[0].priv, a[0].pub, 0, 1, a[1].pub, mem)!!
        assertNull(GroupV2Crypto.appendHandoff(list, old))
    }

    // -------------------------------------------------------------- messages

    private class Group(val peers: List<Gv2Peer>, val chains: List<GroupV2ChainState>, val caches: List<GroupV2PairKeyCache>)

    private fun group(n: Int): Group {
        val peers = gv2Peers(n)
        val sealed = gv2Seal(peers[0], 1, peers)
        val chains = peers.map { gv2Chains(it, gv2Accepted(gv2Accept(it, sealed.blob, peers[0].pub, 0))) }
        return Group(peers, chains, peers.map { it.cache() })
    }

    private fun send(g: Group, from: Int, text: String): ByteArray {
        val r = GroupV2Crypto.sealMessage(GV2_GID, g.chains[from], g.caches[from], GroupV2Wire.KIND_TEXT, 42L, text.encodeToByteArray())
        return (r as? GroupV2SealResult.Sealed ?: fail("seal: $r")).blob
    }

    private fun open(g: Group, to: Int, blob: ByteArray, now: Long = 0L) =
        GroupV2Crypto.openMessage(GV2_GID, blob, g.chains[to], g.caches[to], now)

    @Test
    fun message_roundTrip_toEveryMember() {
        if (!gv2Up()) return
        for (n in listOf(2, 3, 64)) {
            val g = group(n)
            val blob = send(g, 0, "hello $n")
            val mb = GroupV2Wire.decodeMessageBlob(blob)!!
            assertEquals((1 until n).toList(), mb.tags.map { it.slot })
            for (i in 1 until n) {
                val r = open(g, i, blob) as? GroupV2OpenResult.Message ?: fail("member $i")
                assertEquals("hello $n", r.payload.decodeToString())
                assertTrue(r.stateChanged)
            }
            // The sender's own copy is refused.
            assertEquals(GroupV2DropReason.OWN_SLOT, (open(g, 0, blob) as GroupV2OpenResult.Drop).reason)
        }
    }

    @Test
    fun message_kinds() {
        if (!gv2Up()) return
        val g = group(2)
        for (k in listOf(GroupV2Wire.KIND_SCREENSHOT, GroupV2Wire.KIND_LEAVING)) {
            val blob = (GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], k, 7L, ByteArray(0)) as GroupV2SealResult.Sealed).blob
            val r = open(g, 1, blob) as GroupV2OpenResult.Message
            assertEquals(k, r.kind)
            assertEquals(0, r.payload.size)
        }
        assertEquals(GroupV2SealResult.BadInput, GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], 9, 7L, ByteArray(0)))
        assertEquals(GroupV2SealResult.BadInput, GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], 2, 7L, ByteArray(1)))
        assertEquals(GroupV2SealResult.BadInput, GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], 1, 7L, byteArrayOf(0xC0.toByte(), 0x80.toByte())))
    }

    /** Contract revision 7: kind 6 carries exactly one 32-byte key; anything else is refused or dropped. */
    @Test
    fun message_kindSix_nextKey_roundTrips_andIsStrict() {
        if (!gv2Up()) return
        val g = group(2)
        val next = ByteArray(32) { (it + 1).toByte() }
        val blob = (GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], GroupV2Wire.KIND_NEXT_KEY, 0L, next) as GroupV2SealResult.Sealed).blob
        val r = open(g, 1, blob) as GroupV2OpenResult.Message
        assertEquals(GroupV2Wire.KIND_NEXT_KEY, r.kind)
        assertTrue(next.contentEquals(r.payload))
        assertEquals(GroupV2SealResult.BadInput, GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], 6, 0L, ByteArray(31)))
        assertEquals(GroupV2SealResult.BadInput, GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], 6, 0L, ByteArray(0)))
        assertEquals(GroupV2SealResult.BadInput, GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], 7, 0L, ByteArray(0)))
    }

    /** Hand-built (sealMessage refuses it): an authenticated blob of [kind] with [payload]. */
    private fun craft(g: Group, kind: Int, payload: ByteArray): ByteArray {
        val sk = g.chains[0].nextSend()!!
        val plain = GroupV2Wire.encodeMessagePlain(kind, 0L, payload)!!
        val aad = "RG2M".encodeToByteArray() + GV2_GID + byteArrayOf(1) + GroupV2Wire.u32(sk.version) + byteArrayOf(0) + GroupV2Wire.u32(sk.counter)
        val ct = aesGcmEncrypt(padMessage(plain), sk.mk, aad)
        val tk = g.caches[0].get(g.peers[1].pub)!!.tagKey
        val tag = GroupV2Crypto.messageTag(tk, GV2_GID, sk.version, 0, sk.counter, ct)!!
        return GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(sk.version, 0, sk.counter, listOf(GroupV2SlotTag(1, tag)), ct))!!
    }

    @Test
    fun message_kindSeven_stillDropped_andAShortKindSix_isBadPlaintext() {
        if (!gv2Up()) return
        val g = group(2)
        assertEquals(GroupV2DropReason.UNKNOWN_KIND, (open(g, 1, craft(g, 7, ByteArray(0))) as GroupV2OpenResult.Drop).reason)
        assertEquals(GroupV2DropReason.BAD_PLAINTEXT, (open(g, 1, craft(g, 6, ByteArray(31))) as GroupV2OpenResult.Drop).reason)
        assertEquals(GroupV2DropReason.BAD_PLAINTEXT, (open(g, 1, craft(g, 6, ByteArray(33))) as GroupV2OpenResult.Drop).reason)
    }

    /** Contract revision 7: with a resolver, a blob whose version lists a key this phone no longer holds is dropped (BAD_TAG). */
    @Test
    fun openMessage_resolver_picksTheOwnKeyOfTheBlobsVersion() {
        if (!gv2Up()) return
        val g = group(2)
        val blob = send(g, 0, "x")
        val none = GroupV2Crypto.openMessage(GV2_GID, blob, g.chains[1], { _: ByteArray -> null }, 0L)
        assertEquals(GroupV2DropReason.BAD_TAG, (none as GroupV2OpenResult.Drop).reason)
        val ok = GroupV2Crypto.openMessage(GV2_GID, blob, g.chains[1], { own: ByteArray -> if (own.contentEquals(g.peers[1].pub)) g.caches[1] else null }, 0L)
        assertEquals("x", (ok as GroupV2OpenResult.Message).payload.decodeToString())
    }

    @Test
    fun message_unknownKind_droppedAfterAuthentication_andCommitted() {
        if (!gv2Up()) return
        val g = group(2)
        // Build a valid blob with kind 77 by hand, from the sender's real chain.
        val sk = g.chains[0].nextSend()!!
        val plain = GroupV2Wire.encodeMessagePlain(77, 1L, ByteArray(0))!!
        val aad = "RG2M".encodeToByteArray() + GV2_GID + byteArrayOf(1) + GroupV2Wire.u32(sk.version) + byteArrayOf(0) + GroupV2Wire.u32(sk.counter)
        val ct = aesGcmEncrypt(padMessage(plain), sk.mk, aad)
        val tk = g.caches[0].get(g.peers[1].pub)!!.tagKey
        val tag = GroupV2Crypto.messageTag(tk, GV2_GID, sk.version, 0, sk.counter, ct)!!
        val blob = GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(sk.version, 0, sk.counter, listOf(GroupV2SlotTag(1, tag)), ct))!!
        val r = open(g, 1, blob) as GroupV2OpenResult.Drop
        assertEquals(GroupV2DropReason.UNKNOWN_KIND, r.reason)
        assertTrue(r.stateChanged)
        assertEquals(1L, g.chains[1].chainPosition(1, 0))
    }

    @Test
    fun message_memberCannotForgeAsAnotherMember() {
        if (!gv2Up()) return
        val g = group(3) // 0 = victim sender, 1 = forger, 2 = recipient
        val forger = 1
        // Every member derives every sender's chain from the group secret, so the forger knows
        // sender 0's MK(0); emulated here with a copy of sender 0's chain.
        val ck0 = GroupV2ChainState.deserialize(g.chains[0].serialize())!!.nextSend()!!.mk
        val aad = "RG2M".encodeToByteArray() + GV2_GID + byteArrayOf(1) + GroupV2Wire.u32(1) + byteArrayOf(0) + GroupV2Wire.u32(0L)
        val ct = aesGcmEncrypt(padMessage(GroupV2Wire.encodeMessagePlain(1, 1L, "forged".encodeToByteArray())!!), ck0, aad)
        // The forger can only make a tag with ITS pair key toward 2, not sender 0's.
        val forgerTag = GroupV2Crypto.messageTag(g.caches[forger].get(g.peers[2].pub)!!.tagKey, GV2_GID, 1, 0, 0L, ct)!!
        val blob = GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(1, 0, 0L,
            listOf(GroupV2SlotTag(1, ByteArray(16)), GroupV2SlotTag(2, forgerTag)), ct))!!
        val before = g.chains[2].serialize()
        val r = open(g, 2, blob) as GroupV2OpenResult.Drop
        assertEquals(GroupV2DropReason.BAD_TAG, r.reason)
        assertTrue(before.contentEquals(g.chains[2].serialize()), "state touched by a bad tag")
        // The genuine first message from 0 still opens for 2 (counter 0 not burnt).
        assertTrue(open(g, 2, send(g, 0, "real")) is GroupV2OpenResult.Message)
    }

    /**
     * Every single-byte flip is dropped by at least one recipient (each checks only its OWN tag,
     * so a flip in another recipient's tag is caught by that recipient); a recipient that drops
     * keeps its chain state byte-identical; a recipient that opens gets the original plaintext.
     */
    @Test
    fun message_everySingleByteFlip_rejected_andStateUnchanged() {
        if (!gv2Up()) return
        val g = group(3)
        val blob = send(g, 0, "tamper me")
        val snap = listOf(1, 2).associateWith { g.chains[it].serialize() }
        for (i in blob.indices) {
            val t = blob.copyOf()
            t[i] = (t[i].toInt() xor 0x01).toByte()
            var anyRejected = false
            for (to in listOf(1, 2)) {
                val fresh = GroupV2ChainState.deserialize(snap.getValue(to))!!
                val r = GroupV2Crypto.openMessage(GV2_GID, t, fresh, g.caches[to], 0L)
                if (r is GroupV2OpenResult.Message) {
                    assertEquals("tamper me", r.payload.decodeToString(), "flip at $i changed the plaintext")
                } else {
                    anyRejected = true
                    assertTrue(snap.getValue(to).contentEquals(fresh.serialize()), "flip at $i changed state of $to")
                }
            }
            assertTrue(anyRejected, "flip at $i opened for every recipient")
        }
        assertTrue(open(g, 1, blob) is GroupV2OpenResult.Message)
        assertTrue(open(g, 2, blob) is GroupV2OpenResult.Message)
    }

    @Test
    fun message_tagListMustNameExactlyTheOtherMembers() {
        if (!gv2Up()) return
        val g = group(3)
        val blob = send(g, 0, "x")
        val mb = GroupV2Wire.decodeMessageBlob(blob)!!
        val dropped = GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(mb.version, mb.senderSlot, mb.counter, mb.tags.filter { it.slot == 1 }, mb.ciphertext))!!
        assertEquals(GroupV2DropReason.BAD_TAG, (open(g, 1, dropped) as GroupV2OpenResult.Drop).reason)
        val noOwn = GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(mb.version, mb.senderSlot, mb.counter, mb.tags.filter { it.slot == 2 }, mb.ciphertext))!!
        assertEquals(GroupV2DropReason.BAD_TAG, (open(g, 1, noOwn) as GroupV2OpenResult.Drop).reason)
    }

    @Test
    fun message_newerVersion_needsRoster_unknownSender_dropped() {
        if (!gv2Up()) return
        val g = group(2)
        val blob = send(g, 0, "x")
        val mb = GroupV2Wire.decodeMessageBlob(blob)!!
        val newer = GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(2, mb.senderSlot, mb.counter, mb.tags, mb.ciphertext))!!
        assertEquals(2, (open(g, 1, newer) as GroupV2OpenResult.NeedRoster).version)
        val stranger = GroupV2Wire.encodeMessageBlob(GroupV2MessageBlob(1, 9, mb.counter, mb.tags, mb.ciphertext))!!
        assertEquals(GroupV2DropReason.NOT_MEMBER, (open(g, 1, stranger) as GroupV2OpenResult.Drop).reason)
        assertEquals(GroupV2DropReason.MALFORMED, (open(g, 1, ByteArray(10)) as GroupV2OpenResult.Drop).reason)
    }

    // ------------------------------------------------------- truncation safety

    @Test
    fun truncation_atEveryOffset_neverThrows() {
        if (!gv2Up()) return
        val g = group(3)
        val msg = send(g, 0, "truncate")
        val roster = gv2Seal(g.peers[0], 2, g.peers, cap = GV2_CAP, adminSlot = 1).blob
        for (n in 0 until msg.size) {
            val p = msg.copyOf(n)
            assertNull(GroupV2Wire.decodeMessageBlob(p))
            assertFalse(open(g, 1, p) is GroupV2OpenResult.Message)
        }
        for (n in 0 until roster.size) {
            val p = roster.copyOf(n)
            assertNull(GroupV2Wire.decodeRosterBlob(p))
            assertTrue(gv2Accept(g.peers[1], p, g.peers[0].pub, 1) is GroupV2RosterResult.Rejected)
        }
        // Extension by one byte is rejected too.
        assertNull(GroupV2Wire.decodeMessageBlob(msg + byteArrayOf(0)))
        assertNull(GroupV2Wire.decodeRosterBlob(roster + byteArrayOf(0)))
    }

    // ------------------------------------------------------------ size limits

    @Test
    fun size_64memberRosterWith8Handoffs_fits() {
        if (!gv2Up()) return
        val peers = (0 until 64).map {
            val kp = x25519GenerateKeypair()
            Gv2Peer(it, kp.privateKey, kp.publicKey, "n".repeat(96))
        }
        val mem = peers.map { it.member() }
        var list: List<GroupV2HandoffRecord> = emptyList()
        for (k in 0 until 8) {
            val r = GroupV2Crypto.createHandoffRecord(GV2_GID, k + 2, peers[k].priv, peers[k].pub, k, k + 1, peers[k + 1].pub, mem)!!
            assertEquals(63, r.tags.size)
            list = GroupV2Crypto.appendHandoff(list, r)!!
        }
        val sealed = gv2SealOrNull(GV2_GID, 10, peers[8].priv, peers[8].pub, 8, 9, "x".repeat(256), mem, GV2_CAP, list, 1L)!!
        println("GV2 SIZE roster(64 members, 8 hand-offs, max name, cap) = ${sealed.blob.size}")
        assertTrue(sealed.blob.size <= 49_152, "roster ${sealed.blob.size}")
        gv2Accepted(gv2Accept(peers[63], sealed.blob, peers[8].pub, 9))
    }

    @Test
    fun size_textTo63Recipients_1000chars_fits() {
        if (!gv2Up()) return
        val g = group(64)
        val text = "😀".repeat(1000) // 1 000 four-byte characters (worst case UTF-8)
        val blob = send(g, 0, text)
        println("GV2 SIZE message(63 recipients, 1000 x 4-byte chars) = ${blob.size}")
        assertTrue(blob.size <= 16_384, "message ${blob.size}")
        assertEquals(text, (open(g, 63, blob) as GroupV2OpenResult.Message).payload.decodeToString())
    }

    @Test
    fun seal_refusesOversizePayload() {
        if (!gv2Up()) return
        val g = group(2)
        assertEquals(GroupV2SealResult.TooLarge,
            GroupV2Crypto.sealMessage(GV2_GID, g.chains[0], g.caches[0], 1, 1L, ByteArray(20_000) { 'a'.code.toByte() }))
        // No counter was burnt.
        assertEquals(0L, g.chains[0].chainPosition(1, 0))
    }

    private companion object {
        const val PIN_PAIR_K = "4f194ddfb19f9aadb6fc19a009acbf6c61754ce2a430f117d14fba49150d0798"
        const val PIN_KWRAP = "cbd7605b698e958315bd1d29f9e18a58efa7b287c20150f946fcff621710aa0d"
        const val PIN_KTAG = "b8bff7efc2ddaa6a7659f18ae6005b72869d551c280712af205e8444afba7c8b"
        const val PIN_KHO = "ca5100f6a6c7bc5c4021200c2f0cbc50271f572deffebdff547d843055328f83"
        const val PIN_PAIR_SELF = "51991de73b2337b832ec03f6cf6110c76e3ca7a12f5356a2c216a2308b68e2c2"
        const val PIN_CK0 = "7846b7c9a6472b99de634231b27a51fccc0fc87b0cfba1b42ff194c32fa52447"
        const val PIN_MK0 = "554f1b399554661ee2cc5018bd15c994659a5ed750b76829c6271d4fa9d97402"
        const val PIN_CK1 = "beeae892a8521e6f79c41705a6efe2af0c1ae250216937ca58c2b363cc73cd61"
        const val PIN_HANDOFF_TAG = "9954f2e52f67a83c500cdaa9c4cdafbb"
        const val PIN_MESSAGE_TAG = "2c0a5900df7288fafa667c62d68065e9"
        const val PIN_ROSTER_BLOB_V8 =
            "524732520800000001008520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a02001b455973" +
            "3fdb3dbe1b9d020e0652fb808a8b8bab3212c9a54064319c57bf78aa3e180d80a833f8387b9eea3e59553560f938541d" +
            "7046873ce3356cf101fa389683a7f45df240a4ba213bafb876e50b554999fe58093070c80fc89f76b1075f5cad92080d" +
            "ca39be8c949d02bd2056d7fd8631e41e110dd7698f0000009335d64e47f01563e8e3d26b5824cb2c44b9d89ac46826b1" +
            "0cd76a554867461824555fc07e18e507ff08c761dbed8d4c6e233862b9e9574515572ff2170874957c4208c814a57bf1" +
            "e5057f00cf5e45ed32a574412b317fae2f978e51589bf14aeb33aaff7bd55a6a8c910d898f42c80eb9994d32f22ebe86" +
            "dd8f2a15daa546920a33a6184eec9350d64e94e085ee872ecb2c1d0d"
        const val PIN_KWRAP_AB = "cbd7605b698e958315bd1d29f9e18a58efa7b287c20150f946fcff621710aa0d"
        const val PIN_T0_B = "20fddf90b118b0e6c388b11a34ae06d9f5aefd751116b3d7581ded904fabf2d2"
        const val PIN_T1_B = "9b2ee30863992e4e2572fbac88340647914501d354d288df1be14a53cc83d9c2"
        const val PIN_WRAPKEY_B_V1 = "249f5d7c63a35931ba6da67f641f9f26fbd59f97fd2e4c862769fbb3deb3a5de"
        /** Bob's stored group record after installing PIN_ROSTER_BLOB_V8 (format 8). */
        const val PIN_RECORD_V8 =
            "UkcyRwgAIEFBRUNBd1FGQmdjSUNRb0xEQTBPRHhBUkVoTVVGUllYAAFdqwh+YkqKS3nhf4uDgA7mbzuxKSYYtv0cL4sn/4jg" +
            "696e2317fcG001thwuzkNTc/g0PIW3hnTa38fhRviCtPACtCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hC" +
            "d2NIQndjAQAgQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0NDQ0MBACtCd2NIQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2NI" +
            "QndjSEJ3Y0hCd2NIQndjAIUg8AmJMKdUdIt93LQ+91oNvzoNJjga9OukqY6qm05qAAAAAAZQaW5uZWQAAAABAgCFIPAJiTCn" +
            "VHSLfdy0PvdaDb86DSY4GvTrpKmOqptOagHentt9e33BtNNbYcLs5DU3P4NDyFt4Z02t/H4Ub4grTwABAAljb250YWN0LWEA" +
            "AAAAAAAABQAAAAAAAAAGAAIAAAAAAYUg8AmJMKdUdIt93LQ+91oNvzoNJjga9OukqY6qm05qAAljb250YWN0LWEAAAAAAAAA" +
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB3p7bfXt9wbTTW2HC7OQ1Nz+D" +
            "Q8hbeGdNrfx+FG+IK08AAAACferSCmwwieZVb3aoqTwER7aXokkaCg3q/89vgBXvOEUAAAAArFJHMlMBAQEAAAAB////////" +
            "//8CAIUg8AmJMKdUdIt93LQ+91oNvzoNJjga9OukqY6qm05qAQAAAAAAAAAAKwKuJu4IgjgFbWXMaY5x4/9kGMqhHAhnVQ98" +
            "P0h2ih0AAAHentt9e33BtNNbYcLs5DU3P4NDyFt4Z02t/H4Ub4grTwEAAAAAAAAAAHiuEfvNSjxMLOzZDTqa32qJTOrf7jSl" +
            "50Lo2owg2jKtAAA="
        const val PIN_MESSAGE_BLOB =
            "5247324d010000000100000000000101337d82759cbfe2585a0e520120d4ea45259d59d68d546bda6cb6ecf4e528ac72" +
            "caa4f900e4669ce42c8caff5dccdc54add6e045c7d5c19892a17c859edd008a91b9c17a16a812805aa0ce04f028d9588" +
            "9221dd326bbfd59716bd12b49d1425e8dc8655fe9e114165752f19dc151e71d7580978d1cffd1b9e318c13bd1abd79fd" +
            "612a7537180b96956e92ffdc19679347abf15cbe0ba7534747b0a3e66d4d779d5b464b3f8abc6270c47d39a37c6e0734" +
            "ab8774d43dbfc651e4c8708e6d4fe8558d14cf7c5b758475c56eb978819cacf9ded02ecf7ddb0fb07c4bddde57b78a94" +
            "f743fb315c6922217973f33a529c8d821b1d4387a8f21188df17de92a4ec1315f645491ceabd9384028af8a12509d873" +
            "fd25734221b01b21ed00785576ab77e8076a1ece19d878861ab0ee29"
    }
}
