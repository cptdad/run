package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The stored ratchet state a 2.0 app wrote (versions 1-3) and the shared primitives.
// 3.0 runs only RAT2, but it still READS every older state: the upgrade in place and
// a 2.0 move bundle start from one. The 2.0 histories here are made with the test-side
// 2.0 engine (support/Rat1Sim). Pure: no device, no relay, no vault.
// ---------------------------------------------------------------------------
class DoubleRatchetTest {

    /** A v3 (2.0) pairing as the test-side 2.0 engine drives it: (alice, bob). */
    private fun pair(): Pair<Rat1Sim, Rat1Sim> {
        val p = V3PairingFixture.pair()
        return Rat1Sim(p.alice.ratchet) to Rat1Sim(p.bob.ratchet)
    }

    private fun msg(s: String) = s.encodeToByteArray()
    private fun str(b: ByteArray) = b.decodeToString()

    @Test
    fun headerEncodeDecodeRoundTrips() {
        val pub = generateSecureRandom(32)
        val h = RatchetHeader(pub, pn = 0x01020304, n = 0x0A0B0C0D)
        val back = RatchetHeader.decode(h.encode())
        assertContentEquals(pub, back.dhPub)
        assertEquals(0x01020304, back.pn)
        assertEquals(0x0A0B0C0D, back.n)
    }

    @Test
    fun deserialize_rejectsCorruptBlob() {
        assertFailsWith<IllegalArgumentException> { DoubleRatchet.deserialize(byteArrayOf(9, 0)) }  // bad version
        assertFailsWith<IllegalArgumentException> { DoubleRatchet.deserialize(ByteArray(0)) }         // empty
        // a TRUNCATED blob must fail as a clean
        // IllegalArgumentException (the bounds guard), NOT an IndexOutOfBounds
        // crash (which SIGABRTs iOS); trailing garbage must be rejected too.
        val valid = pair().second.state.serialize()
        assertFailsWith<IllegalArgumentException> {
            DoubleRatchet.deserialize(valid.copyOfRange(0, valid.size - 3))   // truncated
        }
        assertFailsWith<IllegalArgumentException> {
            DoubleRatchet.deserialize(valid + byteArrayOf(1, 2, 3))            // trailing bytes
        }
        // an UNKNOWN flag bit (only 0x1/0x2/0x4 defined) is rejected.
        assertFailsWith<IllegalArgumentException> {
            DoubleRatchet.deserialize(valid.copyOf().also { it[1] = (it[1].toInt() or 0x08).toByte() })
        }
        DoubleRatchet.deserialize(valid)   // the same valid blob still restores (no regression)
    }

    @Test
    fun serialize_roundTripsDhRecvSteps() {
        if (!x25519Up()) return
        val (alice, bob) = pair()
        bob.receive(alice.encrypt(msg("a0")))
        alice.receive(bob.encrypt(msg("b0")))
        bob.receive(alice.encrypt(msg("a1")))
        val steps = bob.state.receivingStepCount()
        assertTrue(steps >= 1)
        assertEquals(steps, DoubleRatchet.deserialize(bob.state.serialize()).receivingStepCount(),
            "dhRecvSteps must survive serialize → deserialize")
    }

    @Test
    fun deserialize_v1Blob_defaultsToTwoReceivingSteps() {
        if (!x25519Up()) return
        val bob = pair().second.state                       // fresh Bob, dhRecvSteps = 0
        val v2 = bob.serialize()
        // A pre-counter v1 blob: version byte → 1, no trailing 4-byte dhRecvSteps int. It
        // predates the counter and reads as an established conversation (2 steps).
        val v1 = v2.copyOf(v2.size - 4).also { it[0] = 1 }
        assertEquals(2, DoubleRatchet.deserialize(v1).receivingStepCount())
    }

    // -- Skipped message keys of a stored 2.0 state --------
    //
    // A persisted creation stamp (SER_VERSION 3), a 24 h age-out evaluated on every
    // load, and the current cap applied to an older, larger store.

    private val T0 = 1_700_000_000_000L   // fixed "now" for the clock seam

    private fun readIntBE(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or (b[off + 3].toInt() and 0xFF)

    private fun writeIntBE(b: ByteArray, off: Int, v: Int) {
        b[off] = (v ushr 24).toByte(); b[off + 1] = (v ushr 16).toByte()
        b[off + 2] = (v ushr 8).toByte(); b[off + 3] = v.toByte()
    }

    /** Byte offset of the skipped-key COUNT in a serialized ratchet. Layout:
     *  ver(1) flags(1) root(32) priv(32) pub(32) [remote(32)] [sendCk(32)] [recvCk(32)]
     *  sN(4) rN(4) pN(4) skCount(4) entries… dhRecvSteps(4). */
    private fun skippedCountOffset(blob: ByteArray): Int {
        val flags = blob[1].toInt() and 0xFF
        var o = 98
        if (flags and 0x1 != 0) o += 32
        if (flags and 0x2 != 0) o += 32
        if (flags and 0x4 != 0) o += 32
        return o + 12   // sendN, recvN, prevSendN
    }

    private fun skippedCount(blob: ByteArray): Int = readIntBE(blob, skippedCountOffset(blob))

    /**
     * Down-convert a v3 blob to the PREVIOUS on-disk format (v2): drop the 8-byte
     * per-entry creation stamp and set the version byte. Models a ratchet persisted by
     * the build that shipped before the age-out, which must still load.
     */
    private fun downgradeToV2(v3: ByteArray): ByteArray {
        var o = skippedCountOffset(v3)
        val count = readIntBE(v3, o); o += 4
        val headLen = o
        val out = ByteArray(headLen + count * 68 + 4)
        v3.copyInto(out, 0, 0, headLen)
        out[0] = 2
        var src = headLen
        var dst = headLen
        repeat(count) {
            v3.copyInto(out, dst, src, src + 68)   // pub(32) ‖ n(4) ‖ mk(32)
            src += 76                              // …skipping the 8-byte stamp
            dst += 68
        }
        v3.copyInto(out, dst, src, src + 4)        // dhRecvSteps
        return out
    }

    @Test
    fun skippedKey_agesOutOnLoad_butADelayedMessageInsideTheWindowStillDecrypts() {
        if (!x25519Up()) return
        val (alice, bob) = pair()
        val m0 = alice.encrypt(msg("m0"))
        val m1 = alice.encrypt(msg("m1"))
        // Relay withholds m0 and delivers m1 → m0's key is cached.
        assertEquals("m1", str(bob.receive(m1)))
        // Re-stamp the cached key at T0 (the test-side engine stamps with the real clock).
        val blob = DoubleRatchet.deserialize(downgradeToV2(bob.state.serialize()), nowMs = { T0 }).serialize()
        assertEquals(1, skippedCount(blob))
        assertEquals(3, blob[0].toInt(), "a persist of a state without RAT2 fields is SER_VERSION 3")

        // Inside the window: the delayed message still opens.
        val inWindow = DoubleRatchet.deserialize(blob, nowMs = { T0 + DoubleRatchet.SKIPPED_KEY_TTL_MS - 1 })
        assertEquals(1, skippedCount(inWindow.serialize()))
        assertEquals("m0", str(Rat1Sim(inWindow).receive(m0)))

        // Past the window: the key is dropped (and zeroed) on load.
        val expired = DoubleRatchet.deserialize(blob, nowMs = { T0 + DoubleRatchet.SKIPPED_KEY_TTL_MS })
        assertEquals(0, skippedCount(expired.serialize()), "an expired skipped key must not persist")
        assertTrue(expired.droppedExpiredSkippedOnLoad())
    }

    @Test
    fun deserialize_previousSerVersions_readSkippedKeys_andStampThemAtLoad() {
        if (!x25519Up()) return
        val (alice, bob) = pair()
        val m0 = alice.encrypt(msg("m0"))
        val m1 = alice.encrypt(msg("m1"))
        assertEquals("m1", str(bob.receive(m1)))

        val v2 = downgradeToV2(bob.state.serialize())
        assertEquals(2, v2[0].toInt())
        assertEquals(1, skippedCount(v2))
        // v1 = v2 without the trailing dhRecvSteps int (the older format).
        val v1 = v2.copyOf(v2.size - 4).also { it[0] = 1 }

        // Both legacy formats still load AND keep the cached key: an existing vault must
        // never lose its cache on upgrade.
        assertEquals("m0", str(Rat1Sim(DoubleRatchet.deserialize(v2, nowMs = { T0 })).receive(m0)))
        assertEquals(1, skippedCount(DoubleRatchet.deserialize(v1, nowMs = { T0 }).serialize()))

        // Migrate-on-write: the next persist is v3 with the entry stamped at LOAD time,
        // so the window starts at the upgrade rather than being unbounded or instant.
        val migrated = DoubleRatchet.deserialize(v2, nowMs = { T0 }).serialize()
        assertEquals(3, migrated[0].toInt())
        assertEquals(1, skippedCount(migrated))
        assertEquals(1, skippedCount(
            DoubleRatchet.deserialize(migrated, nowMs = { T0 + DoubleRatchet.SKIPPED_KEY_TTL_MS - 1 }).serialize()))
        assertEquals(0, skippedCount(
            DoubleRatchet.deserialize(migrated, nowMs = { T0 + DoubleRatchet.SKIPPED_KEY_TTL_MS }).serialize()))
    }

    @Test
    fun deserialize_legacyOverCapSkippedStore_isAcceptedAndTrimmed_neverRejected() {
        // A vault written by the previous build may legitimately hold up to the OLD
        // cap (1024). Rejecting it would make the state unreadable, so it is read and
        // TRIMMED instead.
        if (!x25519Up()) return
        val fresh = pair().second.state.serialize()
        val count = 400
        val headLen = skippedCountOffset(fresh) + 4     // through skCount
        val blob = ByteArray(headLen + count * 68 + 4)
        fresh.copyInto(blob, 0, 0, headLen)
        blob[0] = 2                                     // previous SER_VERSION
        writeIntBE(blob, headLen - 4, count)
        val pub = generateSecureRandom(32)
        var o = headLen
        repeat(count) { i ->
            pub.copyInto(blob, o); o += 32
            writeIntBE(blob, o, i); o += 4
            generateSecureRandom(32).copyInto(blob, o); o += 32
        }
        writeIntBE(blob, o, 2)                          // dhRecvSteps

        val migrated = DoubleRatchet.deserialize(blob, nowMs = { T0 }).serialize()
        assertEquals(DoubleRatchet.MAX_SKIPPED_STORE, skippedCount(migrated),
            "an over-cap legacy store must be trimmed to the current bound, not rejected")
        assertTrue(count <= DoubleRatchet.MAX_SKIPPED_STORE_LEGACY)
        // Beyond the LEGACY bound is still refused (a corrupt/hostile count).
        val absurd = blob.copyOf().also { writeIntBE(it, headLen - 4, DoubleRatchet.MAX_SKIPPED_STORE_LEGACY + 1) }
        assertFailsWith<IllegalArgumentException> { DoubleRatchet.deserialize(absurd) }
    }

    // -- kdfRk must zero the raw ECDH output it consumes ----

    @Test
    fun kdfRk_wipesConsumedDhOut_afterDerivation() {
        // kdfRk consumes a raw X25519 ECDH shared point (dhOut) as HKDF ikm and must
        // scrub it — AND only AFTER the HKDF read, so the derived keys are unchanged.
        val rootKey = generateSecureRandom(32)
        val dhOut = generateSecureRandom(32)
        val dhCopy = dhOut.copyOf()
        val (newRoot, chain) = DoubleRatchet.kdfRk(rootKey, dhOut)
        // (a) the consumed ECDH secret is zeroed in place (every alias, since Kotlin
        //     ByteArrays are shared by reference).
        assertTrue(dhOut.all { it == 0.toByte() }, "kdfRk must wipe the consumed dhOut")
        // (b) the wipe ran AFTER the HKDF read: recomputing KDF_RK from the ORIGINAL
        //     dhOut reproduces both outputs. A wipe-before-read regression would have
        //     derived from zeros and mismatched here. (kdfRk does not touch rootKey,
        //     so it is still valid as the salt.)
        val infoRoot = "run-dr-root-v1".encodeToByteArray()   // == DoubleRatchet.INFO_ROOT
        val expected = hkdfSha256(ikm = dhCopy, salt = rootKey, info = infoRoot, length = 64)
        assertContentEquals(expected.copyOfRange(0, 32), newRoot)
        assertContentEquals(expected.copyOfRange(32, 64), chain)
    }

    @Test
    fun workBudget_chargesAndRefundsAreAccountedExactly() {
        val budget = RatchetWorkBudget(maxDhSteps = 2, maxChainDerivations = 10)
        budget.beginAttempt()
        budget.chargeDhStep(); budget.chargeChainDerivations(4)
        assertEquals(1, budget.spentDhSteps()); assertEquals(4, budget.spentChainDerivations())
        budget.refundAttempt()
        assertEquals(0, budget.spentDhSteps()); assertEquals(0, budget.spentChainDerivations())
        // Non-positive charges are free (a zero-length skip is the common case).
        budget.chargeChainDerivations(0); budget.chargeChainDerivations(-5)
        assertEquals(0, budget.spentChainDerivations())
        // Ceilings are inclusive; the charge that would cross them is REFUSED, and
        // refused without tallying — an exhausted budget must make every further blob
        // free, not keep counting.
        budget.chargeChainDerivations(10)
        assertFailsWith<RatchetException> { budget.chargeChainDerivations(1) }
        assertFailsWith<RatchetException> { budget.chargeChainDerivations(1) }
        assertEquals(10, budget.spentChainDerivations())
        budget.chargeDhStep(); budget.chargeDhStep()
        repeat(3) { assertFailsWith<RatchetException> { budget.chargeDhStep() } }
        assertEquals(2, budget.spentDhSteps())
    }
}
