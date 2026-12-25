package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The v3 `"ek"` field of the pairing code (docs/ratchet-bootstrap-plan.md §4.1), and the
 * 3.0 `"h"` field (build spec 3.2, required; a code without it is rejected):
 * appended after `rv` in both shapes; presence is the capability; a malformed,
 * low-order or reflected key rejects the code (the existing "invalid code" null);
 * absence is never a rejection; the store build's parser accepts a code carrying it.
 * The original builders stay byte-identical (PairingPayloadTest pins them).
 */
class PairingPayloadV3Test {

    private val inbox = "i".repeat(32)
    private val cib = "c".repeat(32)
    private val wcap = "w".repeat(43)
    private val cwcap = "x".repeat(43)
    private val secretB64 = encodeBase64(ByteArray(32) { it.toByte() })
    // Fixed, non-low-order 32-byte values: the codec never needs a real keypair, so
    // these tests also run where no X25519 bridge is registered (the bare iOS runner).
    private val myEk = encodeBase64Url(ByteArray(32).also { it[0] = 9 })              // the base point
    private val peerEk = encodeBase64Url(ByteArray(32) { (it * 7 + 3).toByte() })

    // The ML-KEM key hashes (`h`, 3.0): any 32 bytes for the codec.
    private val myH = encodeBase64Url(ByteArray(32) { (it * 5 + 1).toByte() })
    private val peerH = encodeBase64Url(ByteArray(32) { (it * 11 + 2).toByte() })

    private fun secretOnly(ek: String = peerEk, h: String = peerH) = PairingPayload.buildSecretOnlyV3(secretB64, ek, h)
    private fun full(ek: String = peerEk, h: String = peerH) = PairingPayload.buildFullV3(inbox, wcap, cib, cwcap, secretB64, ek, h)

    /** The code with its `ek` value replaced by [raw] (a JSON literal, so non-strings can be tested); `h` stays well-formed. */
    private fun withEk(raw: String) = PairingPayload.buildSecretOnly(secretB64).dropLast(1) + ",\"ek\":$raw,\"h\":\"$peerH\"}"

    /** The code with its `h` value replaced by [raw] (a JSON literal); `ek` stays well-formed. */
    private fun withH(raw: String) = PairingPayload.buildSecretOnly(secretB64).dropLast(1) + ",\"ek\":\"$peerEk\",\"h\":$raw}"

    // --- build ---

    @Test
    fun ekAndHAreAppendedAfterRv_inBothShapes_andTheRestIsByteIdentical() {
        val tail = ",\"ek\":\"$peerEk\",\"h\":\"$peerH\"}"
        assertEquals(PairingPayload.buildSecretOnly(secretB64).dropLast(1) + tail, secretOnly())
        assertEquals(PairingPayload.buildFull(inbox, wcap, cib, cwcap, secretB64).dropLast(1) + tail, full())
        assertTrue(secretOnly().indexOf("\"rv\"") < secretOnly().indexOf("\"ek\""))
        assertTrue(secretOnly().indexOf("\"ek\"") < secretOnly().indexOf("\"h\""))
    }

    /**
     * Sizes: ids 32, caps 43, the secret 44 (standard base64 of 32 bytes), `ek` 43, `h`
     * 43 (each field adds 50 bytes with its name and quotes). 3.0 codes: 167 and 358
     * bytes. Byte-mode QR capacities: EC L v7 154 / v8 192; EC M v8 152 / v9 180. So `h`
     * moves the secret-only code L v6→v8 (Android) and M v7→v9 (iOS). The full code no
     * longer carries the 2.0 group pair (`gib`/`gwcap`, 95 bytes), so it is 95 bytes
     * shorter than the 453 of the build before.
     * Both platforms pick the version from the content.
     */
    @Test
    fun codeSizes_matchThePlan() {
        assertEquals(66, PairingPayload.buildSecretOnly(secretB64).encodeToByteArray().size)
        assertEquals(167, secretOnly().encodeToByteArray().size)
        assertEquals(257, PairingPayload.buildFull(inbox, wcap, cib, cwcap, secretB64).encodeToByteArray().size)
        assertEquals(358, full().encodeToByteArray().size)
        assertFalse(full().contains("\"gib\"") || full().contains("\"gwcap\""), "3.0 builds no group pair")
    }

    @Test
    fun aMalformedKeyOrHashIsNeverBuilt() {
        var threw = false
        try { PairingPayload.buildSecretOnlyV3(secretB64, "short", peerH) } catch (_: IllegalArgumentException) { threw = true }
        assertTrue(threw)
        threw = false
        try { PairingPayload.buildSecretOnlyV3(secretB64, peerEk, "short") } catch (_: IllegalArgumentException) { threw = true }
        assertTrue(threw)
    }

    // --- parse: present / absent ---

    @Test
    fun presentEk_parsesInBothShapes() {
        for (raw in listOf(secretOnly(), full())) {
            val scan = assertNotNull(PairingPayload.parse(raw, null, null, false, myEk, myH))
            assertEquals(peerEk, scan.ephemeralPubB64)
            assertEquals(peerH, scan.kemPkHashB64)
            assertTrue(scan.roleRuleV2)
        }
        // A 2.0 code still carries the group pair: it parses, and the pair is ignored
        // (PairingScan has no field for it any more), also a malformed or half pair.
        val withGrp = full().dropLast(1) + ",\"gib\":\"${"g".repeat(32)}\",\"gwcap\":\"${"y".repeat(43)}\"}"
        val scan = assertNotNull(PairingPayload.parse(withGrp, null, null, true, myEk, myH))
        assertEquals(inbox, scan.inboxId); assertEquals(cib, scan.ctlInboxId)
        assertNotNull(PairingPayload.parse(full().dropLast(1) + ",\"gib\":\"nope\"}", null, null, true, myEk, myH))
    }

    @Test
    fun absentEk_withH_parses_andTheSaveRefusesItAsOlder() {
        // `ek` is still optional in the codec (PairingSession.save answers OLDER_REFUSED).
        val noEk = PairingPayload.buildSecretOnly(secretB64).dropLast(1) + ",\"h\":\"$peerH\"}"
        val scan = assertNotNull(PairingPayload.parse(noEk, null, null, false, myEk, myH))
        assertNull(scan.ephemeralPubB64)
    }

    // --- `h` (3.0): required ---

    @Test
    fun aCodeWithoutH_theTwoPointOhForm_parsesWithNoHash_soTheSaveCanAnswerOlder() {
        val twoPointOh = listOf(
            PairingPayload.buildSecretOnly(secretB64),
            PairingPayload.buildSecretOnly(secretB64).dropLast(1) + ",\"ek\":\"$peerEk\"}",
            PairingPayload.buildFull(inbox, wcap, cib, cwcap, secretB64).dropLast(1) + ",\"ek\":\"$peerEk\"}",
            "{\"inbox\":\"$inbox\",\"wcap\":\"$wcap\",\"secret\":\"$secretB64\"}",
        )
        // Well-formed in the old layout: not "invalid code". PairingSession.save refuses it
        // as OLDER_REFUSED (no pairing is made without `h`; PairingSessionTest).
        for (raw in twoPointOh) {
            assertNull(assertNotNull(PairingPayload.parse(raw, null, null, false), "4-argument parse").kemPkHashB64)
            assertNull(assertNotNull(PairingPayload.parse(raw, null, null, false, myEk), "5-argument parse").kemPkHashB64)
            assertNull(assertNotNull(PairingPayload.parse(raw, null, null, false, myEk, myH), "6-argument parse").kemPkHashB64)
        }
    }

    @Test
    fun malformedH_rejectsTheCode() {
        val bad = listOf(
            "\"\"", "\"short\"", "\"${peerH}A\"", "\"${peerH.dropLast(1)}\"", "\"${peerH.dropLast(1)}=\"",
            "\"+${peerH.drop(1)}\"", "\"${peerH.dropLast(1)}B\"", "12345", "true", "null",
        )
        for (b in bad) {
            assertNull(PairingPayload.parse(withH(b), null, null, false, myEk, myH), "h=$b must reject")
            assertNull(PairingPayload.parse(withH(b), null, null, false), "h=$b must reject in the 4-argument parse too")
        }
        assertNotNull(PairingPayload.parse(withH("\"$peerH\""), null, null, false, myEk, myH))
    }

    @Test
    fun echoedOwnH_rejectsTheCode() {
        assertNull(PairingPayload.parse(secretOnly(h = myH), null, null, false, myEk, myH))
        // Without our own hash the echo cannot be checked.
        assertNotNull(PairingPayload.parse(secretOnly(h = myH), null, null, false, myEk))
    }

    // --- parse: rejections (the whole code) ---

    @Test
    fun malformedEk_rejectsTheCode() {
        val bad = listOf(
            "\"\"", "\"short\"", "\"${peerEk}A\"", "\"${peerEk.dropLast(1)}\"",
            "\"${peerEk.dropLast(1)}=\"",                       // padding
            "\"+${peerEk.drop(1)}\"", "\"/${peerEk.drop(1)}\"",   // standard-base64 alphabet
            "\"${peerEk.dropLast(1)}B\"",                        // non-canonical tail (low bits set)
            "12345", "true", "null",
        )
        for (b in bad) {
            assertNull(PairingPayload.parse(withEk(b), null, null, false, myEk), "ek=$b must reject")
            assertNull(PairingPayload.parse(withEk(b), null, null, false), "ek=$b must reject in the 4-argument parse too")
        }
    }

    @Test
    fun aNonScalarEk_neverParsesAsV3() {
        // The depth-1 scanner may drop or reject a nested value; either way it must
        // never yield a v3 scan.
        for (b in listOf("{\"a\":\"b\"}", "[\"x\"]")) {
            assertNull(PairingPayload.parse(withEk(b), null, null, false, myEk)?.ephemeralPubB64, "ek=$b")
        }
    }

    private val lowOrderHex = listOf(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )

    @Test
    fun lowOrderEk_rejectsTheCode_withAndWithoutBit255() {
        for (h in lowOrderHex) {
            val p = ByteArray(32) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
            for (pt in listOf(p, p.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() })) {
                val ek = encodeBase64Url(pt)
                assertNull(PairingPayload.parse(withEk("\"$ek\""), null, null, false, myEk), "low-order $h")
                assertNull(PairingPayload.parse(withEk("\"$ek\""), null, null, false), "low-order $h (4-arg)")
            }
        }
    }

    @Test
    fun echoedOwnEk_rejectsTheCode_bit255Ignored() {
        assertNull(PairingPayload.parse(secretOnly(ek = myEk), null, null, false, myEk))
        val mine = PairingPayload.decodeEphemeralKey(myEk)!!
        val flipped = encodeBase64Url(mine.copyOf().also { it[31] = (it[31].toInt() xor 0x80).toByte() })
        assertNull(PairingPayload.parse(secretOnly(ek = flipped), null, null, false, myEk))
        // Without our own key (the 4-argument parse) the echo cannot be checked.
        assertNotNull(PairingPayload.parse(secretOnly(ek = myEk), null, null, false))
    }

    @Test
    fun ekCannotRelaxAnyOtherRule() {
        assertNull(PairingPayload.parse(full(), null, mySecretB64 = secretB64, requireFull = true, myEphemeralPubB64 = myEk))
        assertNull(PairingPayload.parse(secretOnly(), null, null, requireFull = true, myEphemeralPubB64 = myEk))
    }

    // --- an older build's parser ---

    @Test
    fun theStoreBuildParser_acceptsOurV3Codes_ignoringEk() {
        val old1 = assertNotNull(StoreBuildPairingParser.parse(secretOnly(), null, null, false))
        assertNull(old1.inboxId); assertEquals(secretB64, old1.secretB64); assertTrue(old1.roleRuleV2)
        assertNull(old1.ephemeralPubB64, "an older build never sees the key")
        val old2 = assertNotNull(StoreBuildPairingParser.parse(full(), null, null, true))
        assertEquals(inbox, old2.inboxId); assertEquals(cib, old2.ctlInboxId)
        assertEquals(secretB64, old2.secretB64)
    }

    @Test
    fun decodeEphemeralKey_roundTrips() {
        if (!x25519Up()) return
        val k = x25519GenerateKeypair().publicKey
        assertTrue(PairingPayload.decodeEphemeralKey(encodeBase64Url(k))!!.contentEquals(k))
    }
}
