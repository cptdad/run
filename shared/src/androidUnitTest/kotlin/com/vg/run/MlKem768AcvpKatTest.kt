package com.vg.run

import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters
import java.io.File
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Pins Android's ML-KEM-768 (BouncyCastle behind the common MlKem768.kt layer) to:
 *  - the NIST ACVP ML-KEM-768 vectors of FIPS 203 (resources/mlkem/mlkem768-acvp.txt; source,
 *    commit and file hashes in resources/mlkem/README.md): keyGen, encapsulation, decapsulation
 *    with implicit rejection, and the encapsulation-key and decapsulation-key checks;
 *  - a round-3 Kyber-768 vector that must NOT match (the final standard changed key generation
 *    and the shared-secret derivation);
 *  - the checked-in interop vectors the iOS implementation will be held to
 *    (resources/mlkem/mlkem768-interop-bc.json), regenerated here and compared byte for byte.
 */
class MlKem768AcvpKatTest {

    // --- keyGen: seed d ‖ z → ek, dk ------------------------------------------------------

    @Test
    fun acvpKeyGen_seedGivesTheExpectedEncapsulationAndDecapsulationKeys() {
        val cases = acvp().getValue("keyGen")
        assertEquals(25, cases.size)
        for (tc in cases) {
            val seed = tc.hex("d") + tc.hex("z")
            val r = mlKem768KeyGenFromSeedForVectors(seed)
            if (r !is MlKem768KeyGenResult.Generated) fail("tcId ${tc["tcId"]}: refused ${(r as MlKem768KeyGenResult.Refused).reason}")
            assertEquals(tc["ek"], r.encapsulationKey.toHex(), "ek, tcId ${tc["tcId"]}")
            assertContentEquals(seed, r.seed, "seed form is d ‖ z, tcId ${tc["tcId"]}")
            // The expanded key BouncyCastle rebuilds from the seed is the vector's dk
            // (dk_PKE ‖ ek ‖ H(ek) ‖ z), so the seed form loses nothing.
            assertEquals(tc["dk"], expandedFromSeed(seed).toHex(), "dk, tcId ${tc["tcId"]}")
        }
    }

    // --- encapsulation: ek, m → c, K --------------------------------------------------------

    @Test
    fun acvpEncapsulation_givesTheExpectedCiphertextAndSecret() {
        val cases = acvp().getValue("encapsulation")
        assertEquals(25, cases.size)
        for (tc in cases) {
            val r = mlKem768EncapsWithRandomnessForVectors(tc.hex("ek"), tc.hex("m"))
            if (r !is MlKem768EncapsResult.Encapsulated) fail("tcId ${tc["tcId"]}: refused ${(r as MlKem768EncapsResult.Refused).reason}")
            assertEquals(tc["c"], r.ciphertext.toHex(), "c, tcId ${tc["tcId"]}")
            assertEquals(tc["k"], r.sharedSecret.toHex(), "k, tcId ${tc["tcId"]}")
        }
    }

    // --- decapsulation (expanded dk, as ACVP gives it) incl. implicit rejection ----------------

    @Test
    fun acvpDecapsulation_validAndModifiedCiphertexts() {
        val cases = acvp().getValue("decapsulation")
        assertEquals(10, cases.size)
        var rejected = 0
        for (tc in cases) {
            // The vectors carry the expanded 2400-byte key, which the app never stores; this
            // runs the exact BouncyCastle engine call the actual makes (MLKEMExtractor).
            val sk = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, tc.hex("dk"))
            val k = MLKEMExtractor(sk).extractSecret(tc.hex("c"))
            assertEquals(tc["k"], k.toHex(), "k, tcId ${tc["tcId"]} (${tc["reason"]})")
            if (tc["reason"] == "modified_ciphertext") {
                rejected++
                // Implicit rejection: K̄ = J(z ‖ c), z being the last 32 bytes of dk.
                val z = tc.hex("dk").copyOfRange(2400 - 32, 2400)
                assertEquals(tc["k"], shake256(z + tc.hex("c"), 32).toHex(), "J(z‖c), tcId ${tc["tcId"]}")
            }
        }
        assertEquals(5, rejected, "the vector set carries five modified-ciphertext cases")
    }

    @Test
    fun ourDecaps_fromTheSeedForm_matchesEncapsAndRejectsImplicitly() {
        // The same property through the app's own seed-form API, on the keyGen vectors' seeds.
        val keyGens = acvp().getValue("keyGen").take(5)
        for ((i, tc) in keyGens.withIndex()) {
            val seed = tc.hex("d") + tc.hex("z")
            val m = sha256("mlkem-kat-m-$i".encodeToByteArray())
            val enc = mlKem768EncapsWithRandomnessForVectors(tc.hex("ek"), m) as MlKem768EncapsResult.Encapsulated
            val dec = mlKem768Decaps(seed, enc.ciphertext) as MlKem768DecapsResult.Decapsulated
            assertContentEquals(enc.sharedSecret, dec.sharedSecret)
            val tampered = enc.ciphertext.copyOf().also { it[i * 7] = (it[i * 7].toInt() xor 0x01).toByte() }
            val rej = mlKem768Decaps(seed, tampered) as MlKem768DecapsResult.Decapsulated
            assertFalse(rej.sharedSecret.contentEquals(enc.sharedSecret))
            assertEquals(shake256(tc.hex("z") + tampered, 32).toHex(), rej.sharedSecret.toHex(), "J(z‖c') through the seed form")
        }
    }

    // --- encapsulation-key check (modulus) -------------------------------------------------------

    @Test
    fun acvpEncapsulationKeyCheck_commonCheckAndEncapsAgreeWithTheVectors() {
        val cases = acvp().getValue("encapsulationKeyCheck")
        assertEquals(10, cases.size)
        var invalid = 0
        for (tc in cases) {
            val valid = tc["valid"] == "true"
            val ek = tc.hex("ek")
            assertEquals(valid, mlKem768EncapsulationKeyCheck(ek), "check, tcId ${tc["tcId"]}")
            val r = mlKem768EncapsWithRandomnessForVectors(ek, ByteArray(32) { 7 })
            if (valid) {
                assertTrue(r is MlKem768EncapsResult.Encapsulated, "tcId ${tc["tcId"]}")
            } else {
                invalid++
                assertEquals(MlKemRefusal.ENCAPSULATION_KEY_CHECK_FAILED, (r as MlKem768EncapsResult.Refused).reason)
            }
            // BouncyCastle's own check agrees, so the platform layer could never diverge from it.
            val bcAccepts = try { MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, ek); true } catch (_: IllegalArgumentException) { false }
            assertEquals(valid, bcAccepts, "BouncyCastle check, tcId ${tc["tcId"]}")
        }
        assertTrue(invalid > 0)
    }

    // --- decapsulation-key check (hash) ------------------------------------------------------------

    @Test
    fun acvpDecapsulationKeyCheck_bouncyCastleRefusesAModifiedHash() {
        // The app keeps only the seed and rebuilds dk itself, so it never parses a foreign dk;
        // this pins that the engine underneath performs the FIPS 203 section 7.3 hash check.
        val cases = acvp().getValue("decapsulationKeyCheck")
        assertEquals(10, cases.size)
        for (tc in cases) {
            val accepts = try { MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, tc.hex("dk")); true } catch (_: IllegalArgumentException) { false }
            assertEquals(tc["valid"] == "true", accepts, "tcId ${tc["tcId"]}")
        }
    }

    // --- the round-3 draft must not match ------------------------------------------------------

    @Test
    fun round3Kyber768_doesNotMatchTheFinalStandard() {
        val v = parseFlat(resourceText("mlkem/kyber768-round3-count0.txt"))
        val drbg = NistKatDrbg(v.hex("seed"))
        val d = drbg.randomBytes(32)
        val z = drbg.randomBytes(32)
        val mPrime = drbg.randomBytes(32)
        val r3Pk = v.hex("pk")
        val r3SkTail = v.hex("skTail")
        // The DRBG is reproduced correctly: the round-3 secret key ends in H(pk) ‖ z.
        assertEquals(z.toHex(), r3SkTail.copyOfRange(32, 64).toHex())
        assertEquals(sha3_256(r3Pk).toHex(), r3SkTail.copyOfRange(0, 32).toHex())

        // Key generation: FIPS 203 hashes d ‖ k where round 3 hashed d alone, so the same d gives
        // a different key.
        val fips = mlKem768KeyGenFromSeedForVectors(d + z) as MlKem768KeyGenResult.Generated
        assertNotEquals(r3Pk.toHex(), fips.encapsulationKey.toHex())

        // Encapsulation: round 3 used m = H(m') and K = KDF(K̄ ‖ H(c)); FIPS 203 dropped both.
        // With m = H(m') the ciphertext is the same, the shared secret is not.
        val enc = mlKem768EncapsWithRandomnessForVectors(r3Pk, sha3_256(mPrime)) as MlKem768EncapsResult.Encapsulated
        assertEquals(v["ct"], enc.ciphertext.toHex())
        assertNotEquals(v["ss"], enc.sharedSecret.toHex())
        // ...and the difference is exactly the draft's extra KDF step.
        assertEquals(v["ss"], shake256(enc.sharedSecret + sha3_256(enc.ciphertext), 32).toHex())
    }

    // --- interop vectors for the iOS implementation -------------------------------------------

    @Test
    fun interopFixture_isExactlyWhatThisImplementationProduces() {
        val generated = MlKem768InteropFixture.generate()
        val path = File(repoRoot(), MlKem768InteropFixture.PATH)
        if (System.getenv("RUN_MLKEM_WRITE_INTEROP") == "1") path.writeText(generated)
        // A checkout that turns line ends into CR LF must not fail an otherwise equal file.
        assertEquals(path.readText().replace("\r\n", "\n"), generated, "regenerate with RUN_MLKEM_WRITE_INTEROP=1 only on purpose")
    }

    // --- helpers ---------------------------------------------------------------------------------

    private fun expandedFromSeed(seed: ByteArray): ByteArray {
        val sk = MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, seed)
        return sk.s + sk.publicKey + sk.hpk + sk.nonce
    }

    private fun Map<String, String>.hex(key: String): ByteArray = (this[key] ?: fail("missing $key")).hexToBytes()

    private fun acvp(): Map<String, List<Map<String, String>>> {
        val out = LinkedHashMap<String, MutableList<Map<String, String>>>()
        var section: String? = null
        var current: MutableMap<String, String>? = null
        fun flush() {
            val c = current ?: return
            out.getOrPut(section ?: fail("record before a section")) { mutableListOf() }.add(c)
            current = null
        }
        for (raw in resourceText("mlkem/mlkem768-acvp.txt").lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("#") -> {}
                line.isEmpty() -> flush()
                line.startsWith("[") -> { flush(); section = line.removeSurrounding("[", "]") }
                else -> {
                    val (k, v) = line.split(" = ", limit = 2)
                    (current ?: mutableMapOf<String, String>().also { current = it })[k] = v
                }
            }
        }
        flush()
        return out
    }

    private fun parseFlat(text: String): Map<String, String> =
        text.lineSequence().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }
            .associate { line -> line.split(" = ", limit = 2).let { it[0] to it[1] } }

    private fun resourceText(name: String): String {
        val stream = javaClass.classLoader?.getResourceAsStream(name)
            ?: fail("test resource $name not on the classpath")
        return stream.use { it.readBytes().decodeToString() }
    }

    /** The AES-256 CTR DRBG of the NIST PQC KAT generator (rng.c), to replay a round-3 .rsp seed. */
    private class NistKatDrbg(seed: ByteArray) {
        private var key = ByteArray(32)
        private var v = ByteArray(16)

        init { update(seed) }

        fun randomBytes(n: Int): ByteArray {
            val out = ByteArray(n)
            var i = 0
            while (i < n) {
                increment()
                val block = aes(v)
                val take = minOf(16, n - i)
                block.copyInto(out, i, 0, take)
                i += take
            }
            update(null)
            return out
        }

        private fun update(provided: ByteArray?) {
            val temp = ByteArray(48)
            for (i in 0 until 3) {
                increment()
                aes(v).copyInto(temp, i * 16)
            }
            if (provided != null) for (i in 0 until 48) temp[i] = (temp[i].toInt() xor provided[i].toInt()).toByte()
            key = temp.copyOfRange(0, 32)
            v = temp.copyOfRange(32, 48)
        }

        private fun increment() {
            for (j in 15 downTo 0) {
                if (v[j] == 0xFF.toByte()) v[j] = 0 else { v[j]++; break }
            }
        }

        private fun aes(block: ByteArray): ByteArray =
            Cipher.getInstance("AES/ECB/NoPadding").apply { init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES")) }.doFinal(block)
    }

    companion object {
        fun shake256(input: ByteArray, outLen: Int): ByteArray {
            val d = SHAKEDigest(256)
            d.update(input, 0, input.size)
            return ByteArray(outLen).also { d.doFinal(it, 0, outLen) }
        }

        fun sha3_256(input: ByteArray): ByteArray {
            val d = SHA3Digest(256)
            d.update(input, 0, input.size)
            return ByteArray(32).also { d.doFinal(it, 0) }
        }

        fun repoRoot(): File {
            var d: File? = File("").absoluteFile
            while (d != null) {
                if (File(d, "settings.gradle.kts").isFile) return d
                d = d.parentFile
            }
            throw AssertionError("repo root not found above ${File("").absoluteFile}")
        }
    }
}

private fun ByteArray.toHex(): String = joinToString("") { ((it.toInt() and 0xFF) + 0x100).toString(16).substring(1) }

private fun String.hexToBytes(): ByteArray {
    require(length % 2 == 0) { "odd hex length" }
    return ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}

/**
 * The interop vectors: fixed inputs derived from SHA-256 of labels, run through this (BouncyCastle)
 * implementation. The iOS job checks its C implementation against this file; the JVM suite above
 * proves the file is still exactly what BouncyCastle produces.
 */
internal object MlKem768InteropFixture {
    const val PATH = "shared/src/androidUnitTest/resources/mlkem/mlkem768-interop-bc.json"
    private const val CASES = 3

    private fun label(s: String) = sha256("run-mlkem768-interop/$s".encodeToByteArray())

    fun generate(): String {
        val keyGen = StringBuilder()
        val encaps = StringBuilder()
        val decaps = StringBuilder()
        for (i in 0 until CASES) {
            val seed = label("seed/$i/d") + label("seed/$i/z")
            val m = label("m/$i")
            val kg = mlKem768KeyGenFromSeedForVectors(seed) as MlKem768KeyGenResult.Generated
            val enc = mlKem768EncapsWithRandomnessForVectors(kg.encapsulationKey, m) as MlKem768EncapsResult.Encapsulated
            val dec = mlKem768Decaps(seed, enc.ciphertext) as MlKem768DecapsResult.Decapsulated
            check(dec.sharedSecret.contentEquals(enc.sharedSecret))
            val tampered = enc.ciphertext.copyOf().also { it[100 + i] = (it[100 + i].toInt() xor 0x80).toByte() }
            val rej = mlKem768Decaps(seed, tampered) as MlKem768DecapsResult.Decapsulated
            val sep = if (i == 0) "" else ",\n"
            keyGen.append(sep).append("    {\"seed\": \"${seed.toHex()}\", \"ek\": \"${kg.encapsulationKey.toHex()}\"}")
            encaps.append(sep).append("    {\"ek\": \"${kg.encapsulationKey.toHex()}\", \"m\": \"${m.toHex()}\", \"c\": \"${enc.ciphertext.toHex()}\", \"k\": \"${enc.sharedSecret.toHex()}\"}")
            decaps.append(sep).append("    {\"case\": \"valid\", \"seed\": \"${seed.toHex()}\", \"c\": \"${enc.ciphertext.toHex()}\", \"k\": \"${dec.sharedSecret.toHex()}\"},\n")
            decaps.append("    {\"case\": \"implicit-rejection\", \"seed\": \"${seed.toHex()}\", \"c\": \"${tampered.toHex()}\", \"k\": \"${rej.sharedSecret.toHex()}\"}")
        }
        return buildString {
            append("{\n")
            append("  \"algorithm\": \"ML-KEM-768 (FIPS 203)\",\n")
            append("  \"producedBy\": \"BouncyCastle bcprov-jdk18on 1.87 through shared/src/commonMain/kotlin/com/vg/run/MlKem768.kt\",\n")
            append("  \"inputs\": \"seed i = SHA-256('run-mlkem768-interop/seed/<i>/d') || SHA-256('run-mlkem768-interop/seed/<i>/z'); m i = SHA-256('run-mlkem768-interop/m/<i>'); the implicit-rejection ciphertext flips bit 7 of byte 100+i\",\n")
            append("  \"seedForm\": \"seed = d || z (64 bytes)\",\n")
            append("  \"keyGen\": [\n").append(keyGen).append("\n  ],\n")
            append("  \"encaps\": [\n").append(encaps).append("\n  ],\n")
            append("  \"decaps\": [\n").append(decaps).append("\n  ]\n")
            append("}\n")
        }
    }
}
