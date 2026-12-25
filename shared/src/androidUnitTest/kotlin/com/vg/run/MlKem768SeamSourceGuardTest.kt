package com.vg.run

import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The ML-KEM randomness must come from the CSPRNG. Two kinds of name take caller-chosen
 * randomness: the vector seams (`…ForVectors`) and the deterministic platform layer
 * (`platformMlKem768…`). Outside tests, the seams may be named only in MlKem768.kt, and the
 * platform layer only in MlKem768.kt and its actuals. Also pins that the public ML-KEM operations
 * are called only by the RAT2 ratchet core and the pairing session (its first KEM key), that the
 * key-from-a-stored-seed helper is called exactly once, by the ratchet state load, that the RAT2
 * birth of a QR pairing happens only in the pairing transaction, and exactly which files name
 * RAT2 (the core, and the wiring into the pairing, the ratchet manager and the message manager).
 */
class MlKem768SeamSourceGuardTest {

    private val common = "shared/src/commonMain/kotlin/com/vg/run/MlKem768.kt"
    private val actuals = setOf(
        "shared/src/androidMain/kotlin/com/vg/run/MlKem768.android.kt",
        "shared/src/iosMain/kotlin/com/vg/run/MlKem768.ios.kt",
    )

    @Test
    fun vectorSeamsAreNamedOnlyInTheirOwnFile() {
        val hits = mainFilesNaming(Regex("""\bmlKem768\w*ForVectors\b"""))
        assertEquals(setOf(common), hits)
    }

    @Test
    fun theDeterministicPlatformLayerIsCalledOnlyFromTheCommonLayer() {
        val hits = mainFilesNaming(Regex("""\bplatformMlKem768\w*\b"""))
        assertEquals(setOf(common) + actuals, hits)
    }

    @Test
    fun theKeyFromAStoredSeedIsUsedOnlyByTheRatchetLoad() {
        // It reads a seed this side generated earlier (to check a loaded state's kemPk); it
        // must never become a way to make a key from chosen randomness.
        val hits = mainFilesNaming(Regex("""\bmlKem768EncapsulationKeyFromSeed\b"""))
        assertEquals(setOf(common, "shared/src/commonMain/kotlin/com/vg/run/DoubleRatchet.kt"), hits)
    }

    @Test
    fun theKeyFromAStoredSeedIsCalledExactlyOnce_insideTheStateLoader() {
        val call = Regex("""\bmlKem768EncapsulationKeyFromSeed\s*\(""")
        val definedHere = Regex("""\bfun\s+$""")
        val calls = mainFiles().flatMap { (path, text) ->
            val code = stripComments(text)
            call.findAll(code)
                .filter { m -> !definedHere.containsMatchIn(code.substring(maxOf(0, m.range.first - 12), m.range.first)) }
                .map { path to it.range.first }.toList()
        }
        assertEquals(1, calls.size, "exactly one call in main sources: $calls")
        val (path, at) = calls.single()
        assertEquals("shared/src/commonMain/kotlin/com/vg/run/DoubleRatchet.kt", path)
        val code = stripComments(File(MlKem768AcvpKatTest.repoRoot(), path).readText())
        val loader = Regex("""\bfun\s+deserializeTracking\s*\(""").find(code)
        assertTrue(loader != null, "the state loader is gone")
        val bodyStart = code.indexOf('{', loader.range.last)
        assertTrue(at in bodyStart..matchingBrace(code, bodyStart), "the call is not inside deserializeTracking")
    }

    @Test
    fun theMlKemOperationsAreCalledOnlyByTheRatchetThePairingSessionAndTheIntroduction() {
        // The names themselves, not only a call: `::mlKem768KeyGen` handed on as a callback
        // is a use too. The pairing session may only generate its first key.
        val hits = mainFilesNaming(Regex("""\bmlKem768(KeyGen|Encaps|Decaps)\b"""))
        assertEquals(KEM_ALLOWED, hits)
        val inSession = mainFiles().single { it.first == PAIRING_SESSION }.second
        val names = Regex("""\bmlKem768(KeyGen|Encaps|Decaps)\b""").findAll(stripComments(inSession)).map { it.value }.toSet()
        assertEquals(setOf("mlKem768KeyGen"), names, "the pairing session only generates its first key")
        val inReferral = stripComments(File(MlKem768AcvpKatTest.repoRoot(), REFERRAL_MANAGER).readText())
        val referralNames = Regex("""\bmlKem768(KeyGen|Encaps|Decaps)\b""").findAll(inReferral).map { it.value }.toSet()
        assertEquals(setOf("mlKem768KeyGen"), referralNames, "an introduction only generates its first key")
    }

    @Test
    fun theRat2BirthOfAnIntroduction_runsOnlyInTheReferralFinalize() {
        val adopt = mainFilesNaming(Regex("""\badoptRat2Introduction\b"""))
        assertEquals(setOf(RAT2_CORE_FILE, REFERRAL_MANAGER), adopt)
        val code = stripComments(File(MlKem768AcvpKatTest.repoRoot(), REFERRAL_MANAGER).readText())
        val fin = Regex("""\bfun\s+finalizeFromPeerAcceptInner\s*\(""").find(code)
        assertTrue(fin != null, "the introduction finalize is gone")
        val bodyStart = code.indexOf('{', fin.range.last)
        val bodyEnd = matchingBrace(code, bodyStart)
        val calls = Regex("""\badoptRat2Introduction\b""").findAll(code).toList()
        assertEquals(1, calls.size)
        assertTrue(calls.single().range.first in bodyStart..bodyEnd, "adoptRat2Introduction outside finalizeFromPeerAcceptInner")
        // And the QR birth never runs there.
        assertTrue(!Regex("""\badoptRat2Pairing\b""").containsMatchIn(code))
    }

    /**
     * Upgrade in place runs in one place only: RatchetManager.upgradeStoredState, which the
     * 3.0 first unlock (and the move import through it) calls inside a vault transaction.
     */
    @Test
    fun theUpgradeInPlace_runsOnlyInUpgradeStoredState_calledOnlyByTheFirstUnlock() {
        assertEquals(setOf(RAT2_CORE_FILE, RATCHET_MANAGER), mainFilesNaming(Regex("""\bupgradeToRat2\b""")))
        val code = stripComments(File(MlKem768AcvpKatTest.repoRoot(), RATCHET_MANAGER).readText())
        val fn = Regex("""\bfun\s+upgradeStoredState\s*\(""").find(code)
        assertTrue(fn != null, "the upgrade function is gone")
        val bodyStart = code.indexOf('{', fn.range.last)
        val bodyEnd = matchingBrace(code, bodyStart)
        val calls = Regex("""\bupgradeToRat2\b""").findAll(code).toList()
        assertEquals(1, calls.size)
        assertTrue(calls.single().range.first in bodyStart..bodyEnd, "upgradeToRat2 outside upgradeStoredState")
        assertEquals(setOf(RATCHET_MANAGER, V3_FIRST_UNLOCK), mainFilesNaming(Regex("""\bupgradeStoredState\b""")))
    }

    @Test
    fun exactlyTheseFilesNameRat2() {
        // Every RAT2 name (Rat2Header, encryptRat2, upgradeToRat2, SER_VERSION_RAT2, ...) has
        // "Rat2" or "RAT2" in it. The core, plus the wiring of stage 2: the QR birth
        // (PairingVault), the ratchet manager and the message manager.
        val hits = mainFilesNaming(Regex("""\b\w*(Rat2|RAT2)\w*\b"""))
        assertEquals(RAT2_FILES, hits)
    }

    @Test
    fun theRat2BirthOfAQrPairing_runsOnlyInThePairingTransaction_calledOnlyByThePairingSession() {
        val adopt = mainFilesNaming(Regex("""\badoptRat2Pairing\b"""))
        assertEquals(setOf(RAT2_CORE_FILE, PAIRING_VAULT), adopt)
        // In PairingVault, only inside savePairedContactV3.
        val vault = stripComments(File(MlKem768AcvpKatTest.repoRoot(), PAIRING_VAULT).readText())
        val save = Regex("""\bfun\s+savePairedContactV3\s*\(""").find(vault)
        assertTrue(save != null, "the pairing transaction is gone")
        val bodyStart = vault.indexOf('{', vault.indexOf(')', vault.indexOf("): V3SaveResult", save.range.last)))
        val bodyEnd = matchingBrace(vault, bodyStart)
        for (m in Regex("""\badoptRat2Pairing\b""").findAll(vault)) {
            assertTrue(m.range.first in bodyStart..bodyEnd, "adoptRat2Pairing outside savePairedContactV3")
        }
        // The KEM arguments reach that transaction only from the pairing session.
        val passers = mainFilesNaming(Regex("""\bmyKemSeed\s*=(?!=)"""))
        assertEquals(setOf(PAIRING_SESSION), passers)
    }

    private fun matchingBrace(code: String, open: Int): Int {
        var depth = 0
        for (i in open until code.length) {
            when (code[i]) {
                '{' -> depth++
                '}' -> { depth--; if (depth == 0) return i }
            }
        }
        return code.length
    }

    @Test
    fun onAndroidTheOperationsWork_soTheBehaviourTestsCannotSkip() {
        // The shared behaviour tests open with `if (!mlKemUp()) return`, which is meant to skip
        // on an iPhone test runner with no bridge registered and nowhere else. Here the key
        // generation must succeed, or those tests would pass without having run.
        val generated = mlKem768KeyGen()
        assertTrue(generated is MlKem768KeyGenResult.Generated, "ML-KEM key generation is refused on Android")
        (generated as MlKem768KeyGenResult.Generated).seed.secureWipe()
    }

    @Test
    fun theScanSeesTheSources() {
        assertTrue(mainFiles().size > 50, "the guard must never silently scan nothing")
    }

    private fun mainFilesNaming(pattern: Regex): Set<String> =
        mainFiles().filter { (_, text) -> pattern.containsMatchIn(stripComments(text)) }.map { it.first }.toSet()

    private fun mainFiles(): List<Pair<String, String>> {
        val root = MlKem768AcvpKatTest.repoRoot()
        val dirs = listOf(
            "shared/src/commonMain", "shared/src/androidMain", "shared/src/iosMain",
            "androidApp/src/main", "androidApp/src/google", "androidApp/src/foss",
        )
        return dirs.flatMap { d ->
            File(root, d).walkTopDown().filter { it.isFile && it.extension == "kt" }
                .map { it.relativeTo(root).invariantSeparatorsPath to it.readText() }.toList()
        }
    }

    private fun stripComments(src: String): String =
        src.replace(Regex("""/\*[\s\S]*?\*/"""), " ").replace(Regex("""//[^\n]*"""), " ")

    private companion object {
        const val RAT2_CORE_FILE = "shared/src/commonMain/kotlin/com/vg/run/DoubleRatchet.kt"
        const val PAIRING_VAULT = "shared/src/commonMain/kotlin/com/vg/run/PairingVault.kt"
        const val PAIRING_SESSION = "shared/src/commonMain/kotlin/com/vg/run/PairingSession.kt"
        const val REFERRAL_MANAGER = "shared/src/commonMain/kotlin/com/vg/run/ReferralManager.kt"
        const val V3_FIRST_UNLOCK = "shared/src/commonMain/kotlin/com/vg/run/V3FirstUnlock.kt"
        const val RATCHET_MANAGER = "shared/src/commonMain/kotlin/com/vg/run/RatchetManager.kt"
        val KEM_ALLOWED = setOf(
            "shared/src/commonMain/kotlin/com/vg/run/MlKem768.kt",
            RAT2_CORE_FILE,
            PAIRING_SESSION,
            // An introduction's first KEM key (spec 13.1), made at the accept.
            REFERRAL_MANAGER,
        )
        val RAT2_FILES = setOf(
            RAT2_CORE_FILE,
            "shared/src/commonMain/kotlin/com/vg/run/DoubleRatchetRat2.kt",
            PAIRING_VAULT,
            "shared/src/commonMain/kotlin/com/vg/run/RatchetManager.kt",
            "shared/src/commonMain/kotlin/com/vg/run/MessageManager.kt",
            // The move bundle refuses to write a RAT2 state into the 2.0 format version.
            "shared/src/commonMain/kotlin/com/vg/run/MigrationBundle.kt",
            // The RAT2 birth of an introduction.
            REFERRAL_MANAGER,
            // The screens' view of a contact's RAT2 state.
            "shared/src/commonMain/kotlin/com/vg/run/ContactV3State.kt",
            // The 3.0 first unlock reads the format byte of a stored state (its proof).
            V3_FIRST_UNLOCK,
        )
    }
}
