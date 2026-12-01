package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The forced-update rule: REQUIRED iff the advertised MAJOR is strictly higher. */
class UpdateRequirementTest {

    @Test
    fun higherMajor_isRequired() {
        assertEquals(UpdateRequirement.REQUIRED, classifyUpdate("2.0.0", "1.6.76"))
        assertEquals(UpdateRequirement.REQUIRED, classifyUpdate("2.0.0", "1.9999.9999"))
        assertTrue(isUpdateRequired("10.0.0", "9.9.9"))
    }

    @Test
    fun sameMajor_higherMinorOrPatch_isOptional() {
        assertEquals(UpdateRequirement.OPTIONAL, classifyUpdate("1.7.0", "1.6.76"))
        assertEquals(UpdateRequirement.OPTIONAL, classifyUpdate("1.6.77", "1.6.76"))
        assertFalse(isUpdateRequired("1.7.0", "1.6.76"))
    }

    @Test
    fun lowerMajorWithHigherMinor_isNone() {
        assertEquals(UpdateRequirement.NONE, classifyUpdate("1.9.9", "2.0.0"))
        assertEquals(UpdateRequirement.NONE, classifyUpdate("0.99.99", "1.0.0"))
    }

    @Test
    fun equalOrLower_isNone() {
        assertEquals(UpdateRequirement.NONE, classifyUpdate("1.6.76", "1.6.76"))
        assertEquals(UpdateRequirement.NONE, classifyUpdate("1.6.75", "1.6.76"))
    }

    @Test
    fun garbageAdvertised_isNone() {
        for (bad in listOf(null, "", "2", "2.0", "2.0.0.0", "v2.0.0", " 2.0.0", "2.0.0 ",
            "2.0.0-beta", "+2.0.0", "99999.0.0", "٢.٠.٠", "2..0")) {
            assertEquals(UpdateRequirement.NONE, classifyUpdate(bad, "1.6.76"), "advertised=$bad")
            assertFalse(isUpdateRequired(bad, "1.6.76"))
        }
    }

    @Test
    fun unparseableLocal_isNone() {
        for (bad in listOf(null, "", "1.2", "1.6.76-debug", "v1.6.76", "x")) {
            assertEquals(UpdateRequirement.NONE, classifyUpdate("9.0.0", bad), "local=$bad")
            assertFalse(isUpdateRequired("9.0.0", bad))
        }
    }

    @Test
    fun requiredIsConsistentWithIsNewerVersion() {
        // REQUIRED and OPTIONAL are exactly the cases isNewerVersion accepts.
        for ((r, l) in listOf("2.0.0" to "1.0.0", "1.1.0" to "1.0.0", "1.0.1" to "1.0.0", "1.0.0" to "1.0.0")) {
            val newer = isNewerVersion(r, l) != null
            assertEquals(newer, classifyUpdate(r, l) != UpdateRequirement.NONE)
        }
    }
}
