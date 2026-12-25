package com.vg.run

import kotlin.test.Test
import kotlin.test.assertEquals

/** With no MlKemBridge registered every ML-KEM operation is a PLATFORM_FAILURE refusal, never a crash. */
class MlKemBridgeUnregisteredTest {

    @Test
    fun everyOperationIsRefused() {
        val saved = MlKemBridgeHolder.bridge
        MlKemBridgeHolder.bridge = null
        try {
            assertEquals(MlKemRefusal.PLATFORM_FAILURE, (mlKem768KeyGen() as MlKem768KeyGenResult.Refused).reason)
            assertEquals(MlKemRefusal.PLATFORM_FAILURE, (mlKem768Encaps(ByteArray(ML_KEM_768_ENCAPSULATION_KEY_BYTES)) as MlKem768EncapsResult.Refused).reason)
            assertEquals(MlKemRefusal.PLATFORM_FAILURE, (mlKem768Decaps(ByteArray(ML_KEM_768_SEED_BYTES), ByteArray(ML_KEM_768_CIPHERTEXT_BYTES)) as MlKem768DecapsResult.Refused).reason)
            assertEquals(MlKemRefusal.PLATFORM_FAILURE, (mlKem768KeyGenFromSeedForVectors(ByteArray(ML_KEM_768_SEED_BYTES)) as MlKem768KeyGenResult.Refused).reason)
        } finally {
            MlKemBridgeHolder.bridge = saved
        }
    }
}
