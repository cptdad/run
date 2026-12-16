package com.vg.run

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.KeyGenerator

/**
 * The AndroidKeyStore side of [AttemptTokens]: each token is a key alias in the
 * app's key-store namespace, kept by the system key-store daemon OUTSIDE the
 * app's data directory, so restoring the app's files cannot bring a deleted
 * token back.
 *
 * The keys are never used for crypto; only their existence counts. Deliberately
 * no `setUnlockedDeviceRequired` / user authentication / StrongBox: a spend or a
 * refund must work in the same moments the lock screen runs, and must not fail
 * together with the device key (a refund then still lands when the device key
 * is the thing that failed). AES-128 in the TEE is the cheapest key to create.
 *
 * The public API (checked against android-37.2) offers no rollback-resistant
 * deletion, so root that restores the key-store daemon's own database brings
 * deleted tokens back. Every method throws on a store failure, as the seam requires.
 */
internal class AndroidAttemptTokenKeys : AttemptTokenKeys {

    // One loaded instance: AndroidKeyStore answers containsAlias / deleteEntry from
    // the key-store daemon on every call (nothing is cached in the instance). A
    // throwing load is not cached by `lazy`, so the next call retries it.
    private val keyStore: KeyStore by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    private fun keyStore(): KeyStore = keyStore

    override fun contains(alias: String): Boolean = keyStore().containsAlias(alias)

    override fun create(alias: String) {
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT)
                .setKeySize(128)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .build(),
        )
        generator.generateKey()
    }

    override fun delete(alias: String) {
        keyStore().deleteEntry(alias)
    }
}
