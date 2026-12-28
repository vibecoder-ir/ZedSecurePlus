package dev.cluvex.zedsecure.crypto

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Android: AES-256-GCM with a non-extractable key in the Android
 * Keystore under a fixed alias. The key material never enters the
 * process; each record gets a Keystore-generated random nonce and is
 * AAD-bound to its context label. Sealing throws on failure
 * (fail-closed); opening returns null. An existing but unusable key
 * is never silently replaced — that would orphan every stored secret.
 */
actual object LocalSecretCrypto {
    private const val ALIAS = "zedsecure_secret_seal_v2"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = 128
    private val lock = Any()

    actual fun seal(plain: String, aad: String): String = synchronized(lock) {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key())
        cipher.updateAAD(SecretSealFormat.aadBytes(aad))
        val cipherText = cipher.doFinal(plain.encodeToByteArray())
        // Keystore generated the IV (randomized encryption is required
        // by the key spec); it is the per-record nonce.
        SecretSealFormat.encode(cipher.iv, cipherText)
    }

    actual fun open(stored: String, aad: String): String? = synchronized(lock) {
        val (nonce, cipherText) = SecretSealFormat.decode(stored) ?: return null
        runCatching {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, existingKey() ?: return null, GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(SecretSealFormat.aadBytes(aad))
            cipher.doFinal(cipherText).decodeToString()
        }.getOrNull()
    }

    private fun existingKey(): SecretKey? {
        val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        return (store.getEntry(ALIAS, null) as? KeyStore.SecretKeyEntry)?.secretKey
    }

    private fun key(): SecretKey {
        existingKey()?.let { return it }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        generator.init(
            KeyGenParameterSpec.Builder(
                ALIAS,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build(),
        )
        return generator.generateKey()
    }
}
