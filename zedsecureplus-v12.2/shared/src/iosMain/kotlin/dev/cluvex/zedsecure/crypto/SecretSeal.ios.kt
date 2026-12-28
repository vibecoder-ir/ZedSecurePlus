package dev.cluvex.zedsecure.crypto

import dev.cluvex.zedsecure.crypto.soft.GcmTagException
import dev.cluvex.zedsecure.crypto.soft.SoftAesGcm
import dev.cluvex.zedsecure.platform.secureRandomBytes
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import platform.Foundation.NSUserDefaults

/**
 * iOS FALLBACK (Keychain not wired up here): AES-256-GCM under a
 * per-install random key kept in NSUserDefaults. Weaker than the
 * Android Keystore path, but not a fixed source string and never
 * plaintext. Sealing throws on failure (fail-closed).
 */
@OptIn(ExperimentalEncodingApi::class)
actual object LocalSecretCrypto {
    private const val KEY_DEFAULT = "zedsecure_secret_seal_v2_key"

    actual fun seal(plain: String, aad: String): String {
        val nonce = secureRandomBytes(SecretSealFormat.NONCE_LEN)
        val cipherText = SoftAesGcm.encrypt(
            key(), nonce, SecretSealFormat.aadBytes(aad), plain.encodeToByteArray(),
        )
        return SecretSealFormat.encode(nonce, cipherText)
    }

    actual fun open(stored: String, aad: String): String? {
        val (nonce, cipherText) = SecretSealFormat.decode(stored) ?: return null
        val key = existingKey() ?: return null
        return try {
            SoftAesGcm.decrypt(key, nonce, SecretSealFormat.aadBytes(aad), cipherText)
                .decodeToString()
        } catch (e: GcmTagException) {
            null
        }
    }

    private fun existingKey(): ByteArray? =
        NSUserDefaults.standardUserDefaults.stringForKey(KEY_DEFAULT)
            ?.let { runCatching { Base64.decode(it) }.getOrNull() }
            ?.takeIf { it.size == 32 }

    private fun key(): ByteArray {
        existingKey()?.let { return it }
        val fresh = secureRandomBytes(32)
        NSUserDefaults.standardUserDefaults.setObject(Base64.encode(fresh), forKey = KEY_DEFAULT)
        return fresh
    }
}
