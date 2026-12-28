package dev.cluvex.zedsecure.crypto

import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermission
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Desktop FALLBACK (no OS key store wired up here): AES-256-GCM under
 * a per-install random key kept in `~/.zedsecure/secret-seal.key`
 * (owner-only where POSIX permissions exist). This is weaker than
 * the Android Keystore path — anyone who can read that file can open
 * the records — but it is not a fixed source string and never
 * degrades to plaintext. Sealing throws on failure (fail-closed).
 */
actual object LocalSecretCrypto {
    private const val TAG_BITS = 128
    private val lock = Any()
    private val rng = SecureRandom()

    actual fun seal(plain: String, aad: String): String = synchronized(lock) {
        val nonce = ByteArray(SecretSealFormat.NONCE_LEN).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key(), "AES"), GCMParameterSpec(TAG_BITS, nonce))
        cipher.updateAAD(SecretSealFormat.aadBytes(aad))
        SecretSealFormat.encode(nonce, cipher.doFinal(plain.encodeToByteArray()))
    }

    actual fun open(stored: String, aad: String): String? = synchronized(lock) {
        val (nonce, cipherText) = SecretSealFormat.decode(stored) ?: return null
        runCatching {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(existingKey() ?: return null, "AES"),
                GCMParameterSpec(TAG_BITS, nonce),
            )
            cipher.updateAAD(SecretSealFormat.aadBytes(aad))
            cipher.doFinal(cipherText).decodeToString()
        }.getOrNull()
    }

    private fun keyFile(): File =
        File(System.getProperty("user.home"), ".zedsecure/secret-seal.key")

    private fun existingKey(): ByteArray? =
        keyFile().takeIf { it.isFile }?.readBytes()?.takeIf { it.size == 32 }

    private fun key(): ByteArray {
        existingKey()?.let { return it }
        val file = keyFile()
        file.parentFile?.mkdirs()
        val fresh = ByteArray(32).also { rng.nextBytes(it) }
        file.writeBytes(fresh)
        runCatching {
            Files.setPosixFilePermissions(
                file.toPath(),
                setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
            )
        }
        return fresh
    }
}
