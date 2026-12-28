package dev.cluvex.zedsecure.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Format/migration logic with an injectable key provider — no Android
 * Keystore needed. The Keystore actual itself is exercised on device.
 */
@OptIn(ExperimentalEncodingApi::class)
class SecretSealTest {
    private class FakeProvider : SecretCipherProvider {
        private val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        private val rng = SecureRandom()

        override fun encrypt(aad: ByteArray, plain: ByteArray): Pair<ByteArray, ByteArray> {
            val nonce = ByteArray(SecretSealFormat.NONCE_LEN).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(aad)
            return nonce to cipher.doFinal(plain)
        }

        override fun decrypt(aad: ByteArray, nonce: ByteArray, cipherText: ByteArray): ByteArray? =
            runCatching {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
                cipher.updateAAD(aad)
                cipher.doFinal(cipherText)
            }.getOrNull()
    }

    @Test
    fun newFormatRoundTripsWithAadBinding() {
        val sealer = SecretSealer(FakeProvider())
        val stored = sealer.seal("token-123", aad = "proton_auth_1")
        assertTrue(stored.startsWith(SecretSealFormat.PREFIX))
        assertFalse(stored.contains("token-123"))
        assertEquals("token-123", sealer.open(stored, aad = "proton_auth_1"))
        // AAD binding: the same record under another context must not open.
        assertNull(sealer.open(stored, aad = "geph_secret_1"))
        // Per-record random nonce.
        assertFalse(stored == sealer.seal("token-123", aad = "proton_auth_1"))
    }

    @Test
    fun malformedAndLegacyRecordsDoNotOpenAsPlaintext() {
        val sealer = SecretSealer(FakeProvider())
        assertNull(sealer.open("zsx2:not-base64!!", aad = "secret"))
        assertNull(sealer.open("plain-token", aad = "secret"))
        assertNull(SecretSeal.open("plain-token"))
        assertTrue(SecretSeal.needsMigration("plain-token"))
        assertFalse(SecretSeal.needsMigration(sealer.seal("x", aad = "secret")))
        assertFalse(SecretSeal.needsMigration(""))
    }

    @Test
    fun legacySealedRecordIsMigrationOnly() {
        // Legacy record: `zsx:` + Base64 of a no-password .zsx blob.
        val legacyBytes = ZsxCrypto.seal(
            ZsxSealRequest(
                configPayload = "legacy-token",
                nameEn = "", nameFa = "", note = "", expiresAt = null, password = null,
            ),
        )
        val legacy = SecretSealFormat.LEGACY_PREFIX + Base64.encode(legacyBytes)
        assertTrue(SecretSealFormat.isLegacy(legacy))
        assertTrue(SecretSeal.needsMigration(legacy))
        // Normal open must not return it (migration path only).
        assertNull(SecretSeal.open(legacy))
        // The legacy payload itself is still recoverable for migration.
        assertEquals("legacy-token", ZsxCrypto.open(legacyBytes, password = null))
    }
}
