package dev.cluvex.zedsecure.crypto

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Local (at-rest, this device only) sealing of stored secrets: account
 * tokens, IKEv2 password/PSK/user-key, AI keys and imported locked
 * configs.
 *
 * This is deliberately separate from the portable `.zsx` file format
 * ([ZsxCrypto]): a `.zsx` file must stay openable on another device
 * (password mode), so its no-password mode can only ever be obfuscation.
 * Secrets stored on this device instead use a per-device key that never
 * leaves the platform key store — on Android an AES-256-GCM key in the
 * Android Keystore (non-extractable). Desktop/iOS keep a clearly-marked
 * per-install random-key fallback (see their actuals); they must never
 * fall back to a fixed source string or to plaintext.
 *
 * Stored format (versioned): `zsx2:` + Base64(nonce || AES-256-GCM
 * ciphertext+tag), fresh random nonce per record, AAD binding the
 * record's context label (see [SecretSealFormat.aadBytes]).
 *
 * Legacy records (`zsx:` + Base64 of a no-password `.zsx` blob, sealed
 * with a key derived from a fixed source string) and bare-plaintext
 * records are readable ONLY through the migration path
 * ([SecretSeal.openAndMigrate] / [SecretSeal.migrateValue]), which
 * re-seals them in the new format and persists the result. Plain
 * [SecretSeal.open] never returns a stored value as plaintext.
 */

/** Platform key-store backed sealer. [seal] throws on failure (fail-closed). */
expect object LocalSecretCrypto {
    /** Returns the full stored value (`zsx2:...`). Throws on any failure. */
    fun seal(plain: String, aad: String): String

    /** Returns the plaintext, or null if [stored] is not a readable new-format record. */
    fun open(stored: String, aad: String): String?
}

/** Raw AES-GCM operation behind an injectable key, for format tests. */
interface SecretCipherProvider {
    /** Returns nonce to ciphertext(+tag). Throws on failure. */
    fun encrypt(aad: ByteArray, plain: ByteArray): Pair<ByteArray, ByteArray>

    /** Returns plaintext, or null on tag/format failure. */
    fun decrypt(aad: ByteArray, nonce: ByteArray, cipherText: ByteArray): ByteArray?
}

/** Versioned stored-format encode/decode; no key material here. */
@OptIn(ExperimentalEncodingApi::class)
object SecretSealFormat {
    const val PREFIX = "zsx2:"
    const val LEGACY_PREFIX = "zsx:"
    const val NONCE_LEN = 12
    private const val TAG_LEN = 16

    fun isNew(stored: String): Boolean = stored.startsWith(PREFIX)
    fun isLegacy(stored: String): Boolean =
        stored.startsWith(LEGACY_PREFIX) && !isNew(stored)

    /** True for legacy-sealed or bare-plaintext records that must be re-sealed. */
    fun needsMigration(stored: String): Boolean =
        stored.isNotBlank() && !isNew(stored)

    fun aadBytes(label: String): ByteArray =
        "zedsecure-secret-v2|${label.ifBlank { "secret" }}".encodeToByteArray()

    fun encode(nonce: ByteArray, cipherText: ByteArray): String {
        require(nonce.size == NONCE_LEN) { "secret seal nonce must be $NONCE_LEN bytes" }
        require(cipherText.size >= TAG_LEN) { "secret seal ciphertext too short" }
        return PREFIX + Base64.encode(nonce + cipherText)
    }

    /** nonce to ciphertext(+tag), or null if [stored] is not a well-formed new record. */
    fun decode(stored: String): Pair<ByteArray, ByteArray>? {
        if (!isNew(stored)) return null
        val raw = runCatching { Base64.decode(stored.removePrefix(PREFIX)) }.getOrNull()
            ?: return null
        if (raw.size < NONCE_LEN + TAG_LEN) return null
        return raw.copyOfRange(0, NONCE_LEN) to raw.copyOfRange(NONCE_LEN, raw.size)
    }
}

/** Format logic over an injectable [SecretCipherProvider] (unit-testable). */
class SecretSealer(private val provider: SecretCipherProvider) {
    fun seal(plain: String, aad: String): String {
        val (nonce, cipherText) =
            provider.encrypt(SecretSealFormat.aadBytes(aad), plain.encodeToByteArray())
        return SecretSealFormat.encode(nonce, cipherText)
    }

    fun open(stored: String, aad: String): String? {
        val (nonce, cipherText) = SecretSealFormat.decode(stored) ?: return null
        return provider.decrypt(SecretSealFormat.aadBytes(aad), nonce, cipherText)
            ?.decodeToString()
    }
}

object SecretSeal {
    const val PREFIX = SecretSealFormat.PREFIX
    const val LEGACY_PREFIX = SecretSealFormat.LEGACY_PREFIX

    fun needsMigration(stored: String): Boolean = SecretSealFormat.needsMigration(stored)

    /**
     * Seal [plain] for local storage. Blank stays blank; an already
     * new-format value is returned unchanged; a legacy-sealed value is
     * migrated (decrypted, then re-sealed) and throws if it cannot be
     * read. Any sealing failure throws — never returns plaintext.
     */
    fun seal(plain: String, aad: String = "secret"): String {
        if (plain.isBlank()) return ""
        if (SecretSealFormat.isNew(plain)) return plain
        val value = if (SecretSealFormat.isLegacy(plain)) {
            legacyOpen(plain) ?: throw IllegalStateException("legacy sealed secret is unreadable")
        } else {
            plain
        }
        return LocalSecretCrypto.seal(value, aad)
    }

    /**
     * Open a new-format stored secret. Legacy-sealed and bare stored
     * values are NOT returned here — they are readable only through
     * the migration path ([openAndMigrate] / [migrateValue]), which
     * re-seals and persists them. Any failure returns null.
     */
    fun open(stored: String, aad: String = "secret"): String? =
        if (SecretSealFormat.isNew(stored)) LocalSecretCrypto.open(stored, aad) else null

    /** Legacy/plaintext recovery, migration paths only. */
    private fun recoverLegacy(stored: String): String? = when {
        SecretSealFormat.isLegacy(stored) -> legacyOpen(stored)
        stored.isNotBlank() && !SecretSealFormat.isNew(stored) -> stored
        else -> null
    }

    /**
     * Migration read: opens [stored] (including a legacy bare-plaintext
     * record, only here) and, when it is not new-format, re-seals it
     * and hands the new value to [persist]. Returns null when the
     * record is unreadable; a failed re-seal/persist does not lose the
     * already-recovered plaintext for this read, but the stored record
     * stays legacy and migration is retried on the next read.
     */
    fun openAndMigrate(stored: String, aad: String, persist: (String) -> Unit): String? {
        if (stored.isBlank()) return null
        val plain = open(stored, aad) ?: recoverLegacy(stored) ?: return null
        if (needsMigration(stored)) {
            runCatching { persist(LocalSecretCrypto.seal(plain, aad)) }
        }
        return plain
    }

    /**
     * New-format replacement for [stored], or null when it is blank,
     * already new-format, or unreadable (caller keeps the old value so
     * a later read can retry; it is never downgraded to plaintext).
     */
    fun migrateValue(stored: String, aad: String = "secret"): String? {
        if (!needsMigration(stored)) return null
        val plain = recoverLegacy(stored) ?: return null
        return runCatching { LocalSecretCrypto.seal(plain, aad) }.getOrNull()
    }

    @OptIn(ExperimentalEncodingApi::class)
    private fun legacyOpen(stored: String): String? = runCatching {
        ZsxCrypto.open(
            Base64.decode(stored.removePrefix(SecretSealFormat.LEGACY_PREFIX)),
            password = null,
        )
    }.getOrNull()
}
