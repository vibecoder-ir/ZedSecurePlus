package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.crypto.SecretSeal
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

@Serializable
data class Ikev2Profile(

    val server: String = "",

    val remoteId: String = "",

    val localId: String = "",

    val authType: Ikev2Auth = Ikev2Auth.EAP_MSCHAPV2,

    val username: String = "",

    val password: String = "",

    val psk: String = "",

    val caCertPem: String = "",

    val userCertAlias: String = "",

    val ikeProposal: String = "",

    val espProposal: String = "",

    val mtu: Int = 1280,

    val engine: Ikev2Engine = Ikev2Engine.SYSTEM,

    val userCertPem: String = "",

    val userKeyPem: String = "",
) {
    val onSingBox: Boolean get() = engine == Ikev2Engine.SING_BOX

    val effectiveRemoteId: String get() = remoteId.ifBlank { server }

    val effectiveAuth: Ikev2Auth
        get() = if (authType == Ikev2Auth.EAP_TLS) Ikev2Auth.CERTIFICATE else authType

    val isValid: Boolean
        get() = server.isNotBlank() && when (effectiveAuth) {
            Ikev2Auth.EAP_MSCHAPV2 -> username.isNotBlank() && password.isNotBlank()
            Ikev2Auth.CERTIFICATE ->
                if (onSingBox) userCertPem.isNotBlank() && userKeyPem.isNotBlank() else userCertAlias.isNotBlank()
            Ikev2Auth.EAP_TLS -> false
            Ikev2Auth.PSK -> psk.isNotBlank()
        }

    fun plainPassword(): String = openSecret(password, AAD_PASSWORD)

    fun plainPsk(): String = openSecret(psk, AAD_PSK)

    fun plainUserKey(): String = openSecret(userKeyPem, AAD_USER_KEY)

    companion object {
        /** New-format prefix; legacy records used `zsx:` (see SecretSeal). */
        const val SEALED_PREFIX = SecretSeal.PREFIX
        const val AAD_PASSWORD = "ikev2-password"
        const val AAD_PSK = "ikev2-psk"
        const val AAD_USER_KEY = "ikev2-user-key"

        fun sealPassword(plain: String): String = sealSecret(plain, AAD_PASSWORD)

        fun sealPsk(plain: String): String = sealSecret(plain, AAD_PSK)

        fun sealUserKey(plain: String): String = sealSecret(plain, AAD_USER_KEY)

        /**
         * Seal a secret for app-private local storage (account session
         * tokens, profile passwords) under the device key store
         * (Android Keystore; see SecretSeal). [aad] binds the record
         * to its context — pass the storage key where there is one.
         * Throws on failure: a secret is never stored as plaintext.
         */
        fun sealSecret(plain: String, aad: String = "secret"): String =
            SecretSeal.seal(plain, aad)

        /**
         * Open a new-format stored secret; "" when blank/unreadable.
         * Legacy/plaintext records are readable only through
         * [openSecretAndMigrate] / [migrateSecret], never returned raw.
         */
        fun openSecret(stored: String, aad: String = "secret"): String =
            SecretSeal.open(stored, aad).orEmpty()

        /** Migration read that persists the re-sealed value via [persist]. */
        fun openSecretAndMigrate(stored: String, aad: String, persist: (String) -> Unit): String =
            SecretSeal.openAndMigrate(stored, aad, persist).orEmpty()

        /** New-format replacement for a legacy record, or null if none needed/possible. */
        fun migrateSecret(stored: String, aad: String = "secret"): String? =
            SecretSeal.migrateValue(stored, aad)
    }
}

@Serializable
enum class Ikev2Engine {
    @SerialName("system")
    SYSTEM,

    @SerialName("sing_box")
    SING_BOX,
}

@Serializable
enum class Ikev2Auth {
    @SerialName("eap_mschapv2")
    EAP_MSCHAPV2,

    @SerialName("certificate")
    CERTIFICATE,

    @SerialName("eap_tls")
    EAP_TLS,

    @SerialName("psk")
    PSK,
}
