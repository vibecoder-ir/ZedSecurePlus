package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.Serializable

/**
 * Telegram MTProto proxy profile, from the MLMVPN v1.2.49 engine survey
 * (github.com/mlmvpn/mlmvpn_android, GPLv3 + attribution term; credit:
 * mlmvpn). MLM also *deploys* such a proxy on the user's own Cloudflare
 * account (engines/tgproxy) — that deployer needs a Cloudflare token and
 * Worker management Plus does not have yet, so it is not ported. What is
 * portable and immediately usable is the profile itself: parse, validate
 * and rebuild the standard `tg://proxy` / `https://t.me/proxy` links that
 * Telegram itself consumes. This is a Telegram-only proxy, never a TUN
 * tunnel: it must not be offered as a whole-device VPN profile.
 */
@Serializable
data class MlmMtProtoProxy(
    val server: String,
    val port: Int,
    /** Hex secret. `dd…` = padded/obfuscated, `ee…` = fake-TLS (domain appended, hex-encoded). */
    val secret: String,
) {
    val isFakeTls: Boolean get() = secret.startsWith("ee", ignoreCase = true)
    val isPadded: Boolean get() = secret.startsWith("dd", ignoreCase = true)

    /** Domain hidden in an `ee` secret, or null for plain/`dd` secrets. */
    val fakeTlsDomain: String?
        get() {
            if (!isFakeTls || secret.length <= 34) return null
            val hex = secret.substring(34)
            if (hex.length % 2 != 0 || hex.any { it !in HEX }) return null
            return buildString {
                var i = 0
                while (i < hex.length) {
                    append(hex.substring(i, i + 2).toInt(16).toChar())
                    i += 2
                }
            }.takeIf { it.isNotBlank() }
        }

    fun toTgLink(): String = "tg://proxy?server=$server&port=$port&secret=$secret"
    fun toHttpsLink(): String = "https://t.me/proxy?server=$server&port=$port&secret=$secret"

    companion object {
        private const val HEX = "0123456789abcdefABCDEF"

        /** Parses tg://proxy?… and https://t.me/proxy?… ; null when invalid. */
        fun parse(link: String): MlmMtProtoProxy? {
            val trimmed = link.trim()
            val query = when {
                trimmed.startsWith("tg://proxy?", ignoreCase = true) ->
                    trimmed.substringAfter('?')
                trimmed.startsWith("https://t.me/proxy?", ignoreCase = true) ->
                    trimmed.substringAfter('?')
                trimmed.startsWith("http://t.me/proxy?", ignoreCase = true) ->
                    trimmed.substringAfter('?')
                else -> return null
            }
            val params = query.substringBefore('#').split('&')
                .mapNotNull { part ->
                    val eq = part.indexOf('=')
                    if (eq <= 0) null else part.substring(0, eq).lowercase() to part.substring(eq + 1)
                }.toMap()
            val server = params["server"]?.trim().orEmpty()
            val port = params["port"]?.toIntOrNull() ?: return null
            val secret = params["secret"]?.trim().orEmpty()
            if (server.isBlank() || server.any { it.isWhitespace() }) return null
            if (port !in 1..65535) return null
            // Plain secret is 32 hex chars; dd/ee add a 2-char prefix
            // (ee then appends the hex-encoded fake-TLS domain).
            if (secret.length < 32 || secret.any { it !in HEX }) return null
            return MlmMtProtoProxy(server, port, secret.lowercase())
        }
    }
}
