package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.installLocalProxyAuthenticator
import dev.cluvex.zedsecure.platform.secureRandomToken
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlin.concurrent.Volatile

object LocalProxyAuth {
    data class Credentials(val user: String, val pass: String)

    private const val XRAY_SOCKS_TAG = "socks-in"

    private val XRAY_SOCKS_PROTOCOLS = setOf("socks", "mixed", "http")
    private val SINGBOX_PROXY_TYPES = setOf("socks", "mixed", "http")

    private fun isLoopbackListen(listen: String?): Boolean =
        listen == null || listen.isBlank() || listen == "127.0.0.1" || listen == "::1" || listen == "localhost"

    @Volatile
    var current: Credentials? = null
        private set

    fun begin(): Credentials {
        val credentials = Credentials(user = "z" + secureRandomToken(11), pass = secureRandomToken(28))
        current = credentials
        installLocalProxyAuthenticator()
        return credentials
    }

    fun end() {
        current = null
    }

    fun secureXray(json: String, credentials: Credentials, port: Int? = null): String {
        val root = runCatching { Json.parseToJsonElement(json) as? JsonObject }.getOrNull() ?: return json
        val inbounds = root["inbounds"] as? JsonArray ?: return json
        var changed = false
        val secured = buildJsonArray {
            inbounds.forEach { element ->
                val inbound = element as? JsonObject
                val tag = (inbound?.get("tag") as? JsonPrimitive)?.contentOrNull
                val protocol = (inbound?.get("protocol") as? JsonPrimitive)?.contentOrNull?.lowercase()
                val inboundPort = (inbound?.get("port") as? JsonPrimitive)?.contentOrNull?.trim()?.toIntOrNull()
                val listen = (inbound?.get("listen") as? JsonPrimitive)?.contentOrNull
                // Only OUR inbounds get the session credential: main
                // SOCKS (tag/port), its HTTP sibling and per-app lane
                // inbounds. Imported internal loopback inbounds (e.g.
                // Serverless fallback/dialer inbounds dialed by the
                // config's own outbounds) keep their auth untouched —
                // passwording them broke the config's own paths.
                // port+1 is our HTTP sibling ONLY when tagged as
                // such: an imported internal inbound (MITM
                // tls-decrypt helper, Serverless dialer) that merely
                // sits on mainPort+1 must not be passworded — its
                // own dialer presents no session credential.
                val ours = tag == XRAY_SOCKS_TAG || (port != null && inboundPort == port) ||
                    (tag == "http-in" && port != null && inboundPort == port + 1) ||
                    tag?.startsWith("app-in-") == true
                if (inbound != null && ours && protocol in XRAY_SOCKS_PROTOCOLS && isLoopbackListen(listen)) {
                    val settings = inbound["settings"] as? JsonObject ?: JsonObject(emptyMap())
                    // MERGE, never replace: internal inbounds carry
                    // their own generated accounts (aether-egress —
                    // Aether presents exactly that credential), and
                    // imported configs may too. v9 replaced them with
                    // the session credential and Aether died with
                    // "upstream proxy refused the credentials".
                    val existing = (settings["accounts"] as? JsonArray).orEmpty()
                        .filter { account ->
                            val o = account as? JsonObject
                            val sameUser = (o?.get("user") as? JsonPrimitive)?.contentOrNull == credentials.user
                            val samePass = (o?.get("pass") as? JsonPrimitive)?.contentOrNull == credentials.pass
                            !(sameUser && samePass)
                        }
                    add(JsonObject(inbound + ("settings" to JsonObject(settings + mapOf(
                        "auth" to JsonPrimitive("password"),
                        "accounts" to JsonArray(existing + buildJsonObject {
                            put("user", credentials.user)
                            put("pass", credentials.pass)
                        }),
                    )))))
                    changed = true
                } else {
                    add(element)
                }
            }
        }
        return if (changed) JsonObject(root + ("inbounds" to secured)).toString() else json
    }

    fun secureSingBox(json: String, credentials: Credentials): String {
        val root = runCatching { SingBoxJson.parse(json) as? JsonObject }.getOrNull() ?: return json
        val inbounds = root["inbounds"] as? JsonArray ?: return json
        var changed = false
        val secured = buildJsonArray {
            inbounds.forEach { element ->
                val inbound = element as? JsonObject
                val tag = (inbound?.get("tag") as? JsonPrimitive)?.contentOrNull
                val type = (inbound?.get("type") as? JsonPrimitive)?.contentOrNull?.lowercase()
                val listen = (inbound?.get("listen") as? JsonPrimitive)?.contentOrNull
                if (inbound != null && type in SINGBOX_PROXY_TYPES && isLoopbackListen(listen) &&
                    tag?.startsWith("zed-lan") != true
                ) {
                    add(JsonObject(inbound + ("users" to buildJsonArray {
                        add(buildJsonObject {
                            put("username", credentials.user)
                            put("password", credentials.pass)
                        })
                    })))
                    changed = true
                } else {
                    add(element)
                }
            }
        }
        return if (changed) JsonObject(root + ("inbounds" to secured)).toString() else json
    }
}
