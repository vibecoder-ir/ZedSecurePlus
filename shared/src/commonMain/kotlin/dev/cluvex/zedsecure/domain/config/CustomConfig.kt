package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive

data class CustomConfigInfo(
    val remarks: String?,
    val protocol: String?,
    val address: String?,
    val port: Int?,
) {
    val label: String
        get() = listOfNotNull(protocol?.uppercase(), "Custom").joinToString(" · ")
}

object CustomConfig {
    private val json = Json { ignoreUnknownKeys = true; isLenient = true }

    private val PROXY_PROTOCOLS = setOf(
        "vless", "vmess", "trojan", "shadowsocks", "socks", "http",
        "wireguard", "hysteria2", "hysteria",
    )

    fun looksLikeCustomJson(text: String): Boolean {
        val t = Jsonc.strip(text).trim()
        if (!t.startsWith("{") && !t.startsWith("[")) return false

        return t.contains("outbounds") && !SingBoxJson.isSingBox(t)
    }

    fun inspect(rawJson: String): CustomConfigInfo {
        val root = runCatching { json.parseToJsonElement(Jsonc.strip(rawJson)) }.getOrNull()
        val obj = root as? JsonObject ?: return CustomConfigInfo(null, null, null, null)

        val remarks = obj["remarks"]?.let {
            runCatching { it.jsonPrimitive.content }.getOrNull()
        }?.takeIf { it.isNotBlank() }

        val outbound = (obj["outbounds"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }
            ?.firstOrNull { ob ->
                val p = runCatching { ob["protocol"]?.jsonPrimitive?.content }.getOrNull()
                p != null && p.lowercase() in PROXY_PROTOCOLS
            }

        val protocol = runCatching { outbound?.get("protocol")?.jsonPrimitive?.content }.getOrNull()
        val settings = outbound?.get("settings") as? JsonObject

        val node = (settings?.get("vnext") as? JsonArray)?.firstOrNull() as? JsonObject
            ?: (settings?.get("servers") as? JsonArray)?.firstOrNull() as? JsonObject
            ?: settings

        val address = runCatching { node?.get("address")?.jsonPrimitive?.content }.getOrNull()
        val port = runCatching { node?.get("port")?.jsonPrimitive?.content?.toIntOrNull() }.getOrNull()

        return CustomConfigInfo(remarks, protocol, address, port)
    }

    private val UDP_PROTOCOLS = setOf("wireguard", "hysteria2", "hysteria")

    private val SERVERLESS_PROTOCOLS = setOf("freedom", "direct", "blackhole", "block", "dns", "loopback")

    /**
     * MITM-DomainFronting / serverless-like raw config: no real
     * external proxy outbound — only freedom/direct/dns/blackhole/
     * loopback plus socks/http outbounds dialing 127.0.0.1 (the
     * config's own MITM inbounds, e.g. 10808/11666/11777). A forced
     * resolver in such a config dials direct and dies EOF (A54 log),
     * so it must keep its own DNS exactly like Serverless.
     */
    fun isMitmOrServerless(rawJson: String): Boolean {
        if (isServerless(rawJson)) return true
        // Robust markers (v20): remarks / tls-decrypt inbounds /
        // certificateFile identify MITM-DomainFronting even if a
        // variant adds a socks/http outbound to a non-loopback
        // helper; such configs must keep their own DNS verbatim.
        val lower = rawJson.lowercase()
        if ("mitm" in lower || "domainfronting" in lower || "domain-fronting" in lower ||
            "serverless" in lower || "tls-decrypt" in lower ||
            "certificatefile" in lower
        ) return true
        val obj = runCatching { json.parseToJsonElement(Jsonc.strip(rawJson)) }.getOrNull() as? JsonObject ?: return false
        val outbounds = (obj["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        if (outbounds.isEmpty()) return false
        var hasFreedom = false
        for (ob in outbounds) {
            val proto = runCatching { ob["protocol"]?.jsonPrimitive?.content?.lowercase() }.getOrNull() ?: return false
            when (proto) {
                in SERVERLESS_PROTOCOLS -> if (proto == "freedom" || proto == "direct") hasFreedom = true
                "socks", "http" -> {
                    val servers = ((ob["settings"] as? JsonObject)?.get("servers") as? JsonArray)
                        ?.mapNotNull { it as? JsonObject }.orEmpty()
                    val addrs = servers.mapNotNull {
                        runCatching { it["address"]?.jsonPrimitive?.content }.getOrNull()
                    } + listOfNotNull(runCatching {
                        (ob["settings"] as? JsonObject)?.get("address")?.jsonPrimitive?.content
                    }.getOrNull())
                    if (addrs.isEmpty() || addrs.any { it !in setOf("127.0.0.1", "localhost", "::1") }) return false
                }
                else -> return false
            }
        }
        return hasFreedom
    }

    fun isServerless(rawJson: String): Boolean {
        val obj = runCatching { json.parseToJsonElement(Jsonc.strip(rawJson)) }.getOrNull() as? JsonObject ?: return false
        val protocols = (obj["outbounds"] as? JsonArray)?.mapNotNull { ob ->
            runCatching { (ob as? JsonObject)?.get("protocol")?.jsonPrimitive?.content?.lowercase() }.getOrNull()
        }.orEmpty()
        return protocols.isNotEmpty() && protocols.all { it in SERVERLESS_PROTOCOLS } &&
            protocols.any { it == "freedom" || it == "direct" }
    }

    private val KNOWN_DOH_IPS = mapOf(
        "cloudflare-dns.com" to "1.1.1.1",
        "dns.cloudflare.com" to "162.159.61.8",
        "one.one.one.one" to "1.1.1.1",
        "dns.google" to "8.8.8.8",
        "dns.quad9.net" to "9.9.9.9",
        "doh.opendns.com" to "146.112.41.2",
        "dns.adguard-dns.com" to "94.140.14.14",
        "dns.alidns.com" to "223.5.5.5",
        "doh.pub" to "1.12.12.12",
        "dns.sb" to "45.11.45.11",
    )

    /**
     * First DoH resolver in a raw config's own dns.servers, as
     * (host, pinned IP), or null. v31: a pure Serverless lane's
     * DNS rides DoH/443 through the lane (the flow its finalmask
     * protects); the config's own resolver is proven on that
     * egress in main mode, so prefer it over a hardcoded one.
     * Unknown hosts return null (caller falls back) rather than
     * needing a plaintext lookup to bootstrap.
     */
    fun dohResolver(rawJson: String): Pair<String, String>? {
        val obj = runCatching {
            json.parseToJsonElement(Jsonc.strip(rawJson))
        }.getOrNull() as? JsonObject ?: return null
        val servers = ((obj["dns"] as? JsonObject)?.get("servers") as? JsonArray).orEmpty()
        for (entry in servers) {
            val address = when (entry) {
                is JsonObject -> runCatching {
                    entry["address"]?.jsonPrimitive?.content
                }.getOrNull()
                else -> runCatching { entry.jsonPrimitive.content }.getOrNull()
            } ?: continue
            if (!address.startsWith("https://")) continue
            val host = address.removePrefix("https://")
                .substringBefore('/').substringBefore(':').trim().lowercase()
            val ip = KNOWN_DOH_IPS[host] ?: continue
            return host to ip
        }
        return null
    }

    fun tcpProbeable(rawJson: String): Boolean {
        val obj = runCatching { json.parseToJsonElement(Jsonc.strip(rawJson)) }.getOrNull() as? JsonObject
            ?: return false
        val outbounds = (obj["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject } ?: return false

        if (outbounds.any { ob ->
                ((ob["streamSettings"] as? JsonObject)?.get("sockopt") as? JsonObject)
                    ?.get("dialerProxy") != null
            }
        ) return false
        val proxy = outbounds.firstOrNull { ob ->
            val p = runCatching { ob["protocol"]?.jsonPrimitive?.content }.getOrNull()
            p != null && p.lowercase() in PROXY_PROTOCOLS
        } ?: return false
        val protocol = runCatching { proxy["protocol"]?.jsonPrimitive?.content }.getOrNull()?.lowercase()
        return protocol != null && protocol !in UDP_PROTOCOLS
    }
}
