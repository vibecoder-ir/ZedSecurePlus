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

    /** The Serverless config's own DNS repack chain (v32):
     *  [host] = DoH resolver hostname (SNI), [ip] = the clean
     *  redirect IPv4 from dns.hosts, [outboundTag] = the raw
     *  outbound (tls-repack-dns) whose finalmask fragments the
     *  DoH ClientHello and redirects the dial to [ip]. */
    data class DnsRepack(val host: String, val ip: String, val outboundTag: String)

    /**
     * Extract the raw Serverless config's DNS repack chain, or
     * null when the config has none. This is how Serverless-as-
     * main actually resolves (patterniha shape, A54-proven):
     * dns.servers carries e.g. h2c+one://cloudflare-dns.com with
     * a tag, a routing rule sends that dns-module tag to the
     * tls-repack-dns outbound, and that outbound's
     * settings.redirect + dns.hosts pin the dial to a clean
     * Cloudflare IPv4 (188.114.99.0) while its finalmask
     * fragments the ClientHello. A lane that dials the resolver
     * at its well-known IP (1.1.1.1:443, v31) with an
     * unfragmented ClientHello dies EOF — the SNI/IP pair is
     * exactly what the filter kills.
     */
    fun serverlessDnsRepack(rawJson: String): DnsRepack? {
        val obj = runCatching {
            json.parseToJsonElement(Jsonc.strip(rawJson))
        }.getOrNull() as? JsonObject ?: return null
        val dns = obj["dns"] as? JsonObject ?: return null
        val servers = (dns["servers"] as? JsonArray).orEmpty()
        val rules = ((obj["routing"] as? JsonObject)?.get("rules") as? JsonArray).orEmpty()
        val outbounds = (obj["outbounds"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        fun str(o: JsonObject, k: String): String? =
            runCatching { o[k]?.jsonPrimitive?.content }.getOrNull()
        for (entry in servers) {
            val server = entry as? JsonObject ?: continue
            val address = str(server, "address") ?: continue
            val serverTag = str(server, "tag")?.takeIf { it.isNotBlank() } ?: continue
            // h2c+one://host/path, https://host/path, quic://host…
            val host = address.substringAfter("://", "")
                .substringBefore('/').substringBefore(':').trim().lowercase()
            if (host.isEmpty() || '.' !in host) continue
            val outboundTag = rules.mapNotNull { it as? JsonObject }
                .firstOrNull { rule ->
                    val tags = when (val v = rule["inboundTag"]) {
                        is JsonArray -> v.mapNotNull {
                            runCatching { it.jsonPrimitive.content }.getOrNull()
                        }
                        else -> listOfNotNull(
                            runCatching { v?.jsonPrimitive?.content }.getOrNull(),
                        )
                    }
                    serverTag in tags
                }?.let { str(it, "outboundTag") } ?: continue
            val outbound = outbounds.firstOrNull { str(it, "tag") == outboundTag }
                ?: continue
            if (str(outbound, "protocol")?.lowercase() !in
                setOf("freedom", "direct")
            ) continue
            val redirect = (outbound["settings"] as? JsonObject)
                ?.let { str(it, "redirect") } ?: continue
            val redirectHost = redirect.substringBefore(':').trim()
            val hosts = dns["hosts"] as? JsonObject
            val pinned = when (val v = hosts?.get(redirectHost)) {
                is JsonArray -> v.mapNotNull {
                    runCatching { it.jsonPrimitive.content }.getOrNull()
                }
                else -> listOfNotNull(
                    runCatching { v?.jsonPrimitive?.content }.getOrNull(),
                )
            }
            val ip = pinned.firstOrNull { candidate ->
                candidate.count { it == '.' } == 3 &&
                    candidate.all { it.isDigit() || it == '.' }
            } ?: continue
            return DnsRepack(host, ip, outboundTag)
        }
        return null
    }

    /**
     * DoH resolver for a pure Serverless lane, as (host, dial IP).
     * v32: prefer the config's own repack chain (host + clean
     * redirect IP — the A54-proven main-mode path); the v31
     * well-known-IP pin (cloudflare-dns.com -> 1.1.1.1) died EOF
     * through the lane. Plain https:// resolvers with a known IP
     * remain the fallback for configs without a repack chain.
     */
    fun dohResolver(rawJson: String): Pair<String, String>? {
        serverlessDnsRepack(rawJson)?.let { return it.host to it.ip }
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
