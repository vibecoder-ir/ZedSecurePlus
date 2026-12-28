package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Domain/IP kill switch (v12): user-listed domains and IPs/CIDRs are
 * blocked even while the main VPN is off, and the same list is merged
 * into the main routing when the VPN starts.
 *
 * Android allows exactly ONE active VpnService interface, so this is
 * a hand-off, never two tunnels at once and never a fake "blocked"
 * state:
 *  - VPN off: ZedVpnService runs blocklist-only mode — a local TUN
 *    whose sing-box front rejects the listed domains/IPs (DNS is
 *    hijacked into normal Cloudflare DoH; the reject rules, not
 *    DNS, do the blocking) and sends everything else direct.
 *  - VPN on: the blocklist-only TUN stops first, then the main
 *    tunnel starts with these block rules merged ahead of lane/user
 *    rules (Xray assemble/raw, sing-box front/main). OpenConnect /
 *    system IKEv2 mains cannot take merged rules; the service logs
 *    that honestly instead of pretending the list is enforced.
 *  - VPN stops / device boots with the feature on: blocklist-only
 *    mode resumes (boot needs the VPN permission already granted).
 *
 * Pure config logic here; the service owns the hand-off.
 */
object DomainKillSwitch {

    const val XRAY_BLOCK_TAG = "zed-domain-killswitch"

    data class Lists(val domains: List<String> = emptyList(), val ips: List<String> = emptyList()) {
        val isEmpty: Boolean get() = domains.isEmpty() && ips.isEmpty()
        val isNotEmpty: Boolean get() = !isEmpty
    }

    fun listsOf(domains: Collection<String>, ips: Collection<String>): Lists = Lists(
        domains.mapNotNull<String, String> { normalizeDomain(it) }.distinct().sorted(),
        ips.mapNotNull<String, String> { normalizeIp(it) }.distinct().sorted(),
    )

    /** A URL or wildcard host entry -> "example.com"; null if the
     *  entry is not a plausible domain. A leading "*." is accepted
     *  and means the same as the bare domain (suffix match). */
    fun normalizeDomain(raw: String): String? {
        var value = raw.trim().lowercase()
        if (value.isEmpty() || value.startsWith("#")) return null
        value = value.substringAfter("://", value)
        value = value.substringBefore('/').substringBefore('?').substringBefore('#')
        value = value.substringAfter('@')
        if (value.startsWith("*.")) value = value.drop(2)
        value = value.trim('.')
        // Strip a :port suffix (but not an IPv6 literal).
        if (value.count { it == ':' } == 1) value = value.substringBefore(':')
        if (value.isEmpty() || value.length > 253 || ' ' in value) return null
        if (XrayJsonBuilder.isIpLiteral(value)) return null
        val labels = value.split('.')
        if (labels.size < 2) return null
        val labelOk = Regex("[a-z0-9]([a-z0-9-]*[a-z0-9])?")
        if (labels.any { it.isEmpty() || it.length > 63 || !labelOk.matches(it) }) return null
        if (labels.last().all { it.isDigit() }) return null
        return value
    }

    /** IPv4/IPv6 address or CIDR, normalized; null if invalid. */
    fun normalizeIp(raw: String): String? {
        val value = raw.trim().lowercase().removeSurrounding("[", "]")
        if (value.isEmpty() || value.startsWith("#")) return null
        val address = value.substringBefore('/')
        val prefix = value.substringAfter('/', "")
        if (prefix.isNotEmpty()) {
            val bits = prefix.toIntOrNull() ?: return null
            val max = if (':' in address) 128 else 32
            if (bits !in 0..max) return null
        }
        if (!XrayJsonBuilder.isIpLiteral(address)) return null
        if (':' !in address) {
            val parts = address.split('.')
            if (parts.size != 4 || parts.any { (it.toIntOrNull() ?: -1) !in 0..255 }) return null
        }
        return value
    }

    /** Xray routing domain entries: suffix match incl. subdomains. */
    fun xrayDomains(lists: Lists): List<String> = lists.domains.map { "domain:$it" }

    /** The Xray block rule, or null when the list is empty. */
    fun xrayRule(lists: Lists): JsonObject? {
        if (lists.isEmpty) return null
        return buildJsonObject {
            put("type", "field")
            put("outboundTag", XRAY_BLOCK_TAG)
            if (lists.domains.isNotEmpty()) putJsonArray("domain") {
                xrayDomains(lists).forEach { add(it) }
            }
            if (lists.ips.isNotEmpty()) putJsonArray("ip") {
                lists.ips.forEach { add(it) }
            }
        }
    }

    fun xrayBlockOutbound(): JsonObject = buildJsonObject {
        put("tag", XRAY_BLOCK_TAG)
        put("protocol", "blackhole")
    }

    /**
     * Merge the block rule into a built Xray config (raw/custom or
     * any config assemble did not already cover): after the adult
     * rule when present, ahead of every other rule; blackhole
     * outbound added once. Idempotent. Empty list = unchanged.
     */
    fun mergeIntoXray(json: String, lists: Lists): String {
        val rule = xrayRule(lists) ?: return json
        val root = runCatching {
            kotlinx.serialization.json.Json.parseToJsonElement(Jsonc.strip(json)) as? JsonObject
        }.getOrNull() ?: return json
        val routing = root["routing"] as? JsonObject
        val rules = (routing?.get("rules") as? JsonArray).orEmpty()
            .filterNot { el ->
                (el as? JsonObject)?.string("outboundTag") == XRAY_BLOCK_TAG
            }
        val adultIdx = rules.indexOfFirst { el ->
            (el as? JsonObject)?.string("outboundTag") == AdultBlock.XRAY_BLOCK_TAG ||
                (el as? JsonObject)?.string("outboundTag") == "block" &&
                ((el as? JsonObject)?.get("domain") as? JsonArray)
                    ?.any { (it as? JsonPrimitive)?.contentOrNull?.contains("category-porn") == true } == true
        }
        val insertAt = if (adultIdx >= 0) adultIdx + 1 else 0
        val newRules = rules.toMutableList().apply { add(insertAt, rule) }
        val outbounds = (root["outbounds"] as? JsonArray).orEmpty()
            .filterNot { (it as? JsonObject)?.string("tag") == XRAY_BLOCK_TAG }
        val merged = JsonObject(buildMap<String, JsonElement> {
            putAll(root)
            put("outbounds", JsonArray(outbounds + xrayBlockOutbound()))
            put("routing", JsonObject(buildMap<String, JsonElement> {
                routing?.let { putAll(it) }
                if (routing?.get("domainStrategy") == null) {
                    put("domainStrategy", JsonPrimitive("AsIs"))
                }
                put("rules", JsonArray(newRules))
            }))
        })
        return merged.toString()
    }

    /** The sing-box reject rule, or null when the list is empty. */
    fun singBoxRule(lists: Lists): JsonObject? {
        if (lists.isEmpty) return null
        return buildJsonObject {
            if (lists.domains.isNotEmpty()) {
                putJsonArray("domain_suffix") { lists.domains.forEach { add(it) } }
            }
            if (lists.ips.isNotEmpty()) {
                putJsonArray("ip_cidr") {
                    lists.ips.forEach { add(if ('/' in it) it else if (':' in it) "$it/128" else "$it/32") }
                }
            }
            put("action", "reject")
        }
    }

    /**
     * Merge the reject rule into a sing-box config: after the
     * sniff/hijack-dns/package-guard/adult prelude, ahead of lane
     * and user rules. Idempotent (own rule is recognised by its
     * exact domain_suffix/ip_cidr content and replaced).
     */
    fun mergeIntoSingBox(json: String, lists: Lists): String {
        val rule = singBoxRule(lists) ?: return json
        val root = SingBoxJson.parse(json) as? JsonObject ?: return json
        val route = root["route"] as? JsonObject
        val rules = (route?.get("rules") as? JsonArray).orEmpty()
            .filterNot { it == rule }
        fun isPrelude(el: JsonElement): Boolean {
            val o = el as? JsonObject ?: return false
            if (o.string("action") == "sniff" || o.string("action") == "hijack-dns") return true
            if (o == SingBoxConfigs.adultRule()) return true
            val packages = (o["package_name"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            return packages == listOf(SingBoxConfigs.BLOCKED_APP) &&
                o.string("action") == "reject"
        }
        val prelude = rules.takeWhile(::isPrelude)
        val rest = rules.drop(prelude.size)
        val merged = JsonObject(buildMap<String, JsonElement> {
            putAll(root)
            put("route", JsonObject(buildMap<String, JsonElement> {
                route?.let { putAll(it) }
                put("rules", JsonArray(prelude + rule + rest))
            }))
        })
        return SingBoxJson.encode(merged)
    }

    /**
     * Blocklist-only sing-box config for when the main VPN is off:
     * TUN, DNS hijacked into normal Cloudflare DoH (direct detour,
     * pinned IP + TLS server_name), adult reject, kill-switch
     * reject, everything
     * else direct. This is a real local firewall TUN — Android shows
     * the VPN icon and it costs some battery; the UI says so.
     */
    fun blocklistOnlyConfig(lists: Lists, ipv6: Boolean = true): String {
        val root = buildJsonObject {
            putJsonObject("log") { put("level", "info") }
            putJsonObject("dns") {
                putJsonArray("servers") {
                    SingBoxConfigs.cloudflareDnsServers(detour = "direct").forEach { add(it) }
                }
                put("final", AdultBlock.SINGBOX_DNS_TAG)
                if (!ipv6) put("strategy", "ipv4_only")
            }
            putJsonArray("inbounds") {
                addJsonObject {
                    put("type", "tun")
                    put("tag", SingBoxConfigs.TUN_TAG)
                    putJsonArray("address") {
                        add(JsonPrimitive("172.19.0.1/30"))
                        add(JsonPrimitive("fdfe:dcba:9876::1/126"))
                    }
                    put("auto_route", true)
                    put("strict_route", true)
                }
            }
            putJsonArray("outbounds") {
                addJsonObject {
                    put("type", "direct")
                    put("tag", "direct")
                }
            }
            putJsonObject("route") {
                putJsonArray("rules") {
                    addJsonObject {
                        put("inbound", SingBoxConfigs.TUN_TAG)
                        put("action", "sniff")
                    }
                    addJsonObject {
                        put("protocol", "dns")
                        put("action", "hijack-dns")
                    }
                    add(SingBoxConfigs.adultRule())
                    singBoxRule(lists)?.let { add(it) }
                    if (!ipv6) addJsonObject {
                        put("ip_version", 6)
                        put("action", "reject")
                    }
                }
                put("final", "direct")
                put("auto_detect_interface", true)
            }
        }
        return SingBoxJson.encode(root)
    }

    private fun JsonObject.string(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull
}
