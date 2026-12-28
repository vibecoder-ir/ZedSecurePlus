package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.platform.secureRandomToken
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

object SingBoxConfigs {
    const val TUN_TAG = "zed-tun"

    const val LOCAL_TAG = "zed-local"

    const val BLOCKED_APP = "zedsecure.blocked"

    data class Prepared(
        val json: String,

        val socksPort: Int,

        val addedTun: Boolean,
    )

    fun prepareForDevice(
        json: String,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        ipv6: Boolean = true,

        device: DeviceOptions = DeviceOptions(),

        lan: XrayJsonBuilder.LanShare? = null,
    ): Prepared {
        val given = SingBoxJson.parse(json) as? JsonObject
            ?: throw IllegalArgumentException("the sing-box config is not a JSON object")
        val localPort = openLocalPort(given)
        val root = ImportedListeners.singBox(given)
        val inbounds = inboundsOf(root)

        val hasTun = inbounds.any { it.string("type") == "tun" }

        val newInbounds = buildJsonArray {
            if (!hasTun) add(tunInbound(ipv6, device))

            inbounds.forEach { add(if (it.string("type") == "tun") withDeviceOptions(it, device) else it) }
            if (localPort == null) add(localInbound(socksPort))
            lanInbounds(lan, inbounds).forEach { add(it) }
        }

        val route = root["route"] as? JsonObject
        val baseRoute = if (hasTun) route else routeForAddedTun(route)
        val newRoute = if (ipv6) baseRoute else {
            val rules = (baseRoute?.get("rules") as? JsonArray).orEmpty()
            val hasReject = rules.any { el ->
                val o = el as? JsonObject
                (o?.get("ip_version") as? JsonPrimitive)?.contentOrNull == "6" &&
                    o.string("action") == "reject"
            }
            if (hasReject) baseRoute else JsonObject(buildMap<String, JsonElement> {
                baseRoute?.let { putAll(it) }
                put("rules", JsonArray(rules + buildJsonObject {
                    put("ip_version", 6)
                    put("action", "reject")
                }))
            })
        }

        val prepared = JsonObject(buildMap {
            putAll(root)
            put("inbounds", newInbounds)
            if (newRoute != null) put("route", newRoute)
            experimentalWithCache(root, device)?.let { put("experimental", it) }
            ntp(root, device)?.let { put("ntp", it) }
        })
        return Prepared(
            SingBoxJson.encode(applyAdultBlock(prepared)),
            localPort ?: socksPort,
            addedTun = !hasTun,
        )
    }

    data class PreparedDesktop(
        val json: String,

        val socksPort: Int,

        val clashApi: String,

        val clashSecret: String?,
    )

    fun prepareForDesktop(
        json: String,
        socksPort: Int,
        clashApiPort: Int,
        lan: XrayJsonBuilder.LanShare? = null,
    ): PreparedDesktop {
        val given = SingBoxJson.parse(json) as? JsonObject
            ?: throw IllegalArgumentException("the sing-box config is not a JSON object")
        val localPort = openLocalPort(given)
        val root = ImportedListeners.singBox(given)
        val inbounds = inboundsOf(root).filter { it.string("type") != "tun" }
        val newInbounds = buildJsonArray {
            inbounds.forEach { add(it) }
            if (localPort == null) add(localInbound(socksPort))
            lanInbounds(lan, inbounds).forEach { add(it) }
        }

        val experimental = root["experimental"] as? JsonObject
        val clash = experimental?.get("clash_api") as? JsonObject
        val controller = clash?.string("external_controller")?.takeIf { it.isNotBlank() } ?: "127.0.0.1:$clashApiPort"
        val secret = clash?.string("secret")?.takeIf { it.isNotBlank() } ?: secureRandomToken(32)
        val newExperimental = JsonObject(buildMap<String, JsonElement> {
            experimental?.let { putAll(it) }
            put("clash_api", JsonObject(buildMap {
                clash?.let { putAll(it) }
                put("external_controller", JsonPrimitive(controller))
                put("secret", JsonPrimitive(secret))
            }))
        })

        val route = root["route"] as? JsonObject
        val rules = (route?.get("rules") as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val newRules = buildJsonArray {
            if (rules.none { it.string("action") == "sniff" && it["inbound"] == null }) {
                add(buildJsonObject { put("action", "sniff") })
            }
            if (rules.none { it.string("action") == "hijack-dns" }) add(buildJsonObject {
                put("protocol", "dns")
                put("action", "hijack-dns")
            })
            rules.forEach { add(it) }
        }
        val newRoute = JsonObject(buildMap<String, JsonElement> {
            route?.let { putAll(it) }
            put("rules", newRules)
        })

        val prepared = JsonObject(buildMap {
            putAll(root)
            put("inbounds", newInbounds)
            put("route", newRoute)
            put("experimental", newExperimental)
            lockedServices(root)?.let { put("services", it) }
        })
        return PreparedDesktop(
            json = SingBoxJson.encode(applyAdultBlock(prepared)),
            socksPort = localPort ?: socksPort,
            clashApi = controller,
            clashSecret = secret,
        )
    }

    fun localPortOf(json: String): Int? {
        val inbounds = (SingBoxJson.parse(json) as? JsonObject)?.let(::inboundsOf).orEmpty()
        return inbounds.firstOrNull { it.string("tag") == LOCAL_TAG }?.int("listen_port") ?: openLocalPort(inbounds)
    }

    private fun inboundsOf(root: JsonObject): List<JsonObject> =
        (root["inbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()

    private fun openLocalPort(root: JsonObject): Int? = openLocalPort(inboundsOf(root))

    private fun openLocalPort(inbounds: List<JsonObject>): Int? = inbounds.firstNotNullOfOrNull { inbound ->
        val type = inbound.string("type")
        val listen = inbound.string("listen")
        val open = (inbound["users"] as? JsonArray).isNullOrEmpty()
        if ((type == "mixed" || type == "socks") && open && listen != null && ImportedListeners.isLoopback(listen)) {
            inbound.int("listen_port")
        } else null
    }

    private fun lanInbounds(lan: XrayJsonBuilder.LanShare?, taken: List<JsonObject>): List<JsonObject> {
        if (lan == null || !lan.isUsable) return emptyList()
        val ports = taken.mapNotNull { it.int("listen_port") }
        val wanted = listOfNotNull("socks" to lan.port, ("http" to lan.port + 1).takeIf { lan.http })
        return wanted.filter { (_, port) -> port !in ports }.map { (type, port) ->
            buildJsonObject {
                put("type", type)
                put("tag", "zed-lan-$type")
                put("listen", "0.0.0.0")
                put("listen_port", port)
                if (lan.auth) putJsonArray("users") {
                    add(buildJsonObject {
                        put("username", lan.username)
                        put("password", lan.password)
                    })
                }
            }
        }
    }

    data class DeviceOptions(

        val stack: String = "",
        val strictRoute: Boolean = false,

        val mtu: Int = 0,

        val storeCache: Boolean = false,

        val ntpServer: String = "",
    )

    private fun tunInbound(ipv6: Boolean, device: DeviceOptions) = buildJsonObject {
        put("type", "tun")
        put("tag", TUN_TAG)
        putJsonArray("address") {
            add(JsonPrimitive("172.19.0.1/30"))
            // Always capture ::/0, even with IPv6 off: otherwise v6
            // bypasses the VPN entirely. The ip_version reject +
            // AAAA suppression below make it fail closed, not leak.
            add(JsonPrimitive("fdfe:dcba:9876::1/126"))
        }
        put("auto_route", true)

        if (device.stack.isNotBlank()) put("stack", device.stack)
        if (device.mtu > 0) put("mtu", device.mtu)
        if (device.strictRoute) put("strict_route", true)
    }

    private fun withDeviceOptions(tun: JsonObject, device: DeviceOptions): JsonObject {
        val changes = buildMap<String, JsonElement> {
            if (device.stack.isNotBlank()) put("stack", JsonPrimitive(device.stack))
            if (device.strictRoute) put("strict_route", JsonPrimitive(true))
        }
        return if (changes.isEmpty()) tun else JsonObject(tun + changes)
    }

    private fun experimentalWithCache(root: JsonObject, device: DeviceOptions): JsonElement? {
        if (!device.storeCache) return null
        val experimental = root["experimental"] as? JsonObject
        if ((experimental?.get("cache_file") as? JsonObject) != null) return null
        return JsonObject(
            buildMap<String, JsonElement> {
                experimental?.let { putAll(it) }
                put("cache_file", buildJsonObject { put("enabled", true) })
            },
        )
    }

    private fun ntp(root: JsonObject, device: DeviceOptions): JsonElement? {
        if (device.ntpServer.isBlank() || root["ntp"] != null) return null
        return buildJsonObject {
            put("enabled", true)
            put("server", device.ntpServer)
            put("interval", "30m")
        }
    }

    /**
     * [hijackDns] false is for the per-app front ONLY: app DNS must
     * stay an ordinary per-package flow into its lane/default Xray
     * inbound (where port 53 is hijacked into that config's own
     * dns-module). Hijacking in the front resolved every app through
     * the front's family DoH detouring via the default lane, which
     * died EOF on a Serverless main (v13 A54 log) and mismatched
     * lane DNS. A sing-box main keeps hijack + family resolver.
     */
    fun guardForDevice(json: String, hijackDns: Boolean = true): String {
        val root = SingBoxJson.parse(json) as? JsonObject ?: return json
        val route = root["route"] as? JsonObject
        val rules = (route?.get("rules") as? JsonArray).orEmpty()
        val guard = buildJsonObject {
            putJsonArray("package_name") { add(BLOCKED_APP) }
            put("action", "reject")
        }
        val guarded = rules.firstOrNull() == guard
        val experimental = root["experimental"] as? JsonObject
        val lockedClash = (experimental?.get("clash_api") as? JsonObject)
            ?.takeIf { !it.string("external_controller").isNullOrBlank() && it.string("secret").isNullOrBlank() }
            ?.let { JsonObject(it + ("secret" to JsonPrimitive(secureRandomToken(32)))) }
        val lockedServices = lockedServices(root)
        val changes = buildMap<String, JsonElement> {
            if (!guarded) put("route", JsonObject(buildMap<String, JsonElement> {
                route?.let { putAll(it) }
                put("rules", JsonArray(listOf<JsonElement>(guard) + rules))
            }))
            if (lockedClash != null) put("experimental", JsonObject(experimental + ("clash_api" to lockedClash)))
            if (lockedServices != null) put("services", lockedServices)
        }
        // Adult block is applied here too, so a config that reaches the
        // engine without prepareForDevice is still forced. Idempotent:
        // an already-forced config encodes back unchanged.
        val forced = applyAdultBlock(JsonObject(root + changes), hijackDns = hijackDns)
        return if (forced == root) json else SingBoxJson.encode(forced)
    }

    /** The always-on adult reject rule (see [AdultBlock]). No geosite
     *  rule-set is fetched: keyword/regex/suffix + family DoH only, so
     *  nothing here depends on a download succeeding. */
    fun adultRule(): JsonObject = buildJsonObject {
        putJsonArray("domain_keyword") { AdultBlock.KEYWORDS.forEach { add(it) } }
        putJsonArray("domain_regex") { add(AdultBlock.TOKEN_REGEX) }
        putJsonArray("domain_suffix") { AdultBlock.DOMAIN_SUFFIXES.forEach { add(it) } }
        put("action", "reject")
    }

    /**
     * Force the adult block into a sing-box config: adult reject rule
     * ahead of every user rule (after the package guard / sniff /
     * hijack-dns prelude, which it needs to see domains), DNS servers
     * replaced by Cloudflare for Families DoH, and every
     * domain_resolver reference repointed at it. Idempotent.
     */
    fun applyAdultBlock(root: JsonObject, hijackDns: Boolean = true): JsonObject {
        val route = root["route"] as? JsonObject
        val rules = (route?.get("rules") as? JsonArray).orEmpty()
            .filterNot { it == adultRule() }
            .filterNot {
                // Front (hijackDns=false): no hijack-dns may survive,
                // or app DNS never reaches its lane (see guardForDevice).
                !hijackDns && (it as? JsonObject)?.string("action") == "hijack-dns"
            }
        fun isPrelude(rule: JsonElement): Boolean {
            val o = rule as? JsonObject ?: return false
            if (o.string("action") == "sniff" || o.string("action") == "hijack-dns") return true
            val packages = (o["package_name"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            return packages == listOf(BLOCKED_APP) && o.string("action") == "reject"
        }
        val prelude = rules.takeWhile(::isPrelude).toMutableList()
        val rest = rules.drop(prelude.size)
        if (prelude.none { (it as? JsonObject)?.string("action") == "sniff" }) {
            prelude += buildJsonObject { put("action", "sniff") }
        }
        if (hijackDns && prelude.none { (it as? JsonObject)?.string("action") == "hijack-dns" }) {
            prelude += buildJsonObject {
                put("protocol", "dns")
                put("action", "hijack-dns")
            }
        }
        val newRoute = JsonObject(buildMap<String, JsonElement> {
            route?.let { putAll(it) }
            put("rules", JsonArray(prelude + adultRule() + rest))
            route?.get("default_domain_resolver")?.let {
                put("default_domain_resolver", familyResolverRef(it))
            }
        })

        val dns = root["dns"] as? JsonObject
        val oldServers = (dns?.get("servers") as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        val finalTag = dns?.string("final")
        // Keep the tunnel detour the config chose for DNS, if any: the
        // family query then rides the proxy instead of leaking direct.
        val detour = (oldServers.firstOrNull { it.string("tag") == finalTag }
            ?: oldServers.firstOrNull { !it.string("detour").isNullOrBlank() })
            ?.string("detour")?.takeIf { it.isNotBlank() && it != "direct" && it != "block" }
        val fakeIpServers = oldServers.filter { it.string("type") == "fakeip" }
        // IPv6-off configs carry an ip_version=6 reject rule. App DNS
        // is hijacked into this resolver, so without suppression the
        // family answer hands back real AAAA and browsers dial v6
        // straight into that reject before any per-app lane (v9
        // regression). Answer AAAA/HTTPS/SVCB with empty NODATA so
        // apps use A immediately; HTTPS/SVCB carry ipv6hint.
        val ipv6Rejected = rules.any { el ->
            val o = el as? JsonObject ?: return@any false
            (o["ip_version"] as? JsonPrimitive)?.contentOrNull == "6" &&
                o.string("action") == "reject"
        }
        val newDns = JsonObject(buildMap<String, JsonElement> {
            dns?.let { putAll(it) }
            // A dns.hosts pin must not resolve an adult name around
            // the family resolver (same strip as the Xray builders).
            (dns?.get("hosts") as? JsonObject)?.let { hosts ->
                put(
                    "hosts",
                    JsonObject(
                        hosts.filterKeys {
                            !AdultBlock.matches(it) &&
                                !it.equals(AdultBlock.FAMILY_DOH_HOST, ignoreCase = true)
                        },
                    ),
                )
            }
            if (ipv6Rejected) {
                put("rules", buildJsonArray {
                    add(buildJsonObject {
                        putJsonArray("query_type") { add("AAAA"); add("HTTPS"); add("SVCB") }
                        put("action", "predefined")
                        put("rcode", "NOERROR")
                    })
                })
                if (dns?.get("strategy") == null) put("strategy", JsonPrimitive("ipv4_only"))
            } else {
                remove("rules")
            }
            put("servers", JsonArray(familyDnsServers(detour) + fakeIpServers))
            put("final", JsonPrimitive(AdultBlock.SINGBOX_DNS_TAG))
        })

        return JsonObject(buildMap<String, JsonElement> {
            putAll(root)
            put("route", newRoute)
            put("dns", newDns)
            listOf("outbounds", "endpoints").forEach { key ->
                (root[key] as? JsonArray)?.let { items ->
                    put(key, JsonArray(items.map { item ->
                        val o = item as? JsonObject ?: return@map item
                        val resolver = o["domain_resolver"] ?: return@map item
                        JsonObject(o + ("domain_resolver" to familyResolverRef(resolver)))
                    }))
                }
            }
            (root["ntp"] as? JsonObject)?.let { ntp ->
                ntp["domain_resolver"]?.let {
                    put("ntp", JsonObject(ntp + ("domain_resolver" to familyResolverRef(it))))
                }
            }
        })
    }

    /** Family DoH server + its bootstrap. The https server dials the
     *  pinned family IP (no bootstrap lookup, no unfiltered resolver)
     *  but presents tls.server_name = family.cloudflare-dns.com:
     *  the endpoint cert has no IP SANs, so dialing 1.1.1.3 without
     *  the server_name failed x509 validation on every query
     *  (v11 log) and sing-box DNS was dead. The bootstrap is plain
     *  DNS to 1.1.1.3 — itself the family filter — kept for any
     *  domain_resolver reference that still names it. */
    fun familyDnsServers(detour: String? = null): List<JsonObject> = listOf(
        buildJsonObject {
            put("type", "https")
            put("tag", AdultBlock.SINGBOX_DNS_TAG)
            put("server", AdultBlock.FAMILY_DNS_IPS.first())
            put("server_port", 443)
            put("path", "/dns-query")
            put("tls", buildJsonObject {
                put("enabled", true)
                put("server_name", AdultBlock.FAMILY_DOH_HOST)
            })
            if (!detour.isNullOrBlank()) put("detour", detour)
        },
        buildJsonObject {
            put("type", "udp")
            put("tag", AdultBlock.SINGBOX_DNS_BOOTSTRAP_TAG)
            put("server", AdultBlock.FAMILY_DNS_IPS.first())
            if (!detour.isNullOrBlank()) put("detour", detour)
        },
    )

    private fun familyResolverRef(ref: JsonElement): JsonElement = when (ref) {
        is JsonObject -> JsonObject(ref + ("server" to JsonPrimitive(AdultBlock.SINGBOX_DNS_TAG)))
        else -> JsonPrimitive(AdultBlock.SINGBOX_DNS_TAG)
    }

    private fun lockedServices(root: JsonObject): JsonArray? {
        val services = root["services"] as? JsonArray ?: return null
        val locked = services.map { element ->
            val service = element as? JsonObject
            if (service == null || service.string("type") != "api" || !service.string("secret").isNullOrBlank()) element
            else JsonObject(service + ("secret" to JsonPrimitive(secureRandomToken(32))))
        }
        return if (locked == services.toList()) null else JsonArray(locked)
    }

    private fun localInbound(port: Int) = buildJsonObject {
        put("type", "mixed")
        put("tag", LOCAL_TAG)
        put("listen", "127.0.0.1")
        put("listen_port", port)
    }

    private fun routeForAddedTun(route: JsonObject?): JsonObject {
        val rules = (route?.get("rules") as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val sniffs = rules.any { it.string("action") == "sniff" }
        val hijacks = rules.any { it.string("action") == "hijack-dns" }
        val newRules = buildJsonArray {
            if (!sniffs) add(buildJsonObject {
                put("inbound", TUN_TAG)
                put("action", "sniff")
            })
            if (!hijacks) add(buildJsonObject {
                put("protocol", "dns")
                put("action", "hijack-dns")
            })
            rules.forEach { add(it) }
        }
        return JsonObject(buildMap<String, JsonElement> {
            route?.let { putAll(it) }
            put("rules", newRules)
        })
    }

    private fun JsonObject.string(key: String): String? = (this[key] as? JsonPrimitive)?.contentOrNull

    private fun JsonObject.int(key: String): Int? =
        (this[key] as? JsonPrimitive)?.let { it.intOrNull ?: it.contentOrNull?.toIntOrNull() }
}
