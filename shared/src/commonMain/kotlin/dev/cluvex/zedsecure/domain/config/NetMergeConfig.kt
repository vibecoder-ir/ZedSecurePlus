package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject

/**
 * Net-merge config wiring, pure JSON transform.
 *
 * The Android side (NetMergeController) runs a loopback SOCKS5
 * balancer that pins every outgoing connection to one physical
 * network (Wi-Fi / cellular / ethernet) chosen by weighted random
 * per connection. This object rewrites the chosen config so its
 * proxy outbounds dial THROUGH that balancer:
 *
 *  - Xray: adds a socks outbound tagged [TAG] and sets
 *    streamSettings.sockopt.dialerProxy=[TAG] on every proxy
 *    outbound that dials the physical network itself.
 *  - sing-box: adds a socks outbound tagged [TAG] and sets
 *    detour=[TAG] on every proxy outbound / endpoint that dials
 *    the physical network itself.
 *
 * v20 fix (v18 phone verdict: merge never actually steered the
 * config that mattered): a proxy whose dialerProxy already points
 * at a freedom dialer — the `fragment` outbound, or a serverless
 * config's masked `direct`/`serverless` freedom outbound — used
 * to be SKIPPED as "already dials via X", and that freedom dialer
 * was itself excluded as non-proxy, so nothing was steered, the
 * balancer sat idle, and the proxy dialed its server host direct.
 * Worse, that direct dial resolves the server host through the
 * system resolver -> TUN -> Xray DNS module -> back through the
 * same proxy: the DNS deadlock in the v18 log
 * (`cloudflare-dns.com/dns-query: context deadline exceeded` +
 * `lookup chatgpt.com: no such host`). Now the terminal freedom
 * dialer is CLONED as [DIALER_TAG] with dialerProxy=[TAG] (its
 * fragment/finalmask settings ride along on the clone; the
 * original stays untouched for routing `direct` traffic) and the
 * proxy is repointed at the clone:
 * proxy -> cloned fragment/serverless dialer -> balancer ->
 * pinned physical network. The balancer resolves the server host
 * on that physical network, outside the TUN, so the DNS loop
 * cannot form. Steered sockopts also force
 * domainStrategy=AsIs so Xray never pre-resolves the server host
 * through its DNS module before handing the domain to the
 * balancer.
 *
 * Honest limits, by construction:
 *  - This is per-connection load balancing, NOT bonding. One TCP
 *    connection (or one UDP flow) rides exactly one network; the
 *    aggregate only grows when several connections are open at
 *    once. Mux would collapse many streams into one connection,
 *    so mux settings are stripped from the rewritten outbounds.
 *  - A proxy chained through another proxy hop in the same config
 *    is left alone: the terminal hop dials the physical network
 *    and is steered itself. Loopback socks/http (lane/engine/
 *    carrier), per-app lane tags, and Xray wireguard (which
 *    ignores sockopt.dialerProxy and would dial direct while
 *    claiming merged) are skipped and reported, never faked.
 *  - block/dns outbounds are never steered. Since v31 the
 *    `direct` outbound gets a steered clone ([DIRECT_TAG]):
 *    standalone net-merge merges ALL traffic, and Erfan's A54
 *    speedtest showed domestic/direct traffic on one network
 *    only because direct was never steered. Routing rules to
 *    `direct` are repointed at the clone EXCEPT private/LAN
 *    rules, and an explicit private-CIDR rule to the original
 *    direct is inserted so LAN never rides the balancer (a
 *    LAN address pinned to cellular is unreachable). Note:
 *    merged direct traffic leaves from two public IPs, which
 *    can upset banking logins — that is inherent to merging.
 *
 * When [port] <= 0 (toggle off) the input string is returned
 * byte-identical: no parse, no re-encode. Re-applying to an
 * already-wired config updates the balancer port instead of
 * reporting unwired, so a core swap cannot strand a stale port.
 */
object NetMergeConfig {
    const val TAG = "zed-netmerge"

    /** Clone of a terminal freedom dialer (fragment/serverless),
     *  steered through the balancer; see class doc. */
    const val DIALER_TAG = "zed-netmerge-dialer"

    /** Steered clone of the `direct` outbound (v31): routing
     *  rules to direct are repointed here, private/LAN excepted. */
    const val DIRECT_TAG = "zed-netmerge-direct"

    private val PRIVATE_CIDRS = listOf(
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
        "127.0.0.0/8", "169.254.0.0/16",
        "::1/128", "fc00::/7", "fe80::/10",
    )

    private fun JsonElement?.strings(): List<String> =
        (this as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()

    /** A routing rule that must stay on the unmerged direct:
     *  private/LAN destinations or the DNS module's own flows. */
    private fun isPrivateRule(rule: JsonObject): Boolean {
        val ips = rule["ip"].strings() + rule["ip_cidr"].strings()
        if (ips.any {
                it == "geoip:private" || it in PRIVATE_CIDRS ||
                    it.startsWith("10.") || it.startsWith("192.168.") ||
                    it.startsWith("127.") || it.startsWith("169.254.")
            }
        ) return true
        if ((rule["ip_is_private"] as? JsonPrimitive)?.contentOrNull == "true") return true
        val domains = rule["domain"].strings()
        if (domains.any { it == "geosite:private" }) return true
        if (rule["inboundTag"].strings().any { it == "dns" }) return true
        return false
    }

    data class Result(
        val json: String,
        /** Outbound tags rewritten to dial through the balancer. */
        val applied: List<String> = emptyList(),
        /** Why candidate outbounds were left alone (tag: reason),
         *  plus clone notes for dialers that were steered. */
        val skipped: List<String> = emptyList(),
        /** Mux blocks stripped so streams can spread. */
        val muxStripped: Int = 0,
    ) {
        val wired: Boolean get() = applied.isNotEmpty()
    }

    private val json = Json { ignoreUnknownKeys = true }

    private fun parse(text: String): JsonObject? =
        runCatching { json.parseToJsonElement(text) as? JsonObject }.getOrNull()

    private fun JsonObject.string(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull

    private fun isLoopback(host: String?): Boolean {
        val h = host?.trim()?.lowercase()?.removeSurrounding("[", "]") ?: return false
        return h == "localhost" || h == "::1" || h.startsWith("127.")
    }

    // ---------------------------------------------------------------- Xray

    private val XRAY_NON_PROXY = setOf(
        "freedom", "direct", "blackhole", "block", "dns", "loopback", "autoselect",
    )

    /** Freedom-family protocols that can act as a proxy's physical
     *  dialer (fragment / serverless masking lives here). */
    private val XRAY_DIALER_PROTOCOLS = setOf("freedom", "direct")

    private fun xrayDialerOf(outbound: JsonObject): String? =
        ((outbound["streamSettings"] as? JsonObject)?.get("sockopt") as? JsonObject)
            ?.string("dialerProxy")?.takeIf { it.isNotBlank() }
            ?: (outbound["proxySettings"] as? JsonObject)?.string("tag")?.takeIf { it.isNotBlank() }

    /** Copy of [outbound] with sockopt.dialerProxy=[dialer] and
     *  domainStrategy=AsIs (domain goes to the balancer, which
     *  resolves it on the pinned physical network — never through
     *  the Xray DNS module, which would loop back into the proxy),
     *  mux and proxySettings stripped. */
    private fun withXrayDialer(outbound: JsonObject, dialer: String): JsonObject {
        val stream = outbound["streamSettings"] as? JsonObject
        val sockopt = stream?.get("sockopt") as? JsonObject
        return buildJsonObject {
            outbound.forEach { (k, v) ->
                when (k) {
                    "mux", "proxySettings", "streamSettings" -> Unit
                    else -> put(k, v)
                }
            }
            putJsonObject("streamSettings") {
                stream?.forEach { (k, v) -> if (k != "sockopt") put(k, v) }
                putJsonObject("sockopt") {
                    sockopt?.forEach { (k, v) ->
                        if (k != "dialerProxy" && k != "domainStrategy") put(k, v)
                    }
                    put("dialerProxy", dialer)
                    put("domainStrategy", "AsIs")
                }
            }
        }
    }

    fun applyXray(configJson: String, port: Int): Result {
        if (port <= 0) return Result(configJson)
        val root = parse(configJson) ?: return Result(configJson, skipped = listOf("root: not a JSON object"))
        val outbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }
            ?: return Result(configJson, skipped = listOf("root: no outbounds array"))
        val byTag = outbounds.mapNotNull { o -> o.string("tag")?.let { it to o } }.toMap()

        val applied = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        var muxStripped = 0
        // Terminal freedom dialer tag -> clone tag, one clone each.
        val clones = LinkedHashMap<String, JsonObject>()

        fun cloneTagFor(terminalTag: String): String {
            val base = if (terminalTag == "fragment" || terminalTag == "serverless") {
                DIALER_TAG
            } else {
                "$DIALER_TAG-$terminalTag"
            }
            if (base !in byTag || clones.values.any { it.string("tag") == base }) return base
            var i = 2
            while ("$base-$i" in byTag) i++
            return "$base-$i"
        }

        /** Follow [start]'s dialer chain. Returns the terminal
         *  outbound, or null on a cycle / dangling tag. */
        fun terminalOf(start: JsonObject): JsonObject? {
            val seen = mutableSetOf<String>()
            var cursor = start
            while (true) {
                val next = xrayDialerOf(cursor) ?: return cursor
                if (next == TAG) return cursor
                if (!seen.add(next)) return null
                cursor = byTag[next] ?: return null
            }
        }

        val rewritten = outbounds.map { outbound ->
            val tag = outbound.string("tag")
            val protocol = outbound.string("protocol")?.lowercase()
            val settings = outbound["settings"] as? JsonObject
            val dialer = xrayDialerOf(outbound)
            val reason = when {
                protocol == null -> "no protocol"
                protocol in XRAY_NON_PROXY -> "non-proxy protocol $protocol"
                tag == null -> "no tag"
                tag == TAG || tag == DIALER_TAG || tag.startsWith("$DIALER_TAG-") ->
                    "already net-merge"
                tag in setOf("direct", "block", "dns-out", "dns_out", "chain-out") ->
                    "builtin/carrier tag"
                tag.startsWith("out-profile_") -> "per-app lane keeps its own config"
                protocol == "wireguard" ->
                    "xray wireguard ignores dialerProxy; would dial direct unmerged"
                (protocol == "socks" || protocol == "http") &&
                    isLoopback(settings?.string("address")) ->
                    "loopback $protocol (lane/engine/carrier)"
                else -> null
            }
            if (reason != null) {
                if (protocol != null && protocol !in XRAY_NON_PROXY) {
                    skipped += "${tag ?: "?"}: $reason"
                }
                return@map outbound
            }
            // Already steered (re-apply after a core swap): keep
            // the wiring, the balancer port is refreshed below.
            if (dialer == TAG || (dialer != null && dialer.startsWith(DIALER_TAG))) {
                applied += tag!!
                return@map outbound
            }
            if (dialer == null) {
                applied += tag!!
                if (outbound["mux"] != null) muxStripped++
                return@map withXrayDialer(outbound, TAG)
            }
            val terminal = terminalOf(outbound)
            val terminalTag = terminal?.string("tag")
            val terminalProtocol = terminal?.string("protocol")?.lowercase()
            when {
                terminal == null -> {
                    skipped += "$tag: dialer chain cycles or dangles at $dialer"
                    outbound
                }
                terminalProtocol in XRAY_DIALER_PROTOCOLS && terminalTag != null -> {
                    // Fragment/serverless freedom dialer: clone it
                    // (masking settings included), steer the clone
                    // through the balancer, repoint this proxy at
                    // the clone. Original dialer untouched.
                    val cloneTag = clones[terminalTag]?.string("tag") ?: run {
                        val ct = cloneTagFor(terminalTag)
                        val cloneSettings = terminal["settings"] as? JsonObject
                        val clone = buildJsonObject {
                            terminal.forEach { (k, v) ->
                                when (k) {
                                    // streamSettings kept: finalmask
                                    // masking lives there and must
                                    // ride along on the clone.
                                    "tag", "mux", "proxySettings", "settings" -> Unit
                                    else -> put(k, v)
                                }
                            }
                            put("tag", ct)
                            // AsIs: the clone must hand the domain
                            // to the balancer, not resolve it via
                            // the DNS module (deadlock loop).
                            putJsonObject("settings") {
                                cloneSettings?.forEach { (k, v) ->
                                    if (k != "domainStrategy") put(k, v)
                                }
                                put("domainStrategy", "AsIs")
                            }
                        }
                        clones[terminalTag] = withXrayDialer(clone, TAG)
                        ct
                    }
                    applied += tag!!
                    if (outbound["mux"] != null) muxStripped++
                    skipped += "$tag: steered via cloned dialer $terminalTag->$cloneTag->$TAG"
                    withXrayDialer(outbound, cloneTag)
                }
                terminalTag == "chain-out" ||
                    (terminalTag != null && terminalTag.startsWith("out-profile_")) -> {
                    skipped += "$tag: dials via $dialer into $terminalTag, " +
                        "whose engine/lane dials the physical network itself; cannot steer here"
                    outbound
                }
                terminalProtocol != null && terminalProtocol !in XRAY_NON_PROXY -> {
                    // Chained through another proxy hop: that hop
                    // dials the physical network and is steered
                    // itself when it is a candidate above.
                    skipped += "$tag: already dials via $dialer (terminal hop $terminalTag is steered)"
                    outbound
                }
                else -> {
                    skipped += "$tag: dialer $dialer ends at $terminalTag/$terminalProtocol, cannot steer"
                    outbound
                }
            }
        }

        // v31: steered direct clone. Routing rules to `direct`
        // move to the clone except private/LAN/DNS-module rules;
        // an explicit private rule is inserted after the first
        // rule (adult block stays first) so LAN never merges.
        val directOutbound = outbounds.firstOrNull {
            it.string("tag") == "direct" &&
                it.string("protocol")?.lowercase() in XRAY_DIALER_PROTOCOLS
        }
        var directClone: JsonObject? = null
        var newRouting: JsonObject? = null
        if (directOutbound != null) {
            directClone = withXrayDialer(
                buildJsonObject {
                    directOutbound.forEach { (k, v) ->
                        if (k != "tag" && k != "mux" && k != "proxySettings") put(k, v)
                    }
                    put("tag", DIRECT_TAG)
                },
                TAG,
            )
            applied += DIRECT_TAG
            val routing = root["routing"] as? JsonObject
            val rules = (routing?.get("rules") as? JsonArray)
                ?.mapNotNull { it as? JsonObject }.orEmpty()
                .filterNot {
                    it.string("outboundTag") == "direct" &&
                        it["ip"].strings().containsAll(PRIVATE_CIDRS)
                }
                .map { rule ->
                    if (rule.string("outboundTag") == "direct" && !isPrivateRule(rule)) {
                        JsonObject(rule + ("outboundTag" to JsonPrimitive(DIRECT_TAG)))
                    } else {
                        rule
                    }
                }
            val privateRule = buildJsonObject {
                put("type", "field")
                put("ip", JsonArray(PRIVATE_CIDRS.map { JsonPrimitive(it) }))
                put("outboundTag", "direct")
            }
            val withPrivate = if (rules.isEmpty()) {
                listOf(privateRule)
            } else {
                listOf(rules.first(), privateRule) + rules.drop(1)
            }
            newRouting = JsonObject(
                (routing ?: JsonObject(emptyMap())) +
                    ("rules" to JsonArray(withPrivate)),
            )
        }

        if (applied.isEmpty()) {
            return Result(configJson, applied = emptyList(), skipped = skipped)
        }
        val balancer = buildJsonObject {
            put("tag", TAG)
            put("protocol", "socks")
            putJsonObject("settings") {
                put("address", "127.0.0.1")
                put("port", port)
                put("udp", true)
            }
            putJsonObject("streamSettings") {
                putJsonObject("sockopt") { put("domainStrategy", "AsIs") }
            }
        }
        // Balancer appended LAST: Xray's default outbound is the
        // first one, and the DNS module must keep routing to the
        // proxy — never to the balancer directly.
        val kept = rewritten.filterNot {
            val t = it.string("tag")
            t == TAG || t == DIRECT_TAG || clones.values.any { c -> c.string("tag") == t }
        }
        val out = JsonObject(
            root + ("outbounds" to JsonArray(
                kept + clones.values + listOfNotNull(directClone) + balancer,
            )) + (newRouting?.let { mapOf("routing" to it) } ?: emptyMap()),
        )
        return Result(out.toString(), applied = applied, skipped = skipped, muxStripped = muxStripped)
    }

    // ------------------------------------------------------------- sing-box

    private val SINGBOX_NON_PROXY = setOf(
        "direct", "block", "dns", "selector", "urltest",
    )

    fun applySingBox(configJson: String, port: Int): Result {
        if (port <= 0) return Result(configJson)
        val root = parse(configJson) ?: return Result(configJson, skipped = listOf("root: not a JSON object"))

        val applied = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        var muxStripped = 0
        val clones = LinkedHashMap<String, JsonObject>()

        val outbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val endpoints = (root["endpoints"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val byTag = (outbounds + endpoints).mapNotNull { o -> o.string("tag")?.let { it to o } }.toMap()

        fun terminalOf(start: JsonObject): JsonObject? {
            val seen = mutableSetOf<String>()
            var cursor = start
            while (true) {
                val next = cursor.string("detour")?.takeIf { it.isNotBlank() } ?: return cursor
                if (next == TAG) return cursor
                if (!seen.add(next)) return null
                cursor = byTag[next] ?: return null
            }
        }

        fun rewrite(list: List<JsonObject>, what: String): List<JsonObject> = list.map { outbound ->
            val tag = outbound.string("tag")
            val type = outbound.string("type")?.lowercase()
            val detour = outbound.string("detour")?.takeIf { it.isNotBlank() }
            val reason = when {
                type == null -> "no type"
                type in SINGBOX_NON_PROXY -> "non-proxy type $type"
                tag == TAG || (tag != null && tag.startsWith(DIALER_TAG)) -> "already net-merge"
                tag != null && (tag.startsWith("app-") || tag == "mhr-direct") ->
                    "per-app lane/front keeps its own config"
                (type == "socks" || type == "http") && isLoopback(outbound.string("server")) ->
                    "loopback $type (lane/engine/carrier)"
                else -> null
            }
            if (reason != null) {
                if (type != null && type !in SINGBOX_NON_PROXY) {
                    skipped += "${tag ?: "?"}: $reason"
                }
                return@map outbound
            }
            if (detour == TAG || (detour != null && detour.startsWith(DIALER_TAG))) {
                applied += tag ?: "$what:$type"
                return@map outbound
            }
            fun steered(detourTag: String): JsonObject {
                applied += tag ?: "$what:$type"
                if (outbound["multiplex"] != null) muxStripped++
                return buildJsonObject {
                    outbound.forEach { (k, v) ->
                        // Multiplex collapses streams onto one
                        // connection = one network. Strip for spread.
                        if (k != "multiplex" && k != "detour") put(k, v)
                    }
                    put("detour", detourTag)
                }
            }
            if (detour == null) return@map steered(TAG)
            val terminal = terminalOf(outbound)
            val terminalTag = terminal?.string("tag")
            val terminalType = terminal?.string("type")?.lowercase()
            when {
                terminal == null -> {
                    skipped += "${tag ?: type}: detour chain cycles or dangles at $detour"
                    outbound
                }
                terminalType == "direct" && terminalTag != null -> {
                    // Same hole as Xray fragment: proxy detours
                    // through a direct dialer (tls fragment etc.)
                    // that was excluded as non-proxy. Clone the
                    // direct dialer, detour the clone to the
                    // balancer, repoint the proxy at the clone.
                    val cloneTag = clones[terminalTag]?.string("tag") ?: run {
                        val ct = if (terminalTag == "direct") DIALER_TAG else "$DIALER_TAG-$terminalTag"
                        clones[terminalTag] = buildJsonObject {
                            terminal.forEach { (k, v) ->
                                if (k != "tag" && k != "detour") put(k, v)
                            }
                            put("tag", ct)
                            put("detour", TAG)
                        }
                        ct
                    }
                    skipped += "${tag ?: type}: steered via cloned dialer $terminalTag->$cloneTag->$TAG"
                    steered(cloneTag)
                }
                terminalType != null && (terminalType !in SINGBOX_NON_PROXY ||
                    terminalType == "selector" || terminalType == "urltest") -> {
                    skipped += "${tag ?: type}: already detours via $detour (terminal $terminalTag is steered)"
                    outbound
                }
                else -> {
                    skipped += "${tag ?: type}: detour $detour ends at $terminalTag/$terminalType, cannot steer"
                    outbound
                }
            }
        }

        val newOutbounds = rewrite(outbounds, "outbound")
        val newEndpoints = rewrite(endpoints, "endpoint")

        // v31: steered direct clone, same contract as Xray.
        val directOutbound = outbounds.firstOrNull {
            it.string("tag") == "direct" && it.string("type")?.lowercase() == "direct"
        }
        var directClone: JsonObject? = null
        var newRoute: JsonObject? = null
        if (directOutbound != null) {
            directClone = buildJsonObject {
                directOutbound.forEach { (k, v) ->
                    if (k != "tag" && k != "detour") put(k, v)
                }
                put("tag", DIRECT_TAG)
                put("detour", TAG)
            }
            applied += DIRECT_TAG
            val route = root["route"] as? JsonObject
            val rules = (route?.get("rules") as? JsonArray)
                ?.mapNotNull { it as? JsonObject }.orEmpty()
                .filterNot {
                    it.string("outbound") == "direct" &&
                        it["ip_cidr"].strings().containsAll(PRIVATE_CIDRS)
                }
                .map { rule ->
                    if (rule.string("outbound") == "direct" && !isPrivateRule(rule)) {
                        JsonObject(rule + ("outbound" to JsonPrimitive(DIRECT_TAG)))
                    } else {
                        rule
                    }
                }
            val privateRule = buildJsonObject {
                put("ip_cidr", JsonArray(PRIVATE_CIDRS.map { JsonPrimitive(it) }))
                put("action", "route")
                put("outbound", "direct")
            }
            // Keep sniff/hijack-dns/adult-reject prelude first.
            var insertAt = 0
            while (insertAt < rules.size &&
                rules[insertAt].string("action") in setOf("sniff", "hijack-dns", "reject")
            ) insertAt++
            val withPrivate = rules.take(insertAt) + privateRule + rules.drop(insertAt)
            val routeMap = LinkedHashMap<String, JsonElement>(route ?: JsonObject(emptyMap()))
            routeMap["rules"] = JsonArray(withPrivate)
            if (routeMap["final"]?.let { (it as? JsonPrimitive)?.contentOrNull } == "direct") {
                routeMap["final"] = JsonPrimitive(DIRECT_TAG)
            }
            newRoute = JsonObject(routeMap)
        }

        if (applied.isEmpty()) {
            return Result(configJson, applied = emptyList(), skipped = skipped)
        }
        val balancer = buildJsonObject {
            put("type", "socks")
            put("tag", TAG)
            put("server", "127.0.0.1")
            put("server_port", port)
            put("version", "5")
        }
        val merged = LinkedHashMap<String, JsonElement>(root)
        // Balancer last: sing-box's implicit final is the first
        // outbound; DNS/route final must keep pointing at the proxy.
        merged["outbounds"] = JsonArray(
            newOutbounds.filterNot {
                val t = it.string("tag")
                t == TAG || t == DIRECT_TAG || clones.values.any { c -> c.string("tag") == t }
            } + clones.values + listOfNotNull(directClone) + balancer,
        )
        newRoute?.let { merged["route"] = it }
        if (endpoints.isNotEmpty()) merged["endpoints"] = JsonArray(newEndpoints)
        return Result(JsonObject(merged).toString(), applied = applied, skipped = skipped, muxStripped = muxStripped)
    }
}

/**
 * Weighted per-connection pick, pure so it is unit-testable.
 * Weight = linkDownstreamBandwidthKbps with a floor, so a slow
 * network still gets a share instead of starving; [splitEvenly]
 * ignores bandwidth and splits connections 1/N each.
 *
 * v20: Android's linkDownstreamBandwidthKbps is a theoretical
 * estimate with wild extremes (Wi-Fi reporting 0/unknown beside
 * cellular reporting 150000 kbps gave the v18 card "Wi-Fi 0% /
 * mobile 100%" — a present network that effectively never gets
 * picked). Every present network now gets at least
 * [MIN_SHARE_PERCENT] of picks (water-filled), and shares are
 * largest-remainder rounded so they always sum to exactly 100.
 */
object NetMergeWeights {
    /** Floor weight in kbps: a network reporting 0/unknown still
     *  counts as ~1 Mbps instead of never being picked. */
    const val MIN_WEIGHT_KBPS = 1_000

    /** Minimum pick share for any present network, percent. */
    const val MIN_SHARE_PERCENT = 10

    fun weightOf(downKbps: Int, splitEvenly: Boolean): Long =
        if (splitEvenly && downKbps <= 0) 0L else if (splitEvenly) 1L else maxOf(downKbps, MIN_WEIGHT_KBPS).toLong()

    /** Effective pick fractions (sum 1.0) with the minimum-share
     *  floor water-filled in. Same order as [downKbpsList]. */
    fun fractions(downKbpsList: List<Int>, splitEvenly: Boolean): List<Double> {
        if (downKbpsList.isEmpty()) return emptyList()
        if (downKbpsList.size == 1) return listOf(1.0)
        val raw = downKbpsList.map { weightOf(it, splitEvenly).toDouble() }
        if (raw.all { it == 0.0 }) return List(raw.size) { 1.0 / raw.size }
        val total = raw.sum().coerceAtLeast(1.0)
        var frac = raw.map { it / total }
        val minFrac = minOf(MIN_SHARE_PERCENT / 100.0, 1.0 / downKbpsList.size)
        // Water-fill: raise below-floor entries to the floor and
        // take the difference from the rest proportionally, until
        // nobody is below the floor.
        repeat(downKbpsList.size) {
            val below = frac.indices.filter { frac[it] < minFrac - 1e-9 }
            if (below.isEmpty()) return frac
            val deficit = below.sumOf { minFrac - frac[it] }
            val above = frac.indices.filter { it !in below }
            val aboveSum = above.sumOf { frac[it] }
            if (above.isEmpty() || aboveSum <= 0.0) return frac
            frac = frac.mapIndexed { i, f ->
                when {
                    i in below -> minFrac
                    else -> f - deficit * (f / aboveSum)
                }
            }
        }
        return frac
    }

    /** Largest-remainder percents summing to exactly 100
     *  (all zero when [values] are all zero). */
    private fun percentsOf(values: List<Double>): List<Int> {
        if (values.isEmpty()) return emptyList()
        val total = values.sum()
        if (total <= 0.0) return values.map { 0 }
        val exact = values.map { it / total * 100.0 }
        val base = exact.map { it.toInt() }.toMutableList()
        var rest = 100 - base.sum()
        val order = exact.indices.sortedByDescending { exact[it] - base[it] }
        var i = 0
        while (rest > 0 && order.isNotEmpty()) {
            base[order[i % order.size]]++
            rest--
            i++
        }
        return base
    }

    /** Expected share percent per entry, same order as [downKbpsList]. */
    fun shares(downKbpsList: List<Int>, splitEvenly: Boolean): List<Int> =
        percentsOf(fractions(downKbpsList, splitEvenly))

    /**
     * Measured share percent from actual bytes carried per
     * network (up+down, both networks counted): the on-device
     * proof of how traffic really split. All zero until the
     * first byte moves.
     */
    fun measuredShares(bytesPerNetwork: List<Long>): List<Int> =
        percentsOf(bytesPerNetwork.map { it.coerceAtLeast(0).toDouble() })

    /**
     * Index of the picked entry for a uniform [roll] in [0,1).
     * Deterministic for tests; the controller passes Random.nextDouble().
     */
    fun pick(downKbpsList: List<Int>, splitEvenly: Boolean, roll: Double): Int {
        require(downKbpsList.isNotEmpty()) { "no networks to pick from" }
        if (downKbpsList.size == 1) return 0
        val frac = fractions(downKbpsList, splitEvenly)
        var needle = roll.coerceIn(0.0, 0.999999)
        for (i in frac.indices) {
            needle -= frac[i]
            if (needle < 0) return i
        }
        return frac.lastIndex
    }
}
