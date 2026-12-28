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
 * Net-merge config wiring (v18), pure JSON transform.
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
 * Honest limits, by construction:
 *  - This is per-connection load balancing, NOT bonding. One TCP
 *    connection (or one UDP flow) rides exactly one network; the
 *    aggregate only grows when several connections are open at
 *    once. Mux would collapse many streams into one connection,
 *    so mux settings are stripped from the rewritten outbounds.
 *  - Outbounds that already dial through something else
 *    (dialerProxy / proxySettings / detour already set, loopback
 *    socks/http to a lane or engine, per-app lane tags) are left
 *    alone: their physical egress is the other hop's config,
 *    which is rewritten separately when it is the main/carrier.
 *  - direct/block/dns/fragment/serverless freedom outbounds are
 *    left alone: direct traffic must stay direct, and the
 *    fragment/serverless dialers apply their masking to the real
 *    socket — sending them to a loopback SOCKS would break them.
 *    A config whose only egress is fragment/serverless therefore
 *    reports no applied outbound and the caller logs that
 *    net-merge cannot steer it.
 *
 * When [port] <= 0 (toggle off) the input string is returned
 * byte-identical: no parse, no re-encode.
 */
object NetMergeConfig {
    const val TAG = "zed-netmerge"

    data class Result(
        val json: String,
        /** Outbound tags rewritten to dial through the balancer. */
        val applied: List<String> = emptyList(),
        /** Why candidate outbounds were left alone (tag: reason). */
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

    /** Tags that must never be steered: builtins, chain carrier,
     *  fragment/serverless dialers, per-app lanes (out-profile_*). */
    private fun xrayTagSkipped(tag: String?): String? = when {
        tag == null -> "no tag"
        tag == TAG -> "already net-merge"
        tag in setOf("direct", "block", "dns-out", "dns_out", "fragment", "serverless", "chain-out") ->
            "builtin/dialer tag"
        tag.startsWith("out-profile_") -> "per-app lane keeps its own config"
        else -> null
    }

    fun applyXray(configJson: String, port: Int): Result {
        if (port <= 0) return Result(configJson)
        val root = parse(configJson) ?: return Result(configJson, skipped = listOf("root: not a JSON object"))
        val outbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }
            ?: return Result(configJson, skipped = listOf("root: no outbounds array"))

        val applied = mutableListOf<String>()
        val skipped = mutableListOf<String>()
        var muxStripped = 0

        val rewritten = outbounds.map { outbound ->
            val tag = outbound.string("tag")
            val protocol = outbound.string("protocol")?.lowercase()
            val stream = outbound["streamSettings"] as? JsonObject
            val sockopt = stream?.get("sockopt") as? JsonObject
            val existingDialer = sockopt?.string("dialerProxy")
            val settings = outbound["settings"] as? JsonObject
            val reason = when {
                protocol == null -> "no protocol"
                protocol in XRAY_NON_PROXY -> "non-proxy protocol $protocol"
                xrayTagSkipped(tag) != null -> xrayTagSkipped(tag)
                existingDialer != null ->
                    "already dials via $existingDialer (physical egress is that hop)"
                outbound["proxySettings"] != null -> "already has proxySettings"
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
            applied += tag!!
            if (outbound["mux"] != null) muxStripped++
            buildJsonObject {
                outbound.forEach { (k, v) ->
                    when (k) {
                        // Mux collapses streams onto one connection =
                        // one network. Strip it so they can spread.
                        "mux" -> Unit
                        "streamSettings" -> Unit // rebuilt below
                        else -> put(k, v)
                    }
                }
                putJsonObject("streamSettings") {
                    stream?.forEach { (k, v) -> if (k != "sockopt") put(k, v) }
                    putJsonObject("sockopt") {
                        sockopt?.forEach { (k, v) -> if (k != "dialerProxy") put(k, v) }
                        put("dialerProxy", TAG)
                    }
                }
            }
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
            }
        }
        val out = JsonObject(
            root + ("outbounds" to JsonArray(rewritten.filterNot { it.string("tag") == TAG } + balancer)),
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

        fun rewrite(list: List<JsonObject>, what: String): List<JsonObject> = list.map { outbound ->
            val tag = outbound.string("tag")
            val type = outbound.string("type")?.lowercase()
            val reason = when {
                type == null -> "no type"
                type in SINGBOX_NON_PROXY -> "non-proxy type $type"
                tag == TAG -> "already net-merge"
                tag != null && (tag.startsWith("app-") || tag == "mhr-direct") ->
                    "per-app lane/front keeps its own config"
                outbound.string("detour") != null ->
                    "already detours via ${outbound.string("detour")} (physical egress is that hop)"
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
            applied += tag ?: "$what:${type}"
            if (outbound["multiplex"] != null) muxStripped++
            buildJsonObject {
                outbound.forEach { (k, v) ->
                    // Multiplex collapses streams onto one
                    // connection = one network. Strip for spread.
                    if (k != "multiplex" && k != "detour") put(k, v)
                }
                put("detour", TAG)
            }
        }

        val outbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val endpoints = (root["endpoints"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val newOutbounds = rewrite(outbounds, "outbound")
        val newEndpoints = rewrite(endpoints, "endpoint")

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
        merged["outbounds"] = JsonArray(newOutbounds.filterNot { it.string("tag") == TAG } + balancer)
        if (endpoints.isNotEmpty()) merged["endpoints"] = JsonArray(newEndpoints)
        return Result(JsonObject(merged).toString(), applied = applied, skipped = skipped, muxStripped = muxStripped)
    }
}

/**
 * Weighted per-connection pick, pure so it is unit-testable.
 * Weight = linkDownstreamBandwidthKbps with a floor, so a slow
 * network still gets a share instead of starving; [splitEvenly]
 * ignores bandwidth and splits connections 50/50 (1/N each).
 */
object NetMergeWeights {
    /** Floor weight in kbps: a network reporting 0/unknown still
     *  counts as ~1 Mbps instead of never being picked. */
    const val MIN_WEIGHT_KBPS = 1_000

    fun weightOf(downKbps: Int, splitEvenly: Boolean): Long =
        if (splitEvenly) 1L else maxOf(downKbps, MIN_WEIGHT_KBPS).toLong()

    /** Share percent per entry, same order as [downKbpsList]. */
    fun shares(downKbpsList: List<Int>, splitEvenly: Boolean): List<Int> {
        if (downKbpsList.isEmpty()) return emptyList()
        val weights = downKbpsList.map { weightOf(it, splitEvenly) }
        val total = weights.sum().coerceAtLeast(1)
        return weights.map { (it * 100 / total).toInt() }
    }

    /**
     * Index of the picked entry for a uniform [roll] in [0,1).
     * Deterministic for tests; the controller passes Random.nextDouble().
     */
    fun pick(downKbpsList: List<Int>, splitEvenly: Boolean, roll: Double): Int {
        require(downKbpsList.isNotEmpty()) { "no networks to pick from" }
        if (downKbpsList.size == 1) return 0
        val weights = downKbpsList.map { weightOf(it, splitEvenly) }
        val total = weights.sum().toDouble()
        var needle = roll.coerceIn(0.0, 0.999999) * total
        for (i in weights.indices) {
            needle -= weights[i]
            if (needle < 0) return i
        }
        return weights.lastIndex
    }
}
