package dev.cluvex.zedsecure.domain.config

import dev.cluvex.zedsecure.domain.model.RulesetPresets
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonArrayBuilder
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

object LocalProxy {
    const val SOCKS_PORT = LocalPorts.XRAY_SOCKS
}

class UnsupportedTransportException(val transport: String) :
    Exception("Transport \"$transport\" was removed from this Xray core")

class UdpHopUnsupportedException(val member: String, val previous: String) :
    Exception("$member cannot be chained after $previous, which does not carry UDP")

class ServerlessHopException(val reason: Reason) : Exception(reason.message) {
    enum class Reason(val message: String) {
        NotFirst("A serverless config can only be the first link of a chain"),
        NoServer("Add a server after the serverless config"),
        NoDirectOutbound("The serverless config has no direct outbound to reach the next server through"),
    }
}

object XrayJsonBuilder {
    private val prettyJson = Json { prettyPrint = true }
    private val leanJson = Json { ignoreUnknownKeys = true; isLenient = true }

    // h2/http are emitted PattNG-style (network "h2" + httpSettings host/path)
    // for the patterniha-fork core; whether the bundled zedcore accepts them
    // is unverified on device, same status as dialMode/targetStrategy.
    private val REMOVED_NETWORKS = setOf("h3", "quic")

    private val CORE_NETWORKS = setOf(
        "tcp", "raw", "ws", "websocket", "grpc", "httpupgrade", "xhttp", "splithttp",
        "kcp", "mkcp", "hysteria", "masque", "xdrive", "h2", "http",
    )

    private val OWN_TRANSPORT = setOf(Protocol.WIREGUARD, Protocol.AMNEZIAWG, Protocol.HYSTERIA, Protocol.MASQUE)

    private val CORE_SS_METHODS = setOf(
        "aes-128-gcm", "aead_aes_128_gcm", "aes-256-gcm", "aead_aes_256_gcm",
        "chacha20-poly1305", "aead_chacha20_poly1305", "chacha20-ietf-poly1305",
        "xchacha20-poly1305", "aead_xchacha20_poly1305", "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
        "none", "plain",
    )

    private fun coreCanBuild(s: ServerConfig): Boolean {
        val net = s.transport.network.lowercase()
        if (s.protocol !in OWN_TRANSPORT && net !in CORE_NETWORKS) return false
        if (s.protocol != Protocol.SHADOWSOCKS) return true
        val method = s.shadowsocksMethod?.trim()?.lowercase()?.takeIf { it.isNotEmpty() } ?: "aes-256-gcm"
        return method in CORE_SS_METHODS
    }

    private val PRESET_FINGERPRINTS = setOf(
        "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
        "random", "randomized", "randomizednoalpn", "unsafe",
    )

    // PattNG *-shuffle fingerprints (uTLS extension shuffling) pass
    // through to the merged core verbatim instead of being dropped
    // (which silently fell back to the default/Chrome hello).
    private fun isPresetFingerprint(fp: String): Boolean =
        fp in PRESET_FINGERPRINTS ||
            (fp.endsWith("-shuffle") && fp.removeSuffix("-shuffle") in PRESET_FINGERPRINTS)

    private val ALLOWED_VLESS_FLOWS = setOf("xtls-rprx-vision", "xtls-rprx-vision-udp443")


    private val MASQUE_TYPED_KEYS = setOf("host", "path", "user", "pass", "headers", "warp")

    private val BUILTIN_OUTBOUND_TAGS = setOf("proxy", "direct", "block")

    const val CHAIN_OUT_TAG = "chain-out"
    private const val FRAGMENT_TAG = "fragment"

    private const val TAG_DNS_MODULE = "dns-module"
    private const val TAG_DOMESTIC_DNS = "domestic-dns"

    private const val TAG_SOCKS_IN = "socks-in"

    private val LOCAL_INBOUND_PROTOCOLS = setOf("socks", "mixed")

    private val DIRECT_PROTOCOLS = setOf("freedom", "direct")

    const val SERVERLESS_DIALER_TAG = "serverless"

    private val DEAD_END_PROTOCOLS = setOf("blackhole", "block", "dns")

    private val UNPROBEABLE_RULE_KEYS = setOf(
        "domain", "domains", "inboundTag", "source", "sourceIP", "sourcePort", "localIP", "localPort",
        "user", "attrs", "process", "vlessRoute",
    )

    private const val TAG_DNS_OUT = "dns-out"

    private const val ONION_DOMAIN = "domain:onion"

    private const val ENGINE_HANDSHAKE_SEC = 60

    private const val FAKEDNS_POOL = "198.18.0.0/15"
    private val KNOWN_DNS_HOSTS = mapOf(
        // The forced normal Cloudflare resolver: pinned so
        // bootstrapping it never needs a lookup of its own hostname.
        AdultBlock.CLOUDFLARE_DOH_HOST to AdultBlock.CLOUDFLARE_DNS_IPS,
        "dns.cloudflare.com" to listOf("162.159.61.8", "172.64.41.8"),
        "one.one.one.one" to listOf("1.1.1.1", "1.0.0.1"),
        "1dot1dot1dot1.cloudflare-dns.com" to listOf("1.1.1.1", "1.0.0.1"),
        "dns.google" to listOf("8.8.8.8", "8.8.4.4"),
        "dns.quad9.net" to listOf("9.9.9.9", "149.112.112.112"),
        "doh.opendns.com" to listOf("146.112.41.2"),
        "dns.adguard-dns.com" to listOf("94.140.14.14", "94.140.15.15"),
        "common.dot.dns.yandex.net" to listOf("77.88.8.8", "77.88.8.1"),
        "dns.alidns.com" to listOf("223.5.5.5", "223.6.6.6"),
        "doh.pub" to listOf("1.12.12.12", "120.53.53.53"),
        "dot.pub" to listOf("1.12.12.12", "120.53.53.53"),
        "dns.sb" to listOf("45.11.45.11", "185.222.222.222"),
    )
    private const val TUN_NOISE_PORTS = "135,137-139,5353"
    private val TUN_NOISE_IPS = listOf("224.0.0.0/3", "ff00::/8")
    private val REAL_ANSWER_DOMAINS = listOf("domain:msftconnecttest.com", "domain:msftncsi.com")
    private const val FAKEDNS_POOL_SIZE = 65535

    private data class EffectiveRule(
        val domains: List<String>,
        val ips: List<String>,
        val port: String,
        val network: String,
        val protocol: List<String>,
        val outboundTag: String,
    )

    // Geo-drop warnings already emitted, so repeated builds of the same
    // config (start, ping, preview) log each once instead of spamming.
    private val geoWarningsSeen = dev.cluvex.zedsecure.platform.ConcurrentSet<String>()

    private fun warnGeoDropped(message: String) {
        if (!geoWarningsSeen.add(message)) return
        dev.cluvex.zedsecure.core.LogBus.append("W/Routing $message")
    }

    /** Geo entries in [entries] that [usable] filtered out, with the reason. */
    private fun droppedGeo(
        entries: List<String>,
        usable: List<String>,
        geo: Boolean,
        isGeo: (String) -> Boolean,
    ): List<String> {
        val kept = usable.toSet()
        return entries.filter { isGeo(it) && it !in kept }
            .map { if (geo) "$it (not in the downloaded geo files)" else "$it (geo files missing)" }
    }

    private fun effectiveRules(
        rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem>,
        geo: Boolean,
        networkType: String?,
        codes: GeoCodes?,
    ): List<EffectiveRule> = rulesets.filter { it.enabled && it.appliesOn(networkType) }.mapNotNull { r ->
        val domains = RuleValidation.usableDomains(r.domain, geo, codes)
        val ips = RuleValidation.usableIps(r.ip, geo, codes)

        val dropped = droppedGeo(r.domain, domains, geo, RuleValidation::isGeoDomain) +
            droppedGeo(r.ip, ips, geo, RuleValidation::isGeoIp)
        if (dropped.isNotEmpty()) {
            val label = r.remarks.ifBlank { r.id }
            val wholeRule = (r.domain.isNotEmpty() && domains.isEmpty()) ||
                (r.ip.isNotEmpty() && ips.isEmpty())
            warnGeoDropped(
                "rule \"$label\" ${if (wholeRule) "dropped" else "partially dropped"}: " +
                    "unusable geo ${dropped.joinToString(", ")}",
            )
        }

        if (r.domain.isNotEmpty() && domains.isEmpty()) return@mapNotNull null
        if (r.ip.isNotEmpty() && ips.isEmpty()) return@mapNotNull null
        val onlyNetworkType = domains.isEmpty() && ips.isEmpty() && r.port.isBlank() &&
            r.network.isBlank() && r.protocol.isEmpty()
        if (onlyNetworkType && r.networkType.isEmpty()) return@mapNotNull null
        if (!RuleValidation.isValidPort(r.port)) return@mapNotNull null
        val network = if (onlyNetworkType) "tcp,udp" else r.network
        EffectiveRule(domains, ips, r.port, network, r.protocol, r.outboundTag)
    }

    private fun emittedTagFor(ruleTag: String): String =
        "out-" + ruleTag.map { if (it.isLetterOrDigit() || it == '-' || it == '_') it else '_' }.joinToString("")

    fun build(
        server: ServerConfig,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        options: BuildOptions = BuildOptions(),
        forSpeedtest: Boolean = false,
    ): String {
        val net = server.transport.network.lowercase()
        if (net in REMOVED_NETWORKS) throw UnsupportedTransportException(net)

        val configDns = server.dnsServers.mapNotNull(::dnsServerAddress)
        val withDns = if (configDns.isEmpty()) options else options.copy(serverDns = configDns)
        return assemble(socksPort, withDns, forSpeedtest, echServers = listOf(server)) {
            add(proxyOutbound(server, withDns))
        }
    }

    /** [blocked] = degraded per-app lane: rule goes to the
     *  blackhole, never the resolveOutboundTag "proxy" fallback
     *  (assigned apps must not silently ride the main config),
     *  and no port-53 DNS hijack may claim its DNS either. */
    data class AppInbound(
        val tag: String,
        val port: Int,
        val outboundTag: String,
        val blocked: Boolean = false,
    )

    data class LaneSocks(val port: Int, val user: String = "", val pass: String = "")

    private fun laneSocksOutbound(tag: String, lane: LaneSocks): JsonObject = buildJsonObject {
        put("tag", tag)
        put("protocol", "socks")
        putJsonObject("settings") {
            put("address", "127.0.0.1")
            put("port", lane.port)
            if (lane.user.isNotEmpty()) {
                put("user", lane.user)
                put("pass", lane.pass)
            }
        }
    }

    data class EngineFront(
        val port: Int,
        val onion: Boolean = false,
        val udp: Boolean = false,
        val egress: EngineEgress? = null,
        // Credentials for the engine SOCKS at [port], when that
        // inbound is password-authenticated (sing-box main's local
        // inbound under LocalProxyAuth, serving as the lane front's
        // default/dns egress). Empty = no-auth engine bind.
        val authUser: String = "",
        val authPass: String = "",
    )

    data class EngineEgress(
        val port: Int,
        val user: String,
        val pass: String,
        val finalMask: String = "",
        val tcpUserTimeout: Int = 0,
        val dialMode: String = "",
    ) {
        val upstream: String get() = "socks5h://$user:$pass@127.0.0.1:$port"
    }

    fun aetherEgress(port: Int, profile: AetherProfile): EngineEgress = EngineEgress(
        port = port,
        user = "a" + dev.cluvex.zedsecure.platform.secureRandomToken(11),
        pass = dev.cluvex.zedsecure.platform.secureRandomToken(24),
        finalMask = profile.finalMask,
        tcpUserTimeout = profile.tcpUserTimeout,
        dialMode = profile.exitDialMode,
    )

    const val TAG_EGRESS_IN = "aether-egress"
    const val TAG_EGRESS_OUT = "aether-exit"

    private fun egressInbound(egress: EngineEgress) = buildJsonObject {
        put("tag", TAG_EGRESS_IN)
        put("listen", "127.0.0.1")
        put("port", egress.port)
        put("protocol", "socks")
        putJsonObject("settings") {
            put("auth", "password")
            putJsonArray("accounts") {
                addJsonObject {
                    put("user", egress.user)
                    put("pass", egress.pass)
                }
            }
            put("udp", true)
        }
        // Sniff so the adult-block rule (first, ahead of the egress rule)
        // also sees domains the engine dials out through this inbound.
        putJsonObject("sniffing") {
            put("enabled", true)
            putJsonArray("destOverride") { add("http"); add("tls"); add("quic") }
            put("routeOnly", true)
        }
    }

    private fun egressOutbound(egress: EngineEgress) = buildJsonObject {
        put("tag", TAG_EGRESS_OUT)
        put("protocol", "freedom")
        putJsonObject("settings") { put("domainStrategy", "AsIs") }
        val mask = runCatching { leanJson.parseToJsonElement(egress.finalMask.trim()) as? JsonObject }.getOrNull()
        if (mask != null || egress.tcpUserTimeout > 0 || egress.dialMode.isNotBlank()) {
            putJsonObject("streamSettings") {
                mask?.let { put("finalmask", it) }
                if (egress.tcpUserTimeout > 0 || egress.dialMode.isNotBlank()) putJsonObject("sockopt") {
                    if (egress.tcpUserTimeout > 0) put("tcpUserTimeout", egress.tcpUserTimeout)
                    if (egress.dialMode.isNotBlank()) put("dialMode", egress.dialMode.trim())
                }
            }
        }
    }

    /**
     * Plain (non-DoH) resolver for an engine front whose engine
     * refuses DoH hostnames — Apps Script / MasterHttpRelay with
     * block-doh on: the front's own Cloudflare DoH dial egressed
     * through MHR, which refused cloudflare-dns.com:443, so every
     * lookup died (closed pipe) before any app traffic. TCP DNS to
     * a literal IP has no hostname for block-doh to refuse; the
     * DNS-module dial is routed direct (see dnsRoutingRules), not
     * through the engine — MHR fetch mode only speaks 80/443, so
     * a proxied :53 dial would be refused too. This is the
     * system-DNS fallback block-doh is designed to force, kept
     * inside the front so the adult rule still sees app traffic.
     * Same tcp://host:53 form [streamDns] emits for Xray servers.
     */
    const val PLAIN_DNS = "tcp://1.1.1.1:53"

    fun buildEngineFront(
        front: EngineFront,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        options: BuildOptions = BuildOptions(),
        remoteDns: String = ENGINE_REMOTE_DNS,
        plainDns: Boolean = false,
    ): String {
        // [remoteDns] is accepted for call-site compatibility but ignored:
        // dns() forces normal Cloudflare DoH for every engine behind
        // this front (Aether/Psiphon/Lantern/Geph/Tor/… inherit the
        // adult routing rule + Cloudflare resolver from assemble()).
        // The one exception is [plainDns] (Apps Script/MHR main, set
        // by ZedVpnService.bridgeEngine): that engine's block-doh
        // refuses the DoH hostname itself, so the front resolves
        // over plain TCP DNS instead. Adult routing is unchanged.
        @Suppress("UNUSED_PARAMETER") val ignoredRemoteDns = remoteDns
        val resolver = if (plainDns) PLAIN_DNS else AdultBlock.CLOUDFLARE_DOH
        val frontOptions = options.copy(
            carrier = false,
            localDns = true,
            dialerSocksPort = null,
            serverDns = emptyList(),
            remoteDns = resolver,
            directDns = resolver,
            plainDns = plainDns,
            engineFront = front,
        )
        return assemble(socksPort, frontOptions, forSpeedtest = false) {
            add(engineOutbound(front.port, front.authUser, front.authPass))
        }
    }

    /**
     * Standalone DoH profile (SlipNet-style, DNS-only): DNS queries go
     * through Xray's DNS module, everything else leaves direct through
     * freedom. No tunnel domain/key and no proxy hop. The profile's
     * chosen DoH server ([dohUrl]) is overridden: resolution is
     * forced to normal Cloudflare DoH, and assemble() still emits
     * the always-on adult routing rule first, so direct egress
     * cannot reach an adult domain either.
     */
    fun buildDohOnly(
        dohUrl: String,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        options: BuildOptions = BuildOptions(),
    ): String {
        @Suppress("UNUSED_PARAMETER") val ignoredDohUrl = dohUrl
        val url = AdultBlock.CLOUDFLARE_DOH
        val dohOptions = options.copy(
            carrier = false,
            localDns = true,
            fakeDns = false,
            dialerSocksPort = null,
            engineFront = null,
            serverDns = emptyList(),
            remoteDns = url,
            directDns = url,
            rulesets = emptyList(),
            ruleOutbounds = emptyMap(),
            ruleGroups = emptyMap(),
            customProxyRules = emptyList(),
            customDirectRules = emptyList(),
            customBlockRules = emptyList(),
            blockAds = false,
            bypassLan = false,
            bypassIran = false,
            fragmentEnabled = false,
            domainStrategy = "AsIs",
        )
        return assemble(socksPort, dohOptions, forSpeedtest = false) {
            add(buildJsonObject {
                put("tag", "proxy")
                put("protocol", "freedom")
                putJsonObject("settings") { put("domainStrategy", "AsIs") }
            })
        }
    }

    const val ENGINE_REMOTE_DNS = "8.8.8.8"

    fun streamDns(address: String): String {
        val value = address.trim().ifEmpty { ENGINE_REMOTE_DNS }
        val scheme = value.substringBefore("://", "").lowercase()
        if (scheme.isNotEmpty() && scheme != "udp") return value
        val hostPort = value.substringAfter("://")
        if (hostPort.equals("localhost", ignoreCase = true)) return value
        val bracketed = hostPort.startsWith("[")
        val host = when {
            bracketed -> hostPort.substringAfter('[').substringBefore(']')
            hostPort.count { it == ':' } == 1 -> hostPort.substringBefore(':')
            else -> hostPort
        }
        val port = when {
            bracketed -> hostPort.substringAfter("]:", "").toIntOrNull()
            hostPort.count { it == ':' } == 1 -> hostPort.substringAfter(':').toIntOrNull()
            else -> null
        } ?: 53
        if (host.isEmpty()) return "tcp://$ENGINE_REMOTE_DNS:53"
        return if (':' in host) "tcp://[$host]:$port" else "tcp://$host:$port"
    }

    fun withSocksPort(config: String, from: Int, to: Int): String {
        if (from == to) return config
        val root = runCatching { leanJson.parseToJsonElement(Jsonc.strip(config)) as? JsonObject }.getOrNull() ?: return config
        val inbounds = root["inbounds"] as? JsonArray ?: return config
        val moved = JsonArray(
            inbounds.map { element ->
                val inbound = element as? JsonObject ?: return@map element
                if ((inbound["port"] as? JsonPrimitive)?.content?.toIntOrNull() == from) {
                    JsonObject(inbound + ("port" to JsonPrimitive(to)))
                } else {
                    inbound
                }
            },
        )
        return JsonObject(root + ("inbounds" to moved)).toString()
    }

    fun withLocalPorts(config: String, from: Int, to: Int): String =
        if (from == to) config else withSocksPort(withSocksPort(config, from + 1, to + 1), from, to)

    private fun engineOutbound(port: Int, user: String = "", pass: String = "") = buildJsonObject {
        put("tag", "proxy")
        put("protocol", "socks")
        putJsonObject("settings") {
            put("address", "127.0.0.1")
            put("port", port)
            if (user.isNotEmpty()) {
                put("user", user)
                put("pass", pass)
            }
        }
    }

    private fun onionFakeDns(options: BuildOptions): Boolean =
        options.engineFront?.onion == true && !fakeDnsActive(options)

    fun buildSingBox(
        fragment: String,
        carrier: String?,
        options: BuildOptions = BuildOptions(),
        forSpeedtest: Boolean = false,
        socksPort: Int = LocalProxy.SOCKS_PORT,
    ): String = assemble(socksPort, options, forSpeedtest) {
        add(singBoxOutbound(fragment, carrier, "proxy", entryDialer(options), options.singBox))
    }

    internal fun singBoxOutbound(
        fragment: String,
        carrier: String?,
        tag: String,
        dialerProxy: String?,
        tuning: SingBoxTuning = SingBoxTuning(),
    ): JsonObject {
        val tuned = SingBoxTuning.apply(SingBoxTuning.dropRejectedTls(fragment), tuning)
            .let { if (insideTunnel(dialerProxy)) SingBoxTuning.insideTunnel(it) else it }
        val parsed = leanJson.parseToJsonElement(Jsonc.strip(tuned)) as? JsonObject
            ?: throw IllegalArgumentException("sing-box fragment is not a JSON object")
        return buildJsonObject {
            put("tag", tag)
            put("protocol", "singbox")
            putJsonObject("settings") {
                put("config", parsed)
                if (!carrier.isNullOrBlank()) put("use", carrier)
                put("viaXray", true)
            }
            val sockopt = SingBoxTuning.dialSockopt(parsed, carrier)
            if (dialerProxy != null || sockopt.isNotEmpty()) {
                putJsonObject("streamSettings") {
                    putJsonObject("sockopt") {
                        sockopt.forEach { (key, value) -> put(key, value) }
                        if (dialerProxy != null) put("dialerProxy", dialerProxy)
                    }
                }
            }
        }
    }

    fun buildChain(
        servers: List<ServerConfig>,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        options: BuildOptions = BuildOptions(),
        forSpeedtest: Boolean = false,
    ): String = buildChainHops(servers.map { ChainHop.Xray(it) }, socksPort, options, forSpeedtest)

    sealed interface ChainHop {
        val label: String
        val needsUdp: Boolean
        val carriesUdp: Boolean

        data class Xray(val server: ServerConfig) : ChainHop {
            override val label: String get() = server.protocol.label
            override val needsUdp: Boolean
                get() = server.protocol.isUdpBased
            override val carriesUdp: Boolean get() = server.protocol.carriesUdp
        }

        data class Serverless(val rawJson: String) : ChainHop {
            override val label: String get() = "Serverless"
            override val needsUdp: Boolean get() = false
            override val carriesUdp: Boolean get() = true
        }

        data class SingBox(val fragment: String, val carrier: String?, val server: SingBoxJson.Server) : ChainHop {
            override val label: String get() = server.label
            override val needsUdp: Boolean get() = server.udp

            override val carriesUdp: Boolean get() = server.type !in setOf("http", "naive", "ssh", "tor", "shadowtls")
        }
    }

    fun buildChainHops(
        hops: List<ChainHop>,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        options: BuildOptions = BuildOptions(),
        forSpeedtest: Boolean = false,
    ): String {
        require(hops.isNotEmpty()) { "a proxy chain needs at least one member" }
        if (hops.drop(1).any { it is ChainHop.Serverless }) throw ServerlessHopException(ServerlessHopException.Reason.NotFirst)
        val entry = hops.first() as? ChainHop.Serverless
        val servers = if (entry != null) hops.drop(1) else hops
        if (servers.isEmpty()) throw ServerlessHopException(ServerlessHopException.Reason.NoServer)
        hops.forEach { hop ->
            if (hop is ChainHop.Xray) {
                val net = hop.server.transport.network.lowercase()
                if (net in REMOVED_NETWORKS) throw UnsupportedTransportException(net)
            }
        }

        hops.forEachIndexed { i, hop ->
            if (hop.needsUdp && i > 0 && !hops[i - 1].carriesUdp) {
                throw UdpHopUnsupportedException(member = hop.label, previous = hops[i - 1].label)
            }
        }
        val entryOutbounds = entry?.let { liftServerlessDialer(it.rawJson, udp = servers.first().needsUdp) }.orEmpty()
        val last = servers.lastIndex
        fun tagOf(i: Int) = if (i == last) "proxy" else "proxy-h$i"
        return assemble(
            socksPort, options, forSpeedtest,
            echServers = servers.filterIsInstance<ChainHop.Xray>().map { it.server },
        ) {
            for (i in last downTo 0) {
                val dialer = when {
                    i > 0 -> tagOf(i - 1)
                    entry != null -> SERVERLESS_DIALER_TAG
                    else -> entryDialer(options)
                }
                when (val hop = servers[i]) {
                    is ChainHop.Xray -> {
                        val built = proxyOutbound(hop.server, options, tag = tagOf(i), dialerProxy = dialer)
                        // A WireGuard hop chained after another hop must not
                        // stay an Xray wireguard outbound: that outbound opens
                        // its own UDP socket to the peer and ignores
                        // sockopt.dialerProxy, so the handshake leaks out
                        // direct (and dies on a filtered line) instead of
                        // riding the previous hop. As a sing-box endpoint its
                        // UDP dial goes through the core's dialer, which the
                        // dialerProxy sockopt does steer to the previous hop.
                        add(
                            if (hop.server.protocol.isWireguardFamily && insideTunnel(dialer)) {
                                // Fail closed: keeping the Xray wireguard
                                // outbound would dial the peer direct,
                                // ignoring the previous hop/carrier.
                                wireguardSingBoxOutbound(built, carrierPort = null, dialerProxy = dialer)
                                    ?: throw IllegalStateException(
                                        "chained WireGuard hop '${hop.label}' cannot be converted " +
                                            "to a sing-box endpoint (AmneziaWG or missing keys/peers); " +
                                            "refusing to dial direct outside the previous hop",
                                    )
                            } else {
                                built
                            },
                        )
                    }
                    is ChainHop.SingBox -> add(singBoxOutbound(hop.fragment, hop.carrier, tagOf(i), dialer, options.singBox))
                    is ChainHop.Serverless -> Unit
                }
            }
            entryOutbounds.forEach { add(it) }
        }
    }

    fun buildAutoSelect(
        members: List<AutoMember>,
        tuning: AutoSelectTuning,
        options: BuildOptions = BuildOptions(),
    ): AutoSelectBuild {
        val group = autoSelectGroup(AutoSelectTags.GROUP, AutoSelectTags::member, members, tuning, options)
        if (group.tags.isEmpty()) throw AutoSelectNoMembersException(group.skipped.size)
        val json = assemble(
            LocalProxy.SOCKS_PORT, options, forSpeedtest = false,
            echServers = members.filterIsInstance<AutoMember.Server>().map { it.server },
        ) {
            group.outbounds.forEach { add(it) }
        }
        return AutoSelectBuild(json = json, memberProfiles = group.tags, skipped = group.skipped)
    }

    private class GroupBuild(val outbounds: List<JsonObject>, val tags: Map<String, String>, val skipped: List<String>)

    private fun autoSelectGroup(
        groupTag: String,
        memberTag: (Int) -> String,
        members: List<AutoMember>,
        tuning: AutoSelectTuning,
        options: BuildOptions,
    ): GroupBuild {
        val memberOutbounds = mutableListOf<JsonObject>()
        val tags = LinkedHashMap<String, String>()
        val skipped = mutableListOf<String>()
        for (m in members) {
            val tag = memberTag(tags.size)
            val lifted = runCatching {
                when (m) {
                    is AutoMember.Server ->
                        if (!coreCanBuild(m.server)) null

                        else listOf(proxyOutbound(m.server, options, tag = tag))
                    is AutoMember.Custom -> liftCustomOutbounds(m.rawJson, tag)

                    is AutoMember.SingBox ->
                        listOf(singBoxOutbound(m.fragment, m.carrier, tag, entryDialer(options), options.singBox))
                }
            }.getOrNull()
            if (lifted.isNullOrEmpty()) {
                skipped += m.profileId
            } else {
                memberOutbounds += lifted
                tags[tag] = m.profileId
            }
        }
        if (tags.isEmpty()) return GroupBuild(emptyList(), tags, skipped)
        val initialTag = tuning.initialProfileId
            ?.let { id -> tags.entries.firstOrNull { it.value == id }?.key }
        val group = buildJsonObject {
            put("tag", groupTag)
            put("protocol", "autoselect")
            putJsonObject("settings") {
                putJsonArray("outbounds") { tags.keys.forEach { add(it) } }
                val probe = tuning.probeUrl.ifBlank { AUTO_PROBE_URL }
                put("probeURL", probe)

                if (probe != AUTO_FALLBACK_PROBE_URL) put("fallbackProbeURL", AUTO_FALLBACK_PROBE_URL)
                put("probeTimeout", "${tuning.probeTimeoutSec.coerceIn(2, 20)}s")
                put("activeInterval", "${tuning.activeIntervalSec.coerceIn(10, 600)}s")
                put("sweepInterval", "${tuning.sweepIntervalMin.coerceIn(1, 120)}m")
                put("switchRatio", tuning.switchMarginPercent.coerceIn(5, 90) / 100.0)
                put("retry", tuning.retry)
                if (initialTag != null) put("initial", initialTag)
            }
        }
        return GroupBuild(listOf(group) + memberOutbounds, tags, skipped)
    }

    private const val AUTO_PROBE_URL = "https://www.gstatic.com/generate_204"
    private const val AUTO_FALLBACK_PROBE_URL = "https://cp.cloudflare.com/generate_204"

    private val NON_PROXY_PROTOCOLS = setOf("freedom", "direct", "blackhole", "block", "dns", "loopback")

    internal fun liftCustomOutbounds(rawJson: String, tag: String): List<JsonObject>? {
        val root = leanJson.parseToJsonElement(Jsonc.strip(rawJson)) as? JsonObject ?: return null
        val outbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject } ?: return null
        fun tagOf(o: JsonObject) = (o["tag"] as? JsonPrimitive)?.content
        fun protocolOf(o: JsonObject) = (o["protocol"] as? JsonPrimitive)?.content?.lowercase()

        val main = outbounds.firstOrNull { tagOf(it) == "proxy" && protocolOf(it) !in NON_PROXY_PROTOCOLS }
            ?: outbounds.firstOrNull { protocolOf(it).let { p -> p != null && p !in NON_PROXY_PROTOCOLS } }
            ?: return null
        return liftWithDependencies(outbounds, main, tag)
    }

    internal fun liftServerlessDialer(rawJson: String, udp: Boolean, tag: String = SERVERLESS_DIALER_TAG): List<JsonObject> {
        val root = leanJson.parseToJsonElement(Jsonc.strip(rawJson)) as? JsonObject
            ?: throw ServerlessHopException(ServerlessHopException.Reason.NoDirectOutbound)
        val outbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        fun tagOf(o: JsonObject) = (o["tag"] as? JsonPrimitive)?.content
        fun protocolOf(o: JsonObject) = (o["protocol"] as? JsonPrimitive)?.content?.lowercase()
        fun masked(o: JsonObject, kind: String) =
            (((o["streamSettings"] as? JsonObject)?.get("finalmask") as? JsonObject)?.get(kind) as? JsonArray)
                ?.isNotEmpty() == true
        val direct = outbounds.filter { protocolOf(it) in DIRECT_PROTOCOLS }
        val routed = if (udp) null else (root["routing"] as? JsonObject)?.let(::tlsRouteTag)
            ?.let { routeTag -> direct.firstOrNull { tagOf(it) == routeTag } }
        val chosen = routed
            ?: direct.firstOrNull { masked(it, if (udp) "udp" else "tcp") }
            ?: direct.firstOrNull()
            ?: throw ServerlessHopException(ServerlessHopException.Reason.NoDirectOutbound)
        return liftWithDependencies(outbounds, chosen, tag)
    }

    /** Tag of a pure Serverless lane's cloned DNS repack outbound. */
    internal fun laneDnsOutboundTag(laneTag: String): String = "$laneTag-dns"

    /**
     * Clone of the raw Serverless config's tls-repack-dns outbound
     * for a per-app lane (v32), or null when the config has no
     * repack chain. Serverless-as-main resolves through this
     * outbound: finalmask fragments the DoH ClientHello and
     * settings.redirect pins the dial to a clean Cloudflare IPv4
     * from dns.hosts. The lane previously lifted only the TLS
     * dialer (merge-only, no fragment, no redirect), so the
     * front's DoH dial to 1.1.1.1:443 with SNI cloudflare-dns.com
     * died EOF (A54 v31 log). The clone keeps the finalmask and
     * rewrites the redirect host to the literal pinned IP, so it
     * needs no dns.hosts entry in the host config.
     */
    internal fun liftServerlessDnsOutbound(rawJson: String, tag: String): JsonObject? {
        val repack = CustomConfig.serverlessDnsRepack(rawJson) ?: return null
        val root = leanJson.parseToJsonElement(Jsonc.strip(rawJson)) as? JsonObject
            ?: return null
        val outbounds = (root["outbounds"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        val main = outbounds.firstOrNull {
            (it["tag"] as? JsonPrimitive)?.content == repack.outboundTag
        } ?: return null
        val lifted = liftWithDependencies(outbounds, main, laneDnsOutboundTag(tag))
        val first = lifted.firstOrNull() ?: return null
        val rewritten = buildJsonObject {
            first.forEach { (k, v) ->
                if (k == "settings" && v is JsonObject) {
                    put(k, buildJsonObject {
                        v.forEach { (sk, sv) ->
                            if (sk == "redirect") put(sk, "${repack.ip}:0")
                            else put(sk, sv)
                        }
                    })
                } else put(k, v)
            }
        }
        return rewritten
    }

    /**
     * Routing rule claiming a pure Serverless lane's DoH dial
     * (lane inbound -> repack redirect IP:443) for the cloned
     * repack outbound, ahead of the generic lane rule. Only that
     * one destination is claimed; every other lane flow keeps
     * the generic lane outbound exactly as before. Null when the
     * lane profile has no repack chain (v31 behavior kept).
     */
    internal fun serverlessLaneDnsRule(
        appTag: String,
        laneTag: String,
        rawJson: String?,
    ): JsonObject? {
        if (rawJson == null || !CustomConfig.isServerless(rawJson)) return null
        val repack = CustomConfig.serverlessDnsRepack(rawJson) ?: return null
        return buildJsonObject {
            put("type", "field")
            putJsonArray("inboundTag") { add(appTag) }
            putJsonArray("ip") { add(repack.ip) }
            put("port", "443")
            put("network", "tcp")
            put("outboundTag", laneDnsOutboundTag(laneTag))
        }
    }

    /** Tag of a pure Serverless lane's cloned dns-module server. */
    internal fun laneDnsModuleTag(laneTag: String): String = "$laneTag-dnsmod"

    /**
     * v33: cloned dns-module server for a pure Serverless lane.
     * The front answers lane packages with FakeIP and dials the
     * lane by domain; resolution must then happen exactly like
     * Serverless-as-main / the A54-proven standalone config:
     * the raw config's h2c+one DoH server (tag no-filter-dns),
     * scoped to the domains its fakedns server claims, routed
     * to the cloned tls-repack-dns outbound. Returns the server
     * object, or null without a repack chain.
     */
    internal fun serverlessLaneDnsModuleServer(rawJson: String, laneTag: String): JsonObject? {
        if (!CustomConfig.isServerless(rawJson)) return null
        val repack = CustomConfig.serverlessDnsRepack(rawJson) ?: return null
        val root = leanJson.parseToJsonElement(Jsonc.strip(rawJson)) as? JsonObject
            ?: return null
        val servers = ((root["dns"] as? JsonObject)?.get("servers") as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        fun str(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.content
        val doh = servers.firstOrNull { str(it, "address")?.contains(repack.host) == true }
            ?: return null
        val domains = servers.firstOrNull { str(it, "address") == "fakedns" }
            ?.let { (it["domains"] as? JsonArray)?.mapNotNull { d -> (d as? JsonPrimitive)?.content } }
            .orEmpty()
        return buildJsonObject {
            put("tag", laneDnsModuleTag(laneTag))
            put("address", str(doh, "address")!!)
            // v35: keep upstream timeout (12000) verbatim.
            doh["timeoutMs"]?.let { put("timeoutMs", it) }
            if (domains.isNotEmpty()) putJsonArray("domains") { domains.forEach { add(it) } }
            put("skipFallback", true)
            put("finalQuery", true)
        }
    }

    /** Routing rule: lane dns-module server -> cloned repack outbound. */
    internal fun serverlessLaneDnsModuleRule(laneTag: String, rawJson: String?): JsonObject? {
        if (rawJson == null) return null
        serverlessLaneDnsModuleServer(rawJson, laneTag) ?: return null
        return buildJsonObject {
            put("type", "field")
            putJsonArray("inboundTag") { add(laneDnsModuleTag(laneTag)) }
            put("outboundTag", laneDnsOutboundTag(laneTag))
        }
    }

    /** Outbounds for a per-app lane from a raw-JSON profile (Serverless or custom). */
    internal fun liftLaneOutbounds(rawJson: String, tag: String): List<JsonObject>? =
        if (CustomConfig.isMitmOrServerless(rawJson)) {
            runCatching {
                val dialer = liftServerlessDialer(rawJson, udp = false, tag = tag)
                // Pure Serverless: also clone its DNS repack
                // outbound beside the dialer (v32); MITM lanes
                // keep their cloned shape and get no extra.
                val dns = if (CustomConfig.isServerless(rawJson)) {
                    runCatching { liftServerlessDnsOutbound(rawJson, tag) }.getOrNull()
                } else null
                dialer + listOfNotNull(dns)
            }.getOrNull()
        } else {
            liftCustomOutbounds(rawJson, tag)
        }

    /**
     * A raw MITM-DomainFronting profile used as a per-app lane.
     * Lifting only its freedom outbound (the Serverless path)
     * drops the tls-decrypt inbounds, the routing into them and
     * its own DNS rule — the lane silently becomes plain direct
     * and, shared by several apps, stops responding under the
     * lane inbound's short handshake policy. Instead the whole
     * MITM shape is cloned beside the shared lane inbound:
     * decrypt inbounds on unique deterministic ports (stride 8
     * from 26100 by lane port, clear of lane/engine ports) with
     * mycert.* CA files, every outbound retagged under the lane
     * (loopback socks ports remapped to the cloned decrypt
     * ports, mux dropped so no single multiplexed connection
     * head-of-line-blocks the paired apps), and the raw routing
     * rules scoped to the lane/decrypt inbounds only — including
     * its port-53 rule, so lane DNS stays the config's own and
     * never rides the main DoH hijack. Xray serves the shared
     * lane inbound concurrently per connection; nothing here
     * serializes apps.
     */
    private class MitmLaneExtras(
        val inbounds: List<JsonObject>,
        val outbounds: List<JsonObject>,
        val rules: List<JsonObject>,
    )

    private fun mitmLaneExtras(
        rawJson: String,
        laneTag: String,
        appTag: String,
        appPort: Int,
    ): MitmLaneExtras? = runCatching {
        val root = leanJson.parseToJsonElement(Jsonc.strip(rawJson)) as? JsonObject
            ?: return@runCatching null
        fun str(o: JsonObject, k: String) = (o[k] as? JsonPrimitive)?.contentOrNull
        fun portOf(o: JsonObject) = str(o, "port")?.toIntOrNull()
        val rawInbounds = (root["inbounds"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        val decrypt = rawInbounds.filter { ib ->
            val protocol = str(ib, "protocol")?.lowercase()
            val stream = ib["streamSettings"] as? JsonObject
            val tls = stream?.get("tlsSettings") as? JsonObject
            protocol in setOf("tunnel", "dokodemo-door") &&
                (str(stream ?: JsonObject(emptyMap()), "security") == "tls" ||
                    tls?.get("certificates") != null ||
                    str(ib, "tag")?.contains("decrypt", true) == true ||
                    str(ib, "tag")?.contains("mitm", true) == true)
        }
        if (decrypt.isEmpty() || decrypt.size > 8) return@runCatching null
        val basePort = 26100 + (appPort - PerAppFront.LANE_PORT_BASE)
            .coerceIn(0, PerAppFront.LANE_PORT_SPAN - 1) * 8
        val decryptTagByOrig = mutableMapOf<String, String>()
        val decryptPortByOrigPort = mutableMapOf<Int, Int>()
        val clonedInbounds = decrypt.mapIndexed { index, ib ->
            val origTag = str(ib, "tag") ?: "decrypt-$index"
            val cloneTag = "$laneTag-decrypt-" + origTag.map {
                if (it.isLetterOrDigit() || it == '-' || it == '_') it else '_'
            }.joinToString("")
            decryptTagByOrig[origTag] = cloneTag
            portOf(ib)?.let { decryptPortByOrigPort[it] = basePort + index }
            val rewritten = rewriteMitmCaFiles(ib) as JsonObject
            buildJsonObject {
                rewritten.forEach { (k, v) ->
                    if (k !in setOf("tag", "listen", "port")) put(k, v)
                }
                put("tag", cloneTag)
                put("listen", "127.0.0.1")
                put("port", basePort + index)
            }
        }
        val rawOutbounds = (root["outbounds"] as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        if (rawOutbounds.isEmpty()) return@runCatching null
        val rawRules = ((root["routing"] as? JsonObject)?.get("rules") as? JsonArray)
            ?.mapNotNull { it as? JsonObject }.orEmpty()
        // Default outbound: the catch-all rule's target (only
        // type/outboundTag keys), else first loopback socks into
        // a decrypt inbound, else first non-dead outbound.
        val defaultOrigTag = rawRules.lastOrNull { rule ->
            rule.keys.all { it in setOf("type", "outboundTag") } &&
                str(rule, "outboundTag") != null
        }?.let { str(it, "outboundTag") }
            ?: rawOutbounds.firstOrNull { ob ->
                str(ob, "protocol")?.lowercase() in setOf("socks", "http")
            }?.let { str(it, "tag") }
            ?: rawOutbounds.firstOrNull {
                str(it, "protocol")?.lowercase() !in DEAD_END_PROTOCOLS
            }?.let { str(it, "tag") }
            ?: return@runCatching null
        fun outboundTagFor(orig: String): String =
            if (orig == defaultOrigTag) laneTag else "$laneTag/$orig"
        fun remapLoopbackPorts(element: JsonElement): JsonElement = when (element) {
            is JsonObject -> {
                val address = str(element, "address")
                val port = portOf(element)
                JsonObject(element.mapValues { (k, v) ->
                    if (k == "port" && address in setOf("127.0.0.1", "localhost", "::1") &&
                        port != null && port in decryptPortByOrigPort
                    ) {
                        JsonPrimitive(decryptPortByOrigPort.getValue(port))
                    } else remapLoopbackPorts(v)
                })
            }
            is JsonArray -> JsonArray(element.map(::remapLoopbackPorts))
            else -> element
        }
        val clonedOutbounds = rawOutbounds.mapNotNull { ob ->
            val origTag = str(ob, "tag") ?: return@mapNotNull null
            val sanitized = remapLoopbackPorts(sanitizeOutbound(ob)) as JsonObject
            buildJsonObject {
                put("tag", outboundTagFor(origTag))
                sanitized.forEach { (k, v) ->
                    when {
                        // No mux: one multiplexed connection must
                        // not head-of-line-block every paired app.
                        k == "tag" || k == "mux" -> Unit
                        k == "streamSettings" && v is JsonObject -> put(k, buildJsonObject {
                            v.forEach { (sk, sv) ->
                                if (sk == "sockopt" && sv is JsonObject) {
                                    put(sk, buildJsonObject {
                                        sv.forEach { (ok, ov) ->
                                            val dialer = (ov as? JsonPrimitive)?.contentOrNull
                                            if (ok == "dialerProxy" && dialer != null) {
                                                put(ok, outboundTagFor(dialer))
                                            } else put(ok, ov)
                                        }
                                    })
                                } else put(sk, sv)
                            }
                        })
                        k == "proxySettings" && v is JsonObject -> put(k, buildJsonObject {
                            v.forEach { (pk, pv) ->
                                val target = (pv as? JsonPrimitive)?.contentOrNull
                                if (pk == "tag" && target != null) {
                                    put(pk, outboundTagFor(target))
                                } else put(pk, pv)
                            }
                        })
                        else -> put(k, v)
                    }
                }
            }
        }
        if (clonedOutbounds.none { str(it, "tag") == laneTag }) return@runCatching null
        val knownInboundTags = rawInbounds.mapNotNull { str(it, "tag") }.toSet()
        val clonedRules = rawRules.mapNotNull { rule ->
            val outbound = str(rule, "outboundTag") ?: return@mapNotNull null
            val inboundTags = when (val tags = rule["inboundTag"]) {
                is JsonArray -> tags.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }
                is JsonPrimitive -> listOfNotNull(tags.contentOrNull)
                else -> emptyList()
            }
            val scoped = if (inboundTags.isEmpty()) {
                // Catch-all raw rule: scope to the lane inbound
                // only, never main traffic and never decrypted
                // traffic (that would loop back into decrypt).
                listOf(appTag)
            } else {
                inboundTags.mapNotNull { tag ->
                    decryptTagByOrig[tag]
                        ?: appTag.takeIf { tag in knownInboundTags }
                }.distinct()
            }
            if (scoped.isEmpty()) return@mapNotNull null
            buildJsonObject {
                rule.forEach { (k, v) ->
                    if (k !in setOf("inboundTag", "outboundTag", "balancerTag")) put(k, v)
                }
                put("type", str(rule, "type") ?: "field")
                putJsonArray("inboundTag") { scoped.forEach { add(it) } }
                put("outboundTag", outboundTagFor(outbound))
            }
        }
        // DNS/QUIC guards ahead of the cloned raw rules: lane DNS
        // must never fall into the tls-decrypt tunnel (rewrite
        // 443) or the main DoH hijack — raw port-53 rule if the
        // config has one, else its freedom outbound direct.
        // UDP/443 QUIC cannot ride the TCP decrypt tunnel and
        // would bypass MITM direct; reject fast so paired apps
        // fall back to TCP instead of hanging.
        val guardRules = mutableListOf<JsonObject>()
        val rawCoversDns = rawRules.any { rule ->
            rule["port"]?.let { portCovers(it, 53) } == true
        }
        if (!rawCoversDns) {
            rawOutbounds.firstOrNull {
                str(it, "protocol")?.lowercase() in DIRECT_PROTOCOLS
            }?.let { direct ->
                guardRules += buildJsonObject {
                    put("type", "field")
                    putJsonArray("inboundTag") { add(appTag) }
                    put("port", "53")
                    put("outboundTag", outboundTagFor(str(direct, "tag")!!))
                }
            }
        }
        rawOutbounds.firstOrNull {
            str(it, "protocol")?.lowercase() in DEAD_END_PROTOCOLS
        }?.let { block ->
            guardRules += buildJsonObject {
                put("type", "field")
                putJsonArray("inboundTag") { add(appTag) }
                put("network", "udp")
                put("port", "443")
                put("outboundTag", outboundTagFor(str(block, "tag")!!))
            }
        }
        val allRules = guardRules + clonedRules
        dev.cluvex.zedsecure.core.LogBus.append(
            "I/MITM: stage=lane-injected appInbound=$appTag@$appPort " +
                "decrypt=${clonedInbounds.map { str(it, "tag") to portOf(it) }} " +
                "outbounds=${clonedOutbounds.size} rules=${allRules.size} " +
                "ca=${MitmDomainFronting.CERT_FILE} dns=own-rule concurrency=per-connection",
        )
        MitmLaneExtras(clonedInbounds, clonedOutbounds, allRules)
    }.getOrNull()

    private fun liftWithDependencies(outbounds: List<JsonObject>, main: JsonObject, tag: String): List<JsonObject> {
        fun tagOf(o: JsonObject) = (o["tag"] as? JsonPrimitive)?.content
        fun dependenciesOf(o: JsonObject): List<String> = listOfNotNull(
            ((o["streamSettings"] as? JsonObject)?.get("sockopt") as? JsonObject)
                ?.let { (it["dialerProxy"] as? JsonPrimitive)?.content },
            (o["proxySettings"] as? JsonObject)?.let { (it["tag"] as? JsonPrimitive)?.content },
        ).filter { it.isNotBlank() }
        val byTag = outbounds.mapNotNull { o -> tagOf(o)?.let { it to o } }.toMap()

        val kept = mutableListOf(main to tag)
        var cursor = 0
        while (cursor < kept.size && kept.size <= outbounds.size) {
            val (o, _) = kept[cursor++]
            for (dependency in dependenciesOf(o)) {
                val target = byTag[dependency] ?: continue
                if (kept.any { it.first === target }) continue
                kept += target to "$tag/$dependency"
            }
        }
        val renamed = kept.associate { (o, newTag) -> tagOf(o) to newTag }
        return kept.map { (o, newTag) -> retagOutbound(sanitizeOutbound(o), newTag, renamed) }
    }

    private fun retagOutbound(o: JsonObject, newTag: String, renamed: Map<String?, String>): JsonObject {
        fun repoint(obj: JsonObject, key: String): JsonObject = buildJsonObject {
            obj.forEach { (k, v) ->
                val target = (v as? JsonPrimitive)?.content?.let { renamed[it] }
                if (k == key && target != null) put(k, target) else put(k, v)
            }
        }
        return buildJsonObject {
            put("tag", newTag)
            o.forEach { (k, v) ->
                when {
                    k == "tag" || k == "mux" -> Unit
                    k == "streamSettings" && v is JsonObject -> put(k, buildJsonObject {
                        v.forEach { (sk, sv) ->
                            if (sk == "sockopt" && sv is JsonObject) put(sk, repoint(sv, "dialerProxy")) else put(sk, sv)
                        }
                    })
                    k == "proxySettings" && v is JsonObject -> put(k, repoint(v, "tag"))
                    else -> put(k, v)
                }
            }
        }
    }

    private fun assemble(
        socksPort: Int,
        options: BuildOptions,
        forSpeedtest: Boolean,
        echServers: List<ServerConfig> = emptyList(),
        proxyOutbounds: JsonArrayBuilder.() -> Unit,
    ): String {
        val namedOutbounds: Map<String, ServerConfig> = if (forSpeedtest) emptyMap() else {
            options.ruleOutbounds
                .mapNotNull { (ruleTag, server) ->

                    if (!coreCanBuild(server)) null
                    else emittedTagFor(ruleTag) to server
                }
                .toMap()
        }
        val groupOutbounds: Map<String, List<JsonObject>> = if (forSpeedtest) emptyMap() else {
            options.ruleGroups.mapNotNull { (ruleTag, group) ->
                val tag = emittedTagFor(ruleTag)
                val built = autoSelectGroup(
                    groupTag = tag,
                    memberTag = { i -> "$tag@$i" },
                    members = group.members,
                    tuning = options.ruleGroupTuning.copy(initialProfileId = group.initialProfileId),
                    options = options,
                )
                built.outbounds.takeIf { it.isNotEmpty() }?.let { tag to it }
            }.toMap()
        }
        // Raw MITM lane: clone decrypt inbounds/routing beside
        // the shared lane inbound (see mitmLaneExtras); other
        // custom lanes lift outbounds as before.
        val mitmExtrasByAppTag: Map<String, MitmLaneExtras> =
            if (forSpeedtest) emptyMap() else options.appInbounds
                .filterNot { it.blocked }
                .mapNotNull { app ->
                    val raw = options.customRuleOutbounds[app.outboundTag]
                        ?: return@mapNotNull null
                    mitmLaneExtras(
                        raw, emittedTagFor(app.outboundTag), app.tag, app.port,
                    )?.let { app.tag to it }
                }.toMap()
        val customOutbounds: Map<String, List<JsonObject>> = if (forSpeedtest) emptyMap() else {
            options.customRuleOutbounds.mapNotNull { (ruleTag, raw) ->
                val tag = emittedTagFor(ruleTag)
                val mitm = options.appInbounds
                    .firstOrNull { it.outboundTag == ruleTag }
                    ?.let { mitmExtrasByAppTag[it.tag] }
                (mitm?.outbounds ?: liftLaneOutbounds(raw, tag))
                    ?.takeIf { it.isNotEmpty() }?.let { tag to it }
            }.toMap()
        }
        val laneSocks: Map<String, JsonObject> = if (forSpeedtest) emptyMap() else {
            options.laneSocksOutbounds.mapKeys { (ruleTag, _) -> emittedTagFor(ruleTag) }
                .mapValues { (tag, lane) -> laneSocksOutbound(tag, lane) }
        }
        fun resolveOutboundTag(ruleTag: String): String = when {
            ruleTag in BUILTIN_OUTBOUND_TAGS -> ruleTag
            emittedTagFor(ruleTag) in namedOutbounds -> emittedTagFor(ruleTag)
            emittedTagFor(ruleTag) in groupOutbounds -> emittedTagFor(ruleTag)
            emittedTagFor(ruleTag) in customOutbounds -> emittedTagFor(ruleTag)
            emittedTagFor(ruleTag) in laneSocks -> emittedTagFor(ruleTag)
            else -> "proxy"
        }
        val serverOutbounds: List<JsonElement> = buildJsonArray { proxyOutbounds() } +
            namedOutbounds.map { (tag, server) -> serverOutbound(server, options, tag) } +
            groupOutbounds.values.flatten() +
            customOutbounds.values.flatten() +
            laneSocks.values
        // ECH outbounds (PattNG EchOutbound): appended once each, after every
        // other outbound, only when a built outbound's echSockopt points at
        // them (skipped autoselect members leave nothing behind).
        val echOutbounds = echOutboundsOf(
            serverOutbounds,
            echServers + namedOutbounds.values +
                options.ruleGroups.values.flatMap { g ->
                    g.members.filterIsInstance<AutoMember.Server>().map { it.server }
                },
        )
        val endpointHosts = endpointHosts(serverOutbounds)
        val config = buildJsonObject {
            putJsonObject("log") {
                put("logLevel", options.logLevel)

                put("access", if (options.logLevel == "debug" || options.logLevel == "info") "" else "none")
            }
            if (!forSpeedtest) {
                putJsonArray("inbounds") {
                    add(socksInbound(socksPort, options))
                    options.appInbounds.forEach { app ->
                        add(buildJsonObject {
                            put("tag", app.tag); put("port", app.port)
                            put("protocol", "socks"); put("listen", "127.0.0.1")
                            putJsonObject("settings") { put("auth", "noauth"); put("udp", true); put("userLevel", 8) }
                            // MITM lane: sniff for routing/adult
                            // only, keep the original IP dest for
                            // the tls-decrypt tunnel (routeOnly).
                            put(
                                "sniffing",
                                sniffingBlock(
                                    options,
                                    routeOnlyOverride = true.takeIf {
                                        app.tag in mitmExtrasByAppTag ||
                                            options.customRuleOutbounds[app.outboundTag]
                                                ?.let { CustomConfig.isMitmOrServerless(it) } == true
                                    },
                                ),
                            )
                        })
                    }
                    // Cloned MITM tls-decrypt inbounds (unique
                    // ports/tags per lane, mycert.* CA).
                    mitmExtrasByAppTag.values.forEach { extras ->
                        extras.inbounds.forEach { add(it) }
                    }
                    options.engineFront?.egress?.let { add(egressInbound(it)) }
                    if (options.appendHttpProxy) add(httpInbound(socksPort + 1, options))

                    lanInbounds(options).forEach { add(it) }
                }
            } else {
                putJsonArray("inbounds") {}
            }

            if (!forSpeedtest && (fakeDnsActive(options) || onionFakeDns(options))) {
                putJsonArray("fakedns") {
                    addJsonObject {
                        put("ipPool", FAKEDNS_POOL)
                        put("poolSize", FAKEDNS_POOL_SIZE)
                    }
                }
            }
            putJsonArray("outbounds") {
                serverOutbounds.forEach { add(it) }
                echOutbounds.forEach { add(it) }
                add(directOutbound())
                add(blockOutbound())
                if (options.killSwitchLists.isNotEmpty) {
                    add(DomainKillSwitch.xrayBlockOutbound())
                }

                if (!forSpeedtest && localDnsActive(options)) add(dnsOutbound())

                if (options.fragmentEnabled && options.dialerSocksPort == null) {
                    add(fragmentOutbound(options))
                }

                options.dialerSocksPort?.let { add(chainOutOutbound(it)) }
                options.engineFront?.egress?.let { add(egressOutbound(it)) }
            }
            val geo = options.geoAssetsAvailable

            val rules = if (forSpeedtest) emptyList() else effectiveRules(options.rulesets, geo, options.networkType, options.geoCodes)

            val dnsSplit = if (forSpeedtest) DnsSplit() else dnsSplit(rules, options, endpointHosts)
            if (!forSpeedtest) put("dns", dns(options, dnsSplit))
            putJsonObject("routing") {
                put("domainStrategy", options.domainStrategy)
                putJsonArray("rules") {
                    // ADULT BLOCK — absolute, always on, no toggle exists.
                    // FIRST rule, ahead of per-app lanes, user rulesets,
                    // direct/bypass-Iran and the engine egress, so no lane
                    // or rule can route around it. geosite only when the
                    // geo files actually carry category-porn; the keyword/
                    // token-regex layer keeps blocking when they do not
                    // (DNS is normal Cloudflare, never the filter).
                    // Emitted for speedtest
                    // builds too: no path runs without it.
                    add(adultBlockRule("block", geoSite(options, "category-porn")))
                    // Domain/IP kill switch: right after the adult
                    // block, ahead of lanes and user rules, so a
                    // listed name/IP is blocked on every lane too.
                    DomainKillSwitch.xrayRule(options.killSwitchLists)?.let { add(it) }
                    if (forSpeedtest) return@putJsonArray

                    if (options.blockedPorts.isNotBlank()) {
                        addJsonObject {
                            put("type", "field")
                            put("port", options.blockedPorts)
                            put("outboundTag", "block")
                        }
                    }

                    // MITM lane raw rules (scoped to lane/decrypt
                    // inbounds, incl. its own port-53 DNS rule)
                    // ahead of the generic lane rule below, which
                    // stays the fallback to the lane outbound.
                    mitmExtrasByAppTag.values.forEach { extras ->
                        extras.rules.forEach { add(it) }
                    }

                    // Per-app DNS: port 53 from an app inbound goes to
                    // Xray DNS handling, resolved via that lane below.
                    // EXCEPT a Serverless/MITM lane: like a Serverless
                    // main, it keeps its OWN DNS — its app DNS is an
                    // ordinary flow through the lane outbound, never
                    // hijacked into this config's shared dns-module,
                    // whose forced Cloudflare DoH dial (1.1.1.1:443)
                    // died EOF on that path (A54 log). The lane rule
                    // right below claims port 53 like any other port.
                    val serverlessLaneTags = options.customRuleOutbounds
                        .filterValues { CustomConfig.isMitmOrServerless(it) }
                        .keys
                    if (serverlessLaneTags.isNotEmpty()) {
                        dev.cluvex.zedsecure.core.LogBus.append(
                            "I/PerAppDns: stage=serverless-lane own-dns-kept " +
                                "doh-hijack=off lanes=$serverlessLaneTags",
                        )
                    }
                    if (localDnsActive(options)) options.appInbounds
                        .filter { !it.blocked && it.outboundTag !in serverlessLaneTags } // v27: serverless lane keeps own DNS, never main dns-out/DoH
                        .forEach { app ->
                            addJsonObject {
                                put("type", "field")
                                putJsonArray("inboundTag") { add(app.tag) }
                                put("port", "53"); put("outboundTag", TAG_DNS_OUT)
                            }
                        }
                    // v32: a pure Serverless lane's DoH dial (front
                    // https DNS detouring into this lane inbound,
                    // destination = repack redirect IP:443) goes to
                    // the cloned tls-repack-dns outbound — fragmented
                    // ClientHello + clean-IP redirect, exactly the
                    // Serverless-as-main DNS path. Ahead of the
                    // generic lane rule; all other lane flows keep
                    // the dialer outbound unchanged.
                    options.appInbounds.filterNot { it.blocked }.forEach { app ->
                        serverlessLaneDnsModuleRule(
                            emittedTagFor(app.outboundTag),
                            options.customRuleOutbounds[app.outboundTag],
                        )?.let { add(it) }
                    }
                    // Per-app lanes win over domain rules (explicit choice).
                    options.appInbounds.forEach { app ->
                        addJsonObject {
                            put("type", "field")
                            putJsonArray("inboundTag") { add(app.tag) }
                            put(
                                "outboundTag",
                                if (app.blocked) "block"
                                else resolveOutboundTag(app.outboundTag),
                            )
                        }
                    }

                    if (options.engineFront?.egress != null) {
                        addJsonObject {
                            put("type", "field")
                            putJsonArray("inboundTag") { add(TAG_EGRESS_IN) }
                            put("outboundTag", TAG_EGRESS_OUT)
                        }
                    }

                    if (options.tunTraffic && !options.carrier) tunNoiseRules(TAG_SOCKS_IN).forEach { add(it) }

                    if (localDnsActive(options)) {
                        addJsonObject {
                            put("type", "field")
                            putJsonArray("inboundTag") { add(TAG_SOCKS_IN) }
                            put("port", "53")
                            put("outboundTag", TAG_DNS_OUT)
                        }
                    }

                    dnsRoutingRules(dnsSplit, options.plainDns).forEach { add(it) }

                    if (options.engineFront?.onion == true) {
                        addJsonObject {
                            put("type", "field")
                            put("outboundTag", "proxy")
                            putJsonArray("domain") { add(ONION_DOMAIN) }
                        }
                    }

                    // User rulesets replace the legacy routing entirely:
                    // routingMode (bypassLan/bypassIran) and blockAds are
                    // NOT appended after them. Seeded presets already carry
                    // their own LAN/ads/region rules, and appending the
                    // legacy ones would silently override a user rule that
                    // deliberately proxies LAN/ads/region traffic. The
                    // legacy settings apply again only when no rulesets
                    // exist (Routing screen shows a note saying so).
                    val hasUserRules = options.rulesets.isNotEmpty()
                    if (hasUserRules) {
                        rules.forEach { r ->
                            addJsonObject {
                                put("type", "field")
                                put("outboundTag", resolveOutboundTag(r.outboundTag))
                                if (r.domains.isNotEmpty()) putJsonArray("domain") { r.domains.forEach { add(it) } }
                                if (r.ips.isNotEmpty()) putJsonArray("ip") { r.ips.forEach { add(it) } }
                                if (r.port.isNotBlank()) put("port", r.port)
                                if (r.network.isNotBlank()) put("network", r.network)
                                if (r.protocol.isNotEmpty()) putJsonArray("protocol") { r.protocol.forEach { add(it) } }
                            }
                        }
                    } else {
                        customRule(options.customBlockRules, "block", geo, options.geoCodes).forEach { add(it) }
                        customRule(options.customDirectRules, "direct", geo, options.geoCodes).forEach { add(it) }
                        customRule(options.customProxyRules, "proxy", geo, options.geoCodes).forEach { add(it) }
                    }
                    if (!hasUserRules && options.blockAds && !geoSite(options, "category-ads-all")) {
                        warnGeoDropped(
                            "block ads dropped: geosite:category-ads-all unusable " +
                                if (geo) "(not in the downloaded geo files)" else "(geo files missing)",
                        )
                    }
                    if (!hasUserRules && options.blockAds && geoSite(options, "category-ads-all")) {
                        addJsonObject {
                            put("type", "field")
                            put("outboundTag", "block")
                            putJsonArray("domain") { add("geosite:category-ads-all") }
                        }
                    }
                    if (!hasUserRules && options.bypassLan) {
                        addJsonObject {
                            put("type", "field")
                            put("outboundTag", "direct")
                            putJsonArray("ip") {
                                if (geoIp(options, "private")) {
                                    add("geoip:private")
                                } else {
                                    PRIVATE_RANGES.forEach { add(it) }
                                }
                            }
                        }
                        addJsonObject {
                            put("type", "field")
                            put("outboundTag", "direct")
                            putJsonArray("domain") { lanDomains(options).forEach { add(it) } }
                        }
                    }

                    if (!hasUserRules && options.bypassIran && !geoIp(options, "ir")) {
                        warnGeoDropped(
                            "bypass-mainland IP rule dropped: geoip:ir unusable " +
                                if (geo) "(not in the downloaded geo files)" else "(geo files missing)",
                        )
                    }
                    if (!hasUserRules && options.bypassIran && geoIp(options, "ir")) {
                        addJsonObject {
                            put("type", "field")
                            put("outboundTag", "direct")
                            putJsonArray("ip") { add("geoip:ir") }
                        }
                    }
                    if (!hasUserRules && options.bypassIran && !geoSite(options, "category-ir")) {
                        warnGeoDropped(
                            "bypass-mainland domain rule dropped: geosite:category-ir unusable " +
                                if (geo) "(not in the downloaded geo files)" else "(geo files missing)",
                        )
                    }
                    if (!hasUserRules && options.bypassIran && geoSite(options, "category-ir")) {
                        addJsonObject {
                            put("type", "field")
                            put("outboundTag", "direct")
                            putJsonArray("domain") { add("geosite:category-ir") }
                        }
                    }

                    if (options.engineFront != null && !options.engineFront.udp) {
                        addJsonObject {
                            put("type", "field")
                            put("network", "udp")
                            put("outboundTag", "block")
                        }
                    }
                }
            }
            if (!forSpeedtest) {
                put("policy", statsPolicy(slowUpstream = options.engineFront != null))
                putJsonObject("stats") {}
            }
        }
        return prettyJson.encodeToString(JsonObject.serializer(), config)
    }

    data class BuildOptions(

        val singBox: SingBoxTuning = SingBoxTuning(),
        val logLevel: String = "warning",
        val domainStrategy: String = "AsIs",
        val sniffing: Boolean = true,
        val routeOnly: Boolean = false,

        val carrier: Boolean = false,

        val tunTraffic: Boolean = false,
        val bypassLan: Boolean = true,
        val bypassIran: Boolean = false,
        val blockAds: Boolean = false,

        val geoAssetsAvailable: Boolean = false,

        val geoCodes: GeoCodes? = null,
        val customProxyRules: List<String> = emptyList(),
        val customDirectRules: List<String> = emptyList(),
        val customBlockRules: List<String> = emptyList(),

        val rulesets: List<dev.cluvex.zedsecure.domain.model.RulesetItem> = emptyList(),

        val networkType: String? = null,

        val ruleOutbounds: Map<String, ServerConfig> = emptyMap(),
        val customRuleOutbounds: Map<String, String> = emptyMap(),
        val appInbounds: List<AppInbound> = emptyList(),

        // Per-app lanes whose profile runs on another engine (Aether,
        // Firefox, Lantern, ...): ruleTag -> that engine's local SOCKS
        // endpoint. The lane inbound routes to a socks outbound dialing
        // it, exactly like the main engine front wiring.
        val laneSocksOutbounds: Map<String, LaneSocks> = emptyMap(),

        // Destination ports rejected fast (Xray port syntax, e.g.
        // "853,5228-5230") ahead of lanes/user rules. Used on the
        // Firefox engine front: DoT and FCM ports can never succeed
        // over its TCP CONNECT edge, so fail them instantly instead
        // of letting apps hang on a doomed dial. Empty = no rule.
        val blockedPorts: String = "",

        val ruleGroups: Map<String, RuleGroup> = emptyMap(),

        val ruleGroupTuning: AutoSelectTuning = AutoSelectTuning(),
        // Ignored by dns(), which forces normal Cloudflare DoH
        // (or [PLAIN_DNS] when [plainDns]). Kept as fields so
        // settings plumbing compiles unchanged.
        val remoteDns: String = AdultBlock.CLOUDFLARE_DOH,

        val serverDns: List<String> = emptyList(),
        val directDns: String = AdultBlock.CLOUDFLARE_DOH,

        // Engine-front only (buildEngineFront): resolve over plain
        // TCP DNS instead of Cloudflare DoH because the engine
        // behind the front (Apps Script/MHR, block-doh) refuses
        // DoH hostnames. Default false = forced DoH, unchanged.
        val plainDns: Boolean = false,
        val muxEnabled: Boolean = false,
        val muxConcurrency: Int = 8,
        val fragmentEnabled: Boolean = false,
        val fragmentPackets: String = "tlshello",
        val fragmentLength: String = "10-20",
        val fragmentInterval: String = "10-20",

        val fragmentMaxSplit: Int = 0,

        val lan: LanShare? = null,

        val appendHttpProxy: Boolean = false,

        val localDns: Boolean = false,

        val fakeDns: Boolean = false,

        val outboundDomainResolve: String = "1",

        val resolvedServerHosts: Map<String, List<String>> = emptyMap(),

        val dnsHosts: String = "",

        val preferIpv6: Boolean = false,

        // IPv6 enabled in settings. When false, DNS must answer
        // UseIPv4 only: AAAA answers dial into the TUN v6 reject and
        // browsers never fall back in usable time (v9 regression).
        val enableIpv6: Boolean = false,

        val muxXudpConcurrency: Int = 16,
        val muxXudpQuic: String = "reject",

        val dialerSocksPort: Int? = null,

        val engineFront: EngineFront? = null,

        val useSystemCa: Boolean = false,

        // PattNG global DNS: dns.enableParallelQuery / dns.serveStale.
        val dnsParallelQuery: Boolean = false,
        val dnsServeStale: Boolean = false,

        // Domain/IP kill switch lists merged into routing (after the
        // adult rule, ahead of lanes/user rules). Empty = off.
        val killSwitchDomains: List<String> = emptyList(),
        val killSwitchIps: List<String> = emptyList(),

        // Opt-in post-quantum TLS curve preference (see PqTls).
        // Default off: built configs unchanged.
        val pqTlsPreference: Boolean = false,
    ) {
        val killSwitchLists: DomainKillSwitch.Lists
            get() = DomainKillSwitch.listsOf(killSwitchDomains, killSwitchIps)
    }

    data class LanShare(
        val port: Int,
        val username: String,
        val password: String,
        val udp: Boolean,
        val auth: Boolean = true,
        val http: Boolean = false,
    ) {
        val isUsable: Boolean
            get() = (!auth || username.isNotBlank() && password.isNotBlank()) &&
                port in 1..65534 && !LocalPorts.isInternal(port) && !LocalPorts.isInternal(port + 1)
    }

    private fun lanInbounds(options: BuildOptions, taken: JsonElement? = null): List<JsonObject> {
        val lan = options.lan?.takeIf { it.isUsable } ?: return emptyList()
        val ports = (taken as? JsonArray).orEmpty().mapNotNull { ((it as? JsonObject)?.get("port") as? JsonPrimitive)?.content?.trim() }
        return buildList {
            if (lan.port.toString() !in ports) add(lanSocksInbound(lan, options))
            if (options.appendHttpProxy && (lan.port + 1).toString() !in ports) add(lanHttpInbound(lan))
        }
    }

    fun tunNoiseRules(inboundTag: String): List<JsonObject> = listOf(
        buildJsonObject {
            put("type", "field")
            putJsonArray("inboundTag") { add(inboundTag) }
            put("network", "udp")
            put("port", TUN_NOISE_PORTS)
            put("outboundTag", "block")
        },
        buildJsonObject {
            put("type", "field")
            putJsonArray("inboundTag") { add(inboundTag) }
            putJsonArray("ip") { TUN_NOISE_IPS.forEach { add(it) } }
            put("outboundTag", "block")
        },
    )

    private fun dnsServerHost(address: String): String? {
        val rest = address.trim().substringAfter("://", "")
        if (rest.isEmpty()) return null
        val hostPort = rest.substringBefore('/').substringBefore('?')
        if (hostPort.startsWith("[")) return null
        val host = hostPort.substringBefore(':').lowercase()
        return host.takeIf { it.isNotEmpty() && !isIpLiteral(it) }
    }

    private fun lanDomains(options: BuildOptions): List<String> =
        if (geoSite(options, "private")) listOf("geosite:private")
        else listOf("domain:localhost", "domain:local", "domain:lan")

    private fun geoSite(options: BuildOptions, code: String): Boolean =
        options.geoAssetsAvailable && options.geoCodes?.hasSite(code) == true

    private fun geoIp(options: BuildOptions, code: String): Boolean =
        options.geoAssetsAvailable && options.geoCodes?.hasIp(code) == true

    private fun localDnsActive(options: BuildOptions): Boolean = options.localDns && !options.carrier

    private fun fakeDnsActive(options: BuildOptions): Boolean = localDnsActive(options) && options.fakeDns

    private fun outboundResolveActive(options: BuildOptions): Boolean =

        options.dialerSocksPort == null && options.outboundDomainResolve != "0" &&
            options.resolvedServerHosts.isNotEmpty()

    private fun resolvedIps(host: String, options: BuildOptions): List<String>? {
        if (!outboundResolveActive(options) || isIpLiteral(host)) return null
        return options.resolvedServerHosts[host]
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() && isIpLiteral(it) }
            ?.takeIf { it.isNotEmpty() }
    }

    private fun pinsServerHost(s: ServerConfig, options: BuildOptions): Boolean =
        options.outboundDomainResolve == "1" && resolvedIps(s.address, options) != null

    private fun dialAddress(s: ServerConfig, options: BuildOptions): String {
        if (options.outboundDomainResolve != "2") return s.address
        val ip = resolvedIps(s.address, options)?.firstOrNull() ?: return s.address
        val net = s.transport.network.lowercase()
        val hostHeader = s.transport.host?.split(",")?.firstOrNull()?.trim()?.takeIf { it.isNotEmpty() }
        val sni = s.tls.sni?.trim()?.takeIf { it.isNotEmpty() }
        val nameIsExplicit = when {
            s.protocol == Protocol.HYSTERIA || s.protocol == Protocol.MASQUE -> sni != null
            s.protocol.isWireguardFamily -> true
            else -> when (s.tls.security.lowercase()) {
                "tls" -> sni != null || hostHeader != null
                else -> true
            }
        }
        val hostHeaderSafe = net !in HOST_HEADER_TRANSPORTS || hostHeader != null
        return if (nameIsExplicit && hostHeaderSafe) ip else s.address
    }

    private val HOST_HEADER_TRANSPORTS = setOf("ws", "websocket", "httpupgrade", "xhttp", "splithttp")

    fun dnsServerAddress(entry: String): String? {
        val v = entry.trim()
        if (v.isEmpty() || v.contains('$')) return null
        if (v.contains("://")) return v
        val host = when {
            v.startsWith("[") -> v.substringAfter('[').substringBefore(']')
            v.count { it == ':' } == 1 -> v.substringBefore(':')
            else -> v
        }
        return host.takeIf { isIpLiteral(it) }
    }

    fun isIpLiteral(value: String): Boolean {
        val v = value.trim().removePrefix("[").removeSuffix("]")
        if (v.isEmpty()) return false
        val parts = v.split('.')
        if (parts.size == 4 && parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) && p.toInt() <= 255 }) {
            return true
        }
        return v.contains(':') && v.all { it.isDigit() || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }
    }

    private fun kotlinx.serialization.json.JsonObjectBuilder.putSockopt(
        s: ServerConfig,
        options: BuildOptions,
        dialerProxy: String?,
    ) {
        val pin = pinsServerHost(s, options)
        val dialMode = s.transport.dialMode?.trim()?.takeIf { it.isNotEmpty() }
        // tcpUserTimeout only applies to TCP-dialing outbounds; UDP-based
        // protocols (WireGuard/Hysteria/MASQUE) and kcp never get it.
        val tcpUserTimeout = s.transport.tcpUserTimeout?.takeIf { it > 0 }?.takeIf {
            s.protocol in setOf(
                Protocol.VLESS, Protocol.VMESS, Protocol.TROJAN,
                Protocol.SHADOWSOCKS, Protocol.SOCKS, Protocol.HTTP,
            ) && !s.transport.network.equals("kcp", ignoreCase = true) &&
                !s.transport.network.equals("mkcp", ignoreCase = true)
        }
        if (dialerProxy == null && !pin && dialMode == null && tcpUserTimeout == null) return
        putJsonObject("sockopt") {
            if (dialerProxy != null) put("dialerProxy", dialerProxy)
            if (dialMode != null) put("dialMode", dialMode)
            if (tcpUserTimeout != null) put("tcpUserTimeout", tcpUserTimeout)
            if (pin) {
                put("domainStrategy", "UseIP")
                putJsonObject("happyEyeballs") {
                    put("prioritizeIPv6", options.preferIpv6)
                    put("interleave", 2)
                }
            }
        }
    }

    private fun customRule(
        entries: List<String>,
        outboundTag: String,
        geoAssetsAvailable: Boolean = true,
        codes: GeoCodes? = null,
    ): List<JsonObject> {
        val clean = entries
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
        if (clean.isEmpty()) return emptyList()

        val rawIps = clean.filter { RoutingMigration.looksLikeAddress(it) }
        val rawDomains = clean - rawIps.toSet()

        val ips = RuleValidation.usableIps(rawIps, geoAssetsAvailable, codes)
        val domains = RuleValidation.usableDomains(rawDomains, geoAssetsAvailable, codes)

        val dropped = droppedGeo(rawDomains, domains, geoAssetsAvailable, RuleValidation::isGeoDomain) +
            droppedGeo(rawIps, ips, geoAssetsAvailable, RuleValidation::isGeoIp)
        if (dropped.isNotEmpty()) {
            warnGeoDropped(
                "custom $outboundTag rule ${if (domains.isEmpty() && ips.isEmpty()) "dropped" else "partially dropped"}: " +
                    "unusable geo ${dropped.joinToString(", ")}",
            )
        }

        return buildList {
            if (domains.isNotEmpty()) add(
                buildJsonObject {
                    put("type", "field")
                    put("outboundTag", outboundTag)
                    putJsonArray("domain") { domains.forEach { add(it) } }
                },
            )
            if (ips.isNotEmpty()) add(
                buildJsonObject {
                    put("type", "field")
                    put("outboundTag", outboundTag)
                    putJsonArray("ip") { ips.forEach { add(it) } }
                },
            )
        }
    }

    private val PRIVATE_RANGES = RulesetPresets.PRIVATE_RANGES

    private data class DnsSplit(

        val domesticServers: List<Pair<String, List<String>>> = emptyList(),

        val proxyDomains: List<String> = emptyList(),

        val blockedDomains: List<String> = emptyList(),

        val enabled: Boolean = false,
    )

    private fun endpointHosts(outbounds: List<JsonElement>): List<String> = outbounds
        .mapNotNull { it as? JsonObject }
        .flatMap { outbound ->
            when ((outbound["protocol"] as? JsonPrimitive)?.content) {
                "wireguard" -> {
                    val peers = ((outbound["settings"] as? JsonObject)?.get("peers") as? JsonArray).orEmpty()
                    peers.mapNotNull { peer -> ((peer as? JsonObject)?.get("endpoint") as? JsonPrimitive)?.content }
                        .map { endpoint -> if (endpoint.startsWith("[")) "" else endpoint.substringBeforeLast(':', endpoint).trim() }
                }
                "singbox" -> singBoxServerHosts((outbound["settings"] as? JsonObject)?.get("config") as? JsonObject)
                else -> emptyList()
            }
        }
        .mapNotNull { host -> host.trim().takeIf { it.isNotEmpty() && !isIpLiteral(it) }?.let { "full:$it" } }
        .distinct()

    private fun singBoxServerHosts(config: JsonObject?): List<String> {
        if (config == null) return emptyList()
        val items = listOf("outbounds", "endpoints").flatMap { key -> (config[key] as? JsonArray).orEmpty() }
            .mapNotNull { it as? JsonObject }
        return items.flatMap { item ->
            val server = (item["server"] as? JsonPrimitive)?.contentOrNull
            val peers = (item["peers"] as? JsonArray).orEmpty().mapNotNull { peer ->
                ((peer as? JsonObject)?.get("address") as? JsonPrimitive)?.contentOrNull
            }
            listOfNotNull(server) + peers
        }
    }

    private fun dnsSplit(rules: List<EffectiveRule>, options: BuildOptions, endpointHosts: List<String> = emptyList()): DnsSplit {
        val domestic = mutableListOf<Pair<String, List<String>>>()
        val proxied = mutableListOf<String>()
        val blocked = mutableListOf<String>()

        domestic += "${TAG_DOMESTIC_DNS}-base" to (lanDomains(options) + endpointHosts).distinct()

        rules.forEachIndexed { index, r ->
            if (r.domains.isEmpty()) return@forEachIndexed
            when {
                r.outboundTag == "block" -> blocked += r.domains
                r.outboundTag == "direct" ->
                    domestic += "${TAG_DOMESTIC_DNS}-$index" to r.domains

                else -> proxied += r.domains
            }
        }
        return DnsSplit(
            domesticServers = domestic,
            proxyDomains = proxied.distinct(),
            blockedDomains = blocked.distinct(),
            enabled = true,
        )
    }

    private fun dnsRoutingRules(split: DnsSplit, plainDns: Boolean = false): List<JsonObject> {
        if (!split.enabled && !plainDns) return emptyList()
        return buildList {
            if (split.domesticServers.isNotEmpty()) add(
                buildJsonObject {
                    put("type", "field")
                    put("outboundTag", "direct")
                    putJsonArray("inboundTag") { split.domesticServers.forEach { add(it.first) } }
                },
            )

            add(
                buildJsonObject {
                    put("type", "field")
                    // Plain DNS (Apps Script/MHR front) dials direct:
                    // through the engine it would hit block-doh /
                    // fetch-mode's 80/443-only refusal. Forced DoH
                    // keeps riding the proxy exactly as before.
                    put("outboundTag", if (plainDns) "direct" else "proxy")
                    putJsonArray("inboundTag") { add(TAG_DNS_MODULE) }
                },
            )
        }
    }

    private fun dns(options: BuildOptions, split: DnsSplit) = buildJsonObject {
        // Every resolver is forced to normal Cloudflare DoH —
        // except an Apps Script/MHR engine front (options.plainDns),
        // whose block-doh refuses the DoH hostname when the query
        // egresses through the engine; it gets plain TCP DNS to a
        // literal IP instead (see PLAIN_DNS). options.remoteDns /
        // directDns / serverDns (user settings, per-server DNS) are
        // deliberately ignored here either way. Adult filtering is
        // routing-only (see AdultBlock); the split below only
        // decides which outbound carries the query (proxy vs direct
        // for domestic/LAN/endpoint names).
        val doh = if (options.plainDns) PLAIN_DNS else AdultBlock.CLOUDFLARE_DOH
        val hosts = options.dnsHosts.split(',', '\n').mapNotNull {
            val e = it.trim()
            val i = e.lastIndexOf(':')
            if (i > 0) e.substring(0, i).trim() to e.substring(i + 1).trim() else null
        }.filter { it.first.isNotEmpty() && it.second.isNotEmpty() }
            // A host pin must not resolve an adult name around the
            // routing block, nor redirect the Cloudflare resolver.
            .filterNot { AdultBlock.matches(it.first) }
            .filterNot { it.first.equals(AdultBlock.CLOUDFLARE_DOH_HOST, ignoreCase = true) }

        // Pin the DoH hostname so bootstrapping it needs no lookup;
        // plain DNS dials a literal IP, so no pin (and no
        // cloudflare-dns.com string for MHR block-doh to refuse).
        val dnsServerHosts = if (options.plainDns) emptyList() else listOf(
            AdultBlock.CLOUDFLARE_DOH_HOST to KNOWN_DNS_HOSTS.getValue(AdultBlock.CLOUDFLARE_DOH_HOST),
        )

        val pinnedServers = if (options.outboundDomainResolve == "1") {
            options.resolvedServerHosts.keys
                .filterNot { AdultBlock.matches(it) }
                .mapNotNull { host ->
                    resolvedIps(host, options)?.let { host to it }
                }
        } else emptyList()
        if (hosts.isNotEmpty() || split.blockedDomains.isNotEmpty() || pinnedServers.isNotEmpty() || dnsServerHosts.isNotEmpty()) putJsonObject("hosts") {
            pinnedServers.forEach { (host, ips) ->
                if (ips.size == 1) put(host, ips[0]) else putJsonArray(host) { ips.forEach { add(it) } }
            }

            dnsServerHosts.forEach { (host, ips) -> putJsonArray(host) { ips.forEach { add(it) } } }

            split.blockedDomains.forEach { put(it, "127.0.0.1") }

            hosts.forEach { (d, a) -> put(d, a) }
        }
        putJsonArray("servers") {
            if (fakeDnsActive(options)) add("fakedns")
            if (onionFakeDns(options)) addJsonObject {
                put("address", "fakedns")
                putJsonArray("domains") { add(ONION_DOMAIN) }
                put("skipFallback", true)
            }
            // v33: pure Serverless lane domains resolve through
            // the cloned repack dns-module server (FakeIP front).
            options.customRuleOutbounds.forEach { (ruleTag, raw) ->
                serverlessLaneDnsModuleServer(raw, emittedTagFor(ruleTag))?.let { add(it) }
            }
            add(doh)
            if (fakeDnsActive(options)) addJsonObject {
                put("address", doh)
                putJsonArray("domains") { REAL_ANSWER_DOMAINS.forEach { add(it) } }
                put("skipFallback", true)
            }
            if (split.proxyDomains.isNotEmpty()) addJsonObject {
                put("address", doh)
                putJsonArray("domains") { split.proxyDomains.forEach { add(it) } }
            }
            split.domesticServers.forEach { (tag, domains) ->
                addJsonObject {
                    put("address", doh)
                    putJsonArray("domains") { domains.forEach { add(it) } }

                    put("skipFallback", true)
                    put("tag", tag)
                }
            }
        }

        put("tag", TAG_DNS_MODULE)
        if (options.dnsServeStale) put("serveStale", true)
        if (options.dnsParallelQuery) put("enableParallelQuery", true)

        put("queryStrategy", if (options.preferIpv6 && options.enableIpv6) "UseIP" else "UseIPv4")
    }

    /**
     * Raw-JSON routing with the adult block prepended: adult rule FIRST,
     * then (unless speedtest) the port-53 hijack into the DNS module and
     * the DNS-module-to-proxy rule, then the config's own rules verbatim.
     */
    private fun adultForcedRouting(
        routing: JsonObject?,
        geositeAvailable: Boolean,
        dnsOutTag: String,
        dnsTag: String,
        dnsProxyTag: String?,
        dnsHijack: Boolean,
        laneRules: List<JsonObject> = emptyList(),
        hijackInboundTags: List<String> = emptyList(),
        synthesizeDomainStrategy: Boolean = true,
        trailingRules: List<JsonObject> = emptyList(),
    ): JsonObject {
        val existing = (routing?.get("rules") as? JsonArray).orEmpty()
        val alreadyHijacked = existing.any { element ->
            val rule = element as? JsonObject ?: return@any false
            (rule["outboundTag"] as? JsonPrimitive)?.content == dnsOutTag &&
                rule["port"]?.let { portCovers(it, 53) } == true
        }
        return buildJsonObject {
            routing?.forEach { (k, v) -> if (k != "rules") put(k, v) }
            // Serverless/MITM: routing stays upstream-verbatim apart
            // from the prepended adult/lane rules — no synthesized
            // domainStrategy (AsIs is Xray's default anyway).
            if (synthesizeDomainStrategy && routing?.get("domainStrategy") == null) {
                put("domainStrategy", "AsIs")
            }
            putJsonArray("rules") {
                add(adultBlockRule(AdultBlock.XRAY_BLOCK_TAG, geositeAvailable))
                // Per-app lanes right after the adult block, ahead of
                // the config's own rules: an assigned app always takes
                // its lane, even when the main config is raw JSON.
                laneRules.forEach { add(it) }
                if (dnsHijack && !alreadyHijacked) addJsonObject {
                    put("type", "field")
                    // Scope the hijack to app-facing inbounds so the
                    // DNS module's own upstream dial is never captured
                    // by it (recursion / dead DNS on Serverless).
                    if (hijackInboundTags.isNotEmpty()) {
                        putJsonArray("inboundTag") { hijackInboundTags.forEach { add(it) } }
                    }
                    put("port", "53")
                    put("outboundTag", dnsOutTag)
                }
                if (dnsHijack && dnsProxyTag != null) addJsonObject {
                    put("type", "field")
                    putJsonArray("inboundTag") { add(dnsTag) }
                    put("outboundTag", dnsProxyTag)
                }
                existing.forEach { add(it) }
                // After the config's own rules: a default-inbound
                // fallback only catches flows the raw routing
                // missed (which would otherwise fall to the first
                // outbound, usually plain direct).
                trailingRules.forEach { add(it) }
            }
        }
    }

    /**
     * Raw-JSON DNS with every server forced to Cloudflare DoH. Split entries
     * keep their domains/tag/skipFallback (so a domestic split still
     * routes direct), only the resolver address changes. `fakedns`
     * entries stay; adult host pins are dropped and the Cloudflare hostname
     * is pinned to its Cloudflare IPs.
     */
    private fun forceCloudflareDns(
        dns: JsonObject?,
        dnsTag: String,
        options: BuildOptions = BuildOptions(),
    ): JsonObject = buildJsonObject {
        dns?.forEach { (k, v) ->
            when (k) {
                // queryStrategy is forced below, never preserved: a raw
                // UseIP with IPv6 off hands browsers AAAA that dial
                // into the TUN v6 reject (v9 regression).
                "servers", "hosts", "tag", "queryStrategy" -> Unit
                else -> put(k, v)
            }
        }
        put(
            "queryStrategy",
            if (options.preferIpv6 && options.enableIpv6) "UseIP" else "UseIPv4",
        )
        val hosts = (dns?.get("hosts") as? JsonObject).orEmpty()
            .filterKeys { !AdultBlock.matches(it) && !it.equals(AdultBlock.CLOUDFLARE_DOH_HOST, ignoreCase = true) }
        putJsonObject("hosts") {
            hosts.forEach { (k, v) -> put(k, v) }
            putJsonArray(AdultBlock.CLOUDFLARE_DOH_HOST) {
                AdultBlock.CLOUDFLARE_DNS_IPS.forEach { add(it) }
            }
        }
        val servers = (dns?.get("servers") as? JsonArray).orEmpty()
        putJsonArray("servers") {
            if (servers.isEmpty()) add(AdultBlock.CLOUDFLARE_DOH)
            servers.forEach { entry ->
                when (entry) {
                    is JsonPrimitive -> add(
                        if (entry.content.equals("fakedns", ignoreCase = true)) entry
                        else JsonPrimitive(AdultBlock.CLOUDFLARE_DOH),
                    )
                    is JsonObject -> add(buildJsonObject {
                        entry.forEach { (k, v) ->
                            // port/clientIp belong to the old plain-DNS
                            // entry; on the Cloudflare DoH URL they are stale
                            // and can break the resolver dial.
                            if (k != "address" && k != "queryStrategy" && k != "port" && k != "clientIp") put(k, v)
                        }
                        val address = (entry["address"] as? JsonPrimitive)?.content
                        put(
                            "address",
                            if (address.equals("fakedns", ignoreCase = true)) "fakedns"
                            else AdultBlock.CLOUDFLARE_DOH,
                        )
                    })
                    else -> add(JsonPrimitive(AdultBlock.CLOUDFLARE_DOH))
                }
            }
        }
        put("tag", dnsTag)
    }

    /** Force sniffing on a raw local inbound so the adult rule can see
     *  the domain of IP-dialed connections. Existing routeOnly is kept;
     *  the default is routeOnly=true so dial behaviour does not change. */
    private fun forceSniffing(inbound: JsonObject, root: JsonObject): JsonObject {
        val protocol = (inbound["protocol"] as? JsonPrimitive)?.content?.lowercase()
        if (protocol !in LOCAL_INBOUND_PROTOCOLS) return inbound
        val existing = inbound["sniffing"] as? JsonObject
        val destOverride = ((existing?.get("destOverride") as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.content }.orEmpty() +
            listOf("http", "tls", "quic") +
            listOfNotNull("fakedns".takeIf { root["fakedns"] != null })).distinct()
        return buildJsonObject {
            inbound.forEach { (k, v) -> if (k != "sniffing") put(k, v) }
            putJsonObject("sniffing") {
                existing?.forEach { (k, v) ->
                    if (k != "enabled" && k != "destOverride") put(k, v)
                }
                put("enabled", true)
                putJsonArray("destOverride") { destOverride.forEach { add(it) } }
                // routeOnly is NOT synthesized: Xray's default (false)
                // is what PattNG configs rely on for finalmask/fromMitM
                // dial-by-domain behaviour.
            }
        }
    }

    /** JSON-aware CA file rewrite. Any certificateFile/keyFile whose
     *  basename is the previous CA name (bare, ./<name>, or a PattNG
     *  asset path) becomes the bare canonical mycert.crt/mycert.key
     *  the core resolves in filesDir/assets; a mycert.* value stays
     *  mycert.*, normalized to the same bare name — covers MITM v29
     *  tls-decrypt inbounds. Other fields are untouched. */
    private fun rewriteMitmCaFiles(element: JsonElement): JsonElement = when (element) {
        is JsonObject -> JsonObject(element.mapValues { (k, v) ->
            val text = (v as? JsonPrimitive)?.contentOrNull
            val base = text?.substringAfterLast('/')?.substringAfterLast('\\')
            when {
                k == "certificateFile" && (base == MitmDomainFronting.LEGACY_CERT_FILE ||
                    base == MitmDomainFronting.CERT_FILE) ->
                    JsonPrimitive(MitmDomainFronting.CERT_FILE)
                k == "keyFile" && (base == MitmDomainFronting.LEGACY_KEY_FILE ||
                    base == MitmDomainFronting.KEY_FILE) ->
                    JsonPrimitive(MitmDomainFronting.KEY_FILE)
                else -> rewriteMitmCaFiles(v)
            }
        })
        is JsonArray -> JsonArray(element.map(::rewriteMitmCaFiles))
        else -> element
    }

    /** v33: merge pure Serverless lane dns-module servers into a dns block. */
    private fun withLaneDnsModuleServers(dns: JsonObject, options: BuildOptions): JsonObject {
        val laneServers = options.appInbounds.filterNot { it.blocked }.mapNotNull { app ->
            options.customRuleOutbounds[app.outboundTag]?.let { raw ->
                serverlessLaneDnsModuleServer(raw, emittedTagFor(app.outboundTag))
            }
        }
        if (laneServers.isEmpty()) return dns
        val existing = (dns["servers"] as? JsonArray).orEmpty()
        val tags = laneServers.mapNotNull { (it["tag"] as? JsonPrimitive)?.content }.toSet()
        // v35 (A54 v34 rcode:2): assemble/forceCloudflareDns pin
        // cloudflare-dns.com -> 1.1.1.1/1.0.0.1 in dns.hosts. The
        // cloned h2c+one dns-module dial then targets that exact
        // well-known IP pair the filter kills (v31 EOF), instead
        // of the proven config where the hostname is unpinned and
        // tls-repack-dns redirects to its clean IP. Repin the
        // resolver host to the lane repack redirect IP so the
        // dial destination is the clean IP from the start.
        val repackIp = options.customRuleOutbounds.values
            .firstNotNullOfOrNull { CustomConfig.serverlessDnsRepack(it)?.ip }
        val hosts = (dns["hosts"] as? JsonObject).orEmpty()
        return JsonObject(buildMap<String, JsonElement> {
            putAll(dns)
            if (repackIp != null) put("hosts", JsonObject(buildMap<String, JsonElement> {
                putAll(hosts)
                put(AdultBlock.CLOUDFLARE_DOH_HOST, JsonArray(listOf(JsonPrimitive(repackIp))))
            }))
            put("servers", JsonArray(
                laneServers + existing.filter {
                    ((it as? JsonObject)?.get("tag") as? JsonPrimitive)?.content !in tags
                },
            ))
        })
    }

    fun normalizeRawJson(
        rawJson: String,
        socksPort: Int = LocalProxy.SOCKS_PORT,
        forSpeedtest: Boolean = false,

        geoAssetsAvailable: Boolean = true,

        options: BuildOptions = BuildOptions(),
    ): String {
        // MITM raw configs (patterniha/PattNG) reference mycert.crt/
        // mycert.key — our canonical asset pair, kept as-is. A config
        // saved while the previous names were canonical has its
        // certificateFile/keyFile basenames rewritten to mycert.*
        // (JSON-aware, see rewriteMitmCaFiles; no blunt text replace,
        // so remarks/other fields mentioning the old name survive).
        if (MitmDomainFronting.LEGACY_CERT_FILE in rawJson ||
            MitmDomainFronting.LEGACY_KEY_FILE in rawJson
        ) {
            dev.cluvex.zedsecure.core.LogBus.append(
                "I/MITM: stage=ca-files rewritten previous CA names -> mycert.* in raw config",
            )
        }
        val root = rewriteMitmCaFiles(
            ImportedListeners.xray(leanJson.parseToJsonElement(Jsonc.strip(rawJson)) as JsonObject),
        ) as JsonObject

        // ADULT BLOCK (absolute, no toggle): a raw config keeps its own
        // routing/outbounds, but never around the block. We prepend the
        // adult rule first and add our own blackhole outbound (a raw
        // outbound already tagged "block" might be a freedom in
        // disguise). Non-serverless raw also gets the port-53 hijack
        // into the DNS module, forced Cloudflare DoH and forced
        // sniffing on local inbounds. Serverless/MITM raw gets NONE
        // of those three: upstream clean ZedSecurePlus left its own
        // DNS/inbounds/routing untouched, and each transform can
        // break it (hijack pre-empts the config's own port-53 rule;
        // forced sniffing changes dial-by-domain for
        // finalmask/fromMitM paths; forced DoH died EOF on the A54).
        // Only (a) the adult rule first, (b) per-app lane
        // inbounds/rules and (c) mycert.* names are added there.
        val rawOutbounds = (root["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        fun tagOf(o: JsonObject) = (o["tag"] as? JsonPrimitive)?.content
        fun protocolOf(o: JsonObject) = (o["protocol"] as? JsonPrimitive)?.content?.lowercase()
        val existingDnsOutTag = rawOutbounds.firstOrNull { protocolOf(it) == "dns" }?.let(::tagOf)
        val dnsOutTag = existingDnsOutTag
            ?: if (rawOutbounds.any { tagOf(it) == TAG_DNS_OUT }) "zed-adult-dns-out" else TAG_DNS_OUT
        val dnsTag = ((root["dns"] as? JsonObject)?.get("tag") as? JsonPrimitive)?.content
            ?.takeIf { it.isNotBlank() } ?: TAG_DNS_MODULE
        // v14 (proven on the A54, v13 log): a Serverless config keeps
        // its OWN dns block and its OWN DNS routing exactly as
        // upstream. Forcing a resolver into it and prepending a
        // dns-module -> masked-freedom rule killed every DNS dial
        // (EOF on the forced DoH host, rcode 2) while the same
        // config connected in the original app: the config's own
        // resolver/repack chain is part of how Serverless works, not
        // a setting to override. The adult geosite rule still goes
        // first; lanes and the domain kill switch merge as before.
        // v20 upstream-verbatim pass: the port-53 hijack into its
        // dns-module and forced sniffing are also off for
        // Serverless/MITM (own routing/inbounds untouched apart
        // from adult-first + lanes + mycert names).
        // Non-serverless raw configs keep the forced-DoH forcing
        // below, unchanged.
        val ownDnsRule = ((root["routing"] as? JsonObject)?.get("rules") as? JsonArray)
            ?.any { element ->
                val rule = element as? JsonObject ?: return@any false
                when (val tags = rule["inboundTag"]) {
                    is JsonArray -> tags.any { (it as? JsonPrimitive)?.content == dnsTag }
                    is JsonPrimitive -> tags.content == dnsTag
                    else -> false
                }
            } == true
        val serverless = runCatching { CustomConfig.isMitmOrServerless(rawJson) }.getOrDefault(false)
        if (serverless && !forSpeedtest) {
            dev.cluvex.zedsecure.core.LogBus.append(
                "I/MITM: stage=dns own-dns-kept forced-doh=off dot853=off (serverless/MITM raw config)",
            )
        }
        // Serverless: never prepend a dns-module rule (own rule, or
        // the config's own rules deciding the module's egress, stay
        // exactly upstream). Other raw configs: as before.
        val dnsProxyTag = if (serverless) null else rawOutbounds.firstOrNull {
            tagOf(it) == "proxy" && protocolOf(it) !in DEAD_END_PROTOCOLS
        }?.let(::tagOf) ?: rawOutbounds.firstOrNull {
            protocolOf(it) !in DEAD_END_PROTOCOLS && tagOf(it) != AdultBlock.XRAY_BLOCK_TAG
        }?.let(::tagOf)
        val adultGeosite = geoAssetsAvailable && options.geoCodes?.hasSite("category-porn") == true
        val baseRouting = (root["routing"] as? JsonObject)?.let {
            if (geoAssetsAvailable) it else stripGeoFromRouting(it)
        }
        // Per-app lanes on a raw-JSON main (Serverless): inject lane
        // inbounds + their outbounds + inboundTag rules into the raw
        // config, preserving its own routing/DNS. Previously the
        // planner refused to start at all in this combination.
        val laneInbounds = if (forSpeedtest) emptyList() else options.appInbounds
        // Raw MITM lane on a raw main: clone its decrypt
        // inbounds/routing at unique ports/tags (the main's own
        // 11666/11777 stay untouched for main traffic).
        val mitmExtrasByAppTag: Map<String, MitmLaneExtras> =
            laneInbounds.filterNot { it.blocked }.mapNotNull { app ->
                val raw = options.customRuleOutbounds[app.outboundTag]
                    ?: return@mapNotNull null
                mitmLaneExtras(
                    raw, emittedTagFor(app.outboundTag), app.tag, app.port,
                )?.let { app.tag to it }
            }.toMap()
        val laneOutboundLists: Map<String, List<JsonObject>> = laneInbounds.associate { app ->
            val tag = emittedTagFor(app.outboundTag)
            val built: List<JsonObject> = when {
                // Degraded lane on a raw main: blackhole outbound
                // under the lane tag, so its rule blocks instead
                // of throwing (whole plan) or riding the main.
                app.blocked -> listOf(buildJsonObject {
                    put("tag", tag); put("protocol", "blackhole")
                })
                options.laneSocksOutbounds[app.outboundTag] != null ->
                    listOf(laneSocksOutbound(tag, options.laneSocksOutbounds.getValue(app.outboundTag)))
                options.ruleOutbounds[app.outboundTag] != null ->
                    listOf(serverOutbound(options.ruleOutbounds.getValue(app.outboundTag), options, tag))
                mitmExtrasByAppTag[app.tag] != null ->
                    mitmExtrasByAppTag.getValue(app.tag).outbounds
                options.customRuleOutbounds[app.outboundTag] != null ->
                    liftLaneOutbounds(options.customRuleOutbounds.getValue(app.outboundTag), tag).orEmpty()
                else -> emptyList()
            }
            if (built.isEmpty()) {
                throw IllegalStateException(
                    "per-app lane target ${app.outboundTag} could not be built",
                )
            }
            tag to built
        }
        // A Serverless/MITM LANE keeps its own DNS exactly like a
        // Serverless main (see assemble): no port-53 hijack into
        // this config's dns-module / forced Cloudflare DoH, which
        // died EOF 1.1.1.1:443 on that path. Other lanes on a
        // non-serverless raw main keep the hijack as before.
        fun laneIsServerless(app: AppInbound): Boolean =
            options.customRuleOutbounds[app.outboundTag]
                ?.let { CustomConfig.isMitmOrServerless(it) } == true
        val laneRules: List<JsonObject> = laneInbounds.flatMap { app ->
            // MITM lane raw rules first (own DNS + decrypt
            // routing), generic lane rule below is the fallback.
            val mitmRules = mitmExtrasByAppTag[app.tag]?.rules.orEmpty()
            // Serverless/MITM main OR lane: no lane port-53 rule
            // into the MAIN config's dns-module — a lane app's DNS
            // is an ordinary flow through its own lane outbound,
            // exactly like the per-app front treats it.
            // Non-serverless raw + non-serverless lane keeps the
            // hijack into its forced-Cloudflare module.
            // v29 isolation (A54: YouTube via a Serverless lane died
            // under a MITM/MHR main, everything else fine): a
            // Serverless lane — or any lane on a Serverless/MITM
            // main — never gets the port-53 rule into the MAIN
            // config's dns-out/dns-module. That hijack resolved the
            // lane app's names (youtubei/googlevideo) through the
            // main MITM resolver instead of the lane. No rule here:
            // the generic lane rule below claims port 53 like any
            // other port, so lane DNS rides the lane outbound —
            // exactly the assemble() path (v27). Non-serverless
            // main + non-serverless lane keeps the hijack unchanged.
            val dnsRule = if (app.blocked || laneIsServerless(app) || serverless) {
                emptyList()
            } else listOf(buildJsonObject {
                put("type", "field")
                putJsonArray("inboundTag") { add(app.tag) }
                put("port", "53")
                put("outboundTag", dnsOutTag)
            })
            // v32: pure Serverless lane DoH dial -> cloned
            // tls-repack-dns outbound (assemble parity), ahead of
            // the generic lane rule.
            val repackRule = if (app.blocked) null else serverlessLaneDnsModuleRule(
                emittedTagFor(app.outboundTag),
                options.customRuleOutbounds[app.outboundTag],
            )
            mitmRules + dnsRule + listOfNotNull(repackRule) + buildJsonObject {
                put("type", "field")
                putJsonArray("inboundTag") { add(app.tag) }
                put("outboundTag", emittedTagFor(app.outboundTag))
            }
        }
        val rawInboundTags = ((root["inbounds"] as? JsonArray).orEmpty())
            .mapNotNull { it as? JsonObject }
            .filter {
                (it["protocol"] as? JsonPrimitive)?.content?.lowercase() in LOCAL_INBOUND_PROTOCOLS
            }
            .mapNotNull { (it["tag"] as? JsonPrimitive)?.content }
            .ifEmpty { listOf(TAG_SOCKS_IN) }
        // Raw MITM/Serverless main + per-app lanes (A54: MITM main
        // + Telegram=MASQUE / Instagram=Serverless lanes, browser
        // on the default route dead; lanes removed = works). The
        // front's default route enters this config's first local
        // inbound (rewritten to socksPort below); pin its DNS and
        // default explicitly so nothing depends on rule shape:
        //  - DNS: if no raw rule already claims port 53 for the
        //    main inbound, add one to the config's own freedom
        //    outbound (its own DNS, never the dns-module/DoH
        //    hijack, which stays off for serverless mains).
        //  - Default: if the raw routing has no catch-all, flows
        //    it misses would fall to the FIRST outbound (plain
        //    direct in MITM configs) instead of the MITM/default
        //    outbound; append a main-inbound fallback to the
        //    config's TLS/default outbound after its own rules.
        val mainInboundTag = ((root["inbounds"] as? JsonArray).orEmpty())
            .mapNotNull { it as? JsonObject }
            .firstOrNull {
                (it["protocol"] as? JsonPrimitive)?.content?.lowercase() in LOCAL_INBOUND_PROTOCOLS
            }
            ?.let { (it["tag"] as? JsonPrimitive)?.content?.takeIf { t -> t.isNotBlank() } }
            ?: TAG_SOCKS_IN
        val rawRuleList = ((baseRouting?.get("rules") as? JsonArray).orEmpty())
            .mapNotNull { it as? JsonObject }
        fun ruleInboundTags(rule: JsonObject): List<String> = when (val v = rule["inboundTag"]) {
            is JsonArray -> v.mapNotNull { (it as? JsonPrimitive)?.content }
            is JsonPrimitive -> listOf(v.content)
            else -> emptyList()
        }
        val mainDnsGuard: List<JsonObject> =
            if (!serverless || forSpeedtest || laneInbounds.isEmpty()) emptyList()
            else {
                val claimed = rawRuleList.any { rule ->
                    rule["port"]?.let { portCovers(it, 53) } == true &&
                        ruleInboundTags(rule).let { it.isEmpty() || mainInboundTag in it }
                }
                val ownDnsTag = rawOutbounds.firstOrNull {
                    protocolOf(it) in DIRECT_PROTOCOLS && tagOf(it) != null
                }?.let(::tagOf)
                if (claimed || ownDnsTag == null) emptyList() else listOf(buildJsonObject {
                    put("type", "field")
                    putJsonArray("inboundTag") { add(mainInboundTag) }
                    put("port", "53")
                    put("outboundTag", ownDnsTag)
                })
            }
        val mainDefaultFallback: List<JsonObject> =
            if (!serverless || forSpeedtest || laneInbounds.isEmpty()) emptyList()
            else {
                val hasCatchAll = rawRuleList.any { rule ->
                    listOf("inboundTag", "port", "domain", "ip", "protocol", "network", "user")
                        .none { rule.containsKey(it) } &&
                        (rule["outboundTag"] as? JsonPrimitive)?.content != null
                }
                val defaultTag = if (hasCatchAll) null else
                    baseRouting?.let(::tlsRouteTag)?.takeIf { tag ->
                        rawOutbounds.any {
                            tagOf(it) == tag && protocolOf(it) !in DEAD_END_PROTOCOLS
                        }
                    } ?: rawOutbounds.firstOrNull {
                        protocolOf(it) in setOf("socks", "http") && tagOf(it) != null
                    }?.let(::tagOf)
                if (defaultTag == null) emptyList() else listOf(buildJsonObject {
                    put("type", "field")
                    putJsonArray("inboundTag") { add(mainInboundTag) }
                    put("outboundTag", defaultTag)
                })
            }
        if (serverless && !forSpeedtest && laneInbounds.isNotEmpty()) {
            dev.cluvex.zedsecure.core.LogBus.append(
                "I/RawMain: stage=front-default inbound=$mainInboundTag@$socksPort " +
                    "dns=own hijack=off dnsGuard=${mainDnsGuard.isNotEmpty()} " +
                    "defaultFallback=${mainDefaultFallback.isNotEmpty()} lanes=${laneInbounds.size}",
            )
        }
        val forcedRouting = adultForcedRouting(
            baseRouting, adultGeosite, dnsOutTag, dnsTag, dnsProxyTag,
            dnsHijack = !forSpeedtest && !serverless,
            laneRules = laneRules + mainDnsGuard,
            trailingRules = mainDefaultFallback,
            // Serverless lane inbounds are never in the port-53
            // hijack scope either (defense in depth: their lane
            // rule already wins, but no rule may point their DNS
            // at the dead DoH path).
            hijackInboundTags = rawInboundTags +
                laneInbounds.filterNot { laneIsServerless(it) || it.blocked }.map { it.tag },
            synthesizeDomainStrategy = !serverless,
        )
        if (!forSpeedtest) {
            // Sanitized start diagnostic: tags/protocols/counts only,
            // never hosts, UUIDs or SNIs — so a phone log proves where
            // a raw/Serverless start dies.
            dev.cluvex.zedsecure.core.LogBus.append(
                "I/RawMain: serverless=$serverless ownDnsRule=$ownDnsRule dnsTag=$dnsTag " +
                    "dnsProxyTag=$dnsProxyTag lanes=${laneInbounds.size} " +
                    "outbounds=" + rawOutbounds.joinToString(",") { "${tagOf(it)}:${protocolOf(it)}" } +
                    " rules=" + ((root["routing"] as? JsonObject)?.get("rules") as? JsonArray)?.size +
                    " geoReady=$geoAssetsAvailable adultGeosite=$adultGeosite",
            )
        }

        val patched = buildJsonObject {
            root.forEach { (k, v) ->
                when (k) {
                    "inbounds" -> putJsonArray("inbounds") {
                        if (forSpeedtest) return@putJsonArray

                        var rewroteSocks = false
                        (v as? JsonArray)?.forEach { ib ->
                            if (!rewroteSocks && ib is JsonObject &&
                                (ib["protocol"] as? JsonPrimitive)?.content?.lowercase() in LOCAL_INBOUND_PROTOCOLS
                            ) {
                                val rewritten = buildJsonObject {
                                    ib.forEach { (key, x) -> if (key != "port" && key != "listen") put(key, x) }
                                    put("listen", "127.0.0.1")
                                    put("port", socksPort)
                                }
                                add(if (serverless) rewritten else forceSniffing(rewritten, root))
                                rewroteSocks = true
                            } else {
                                add(
                                    if (ib is JsonObject && !serverless) forceSniffing(ib, root) else ib,
                                )
                            }
                        }
                        if (!rewroteSocks) add(socksInbound(socksPort))
                        laneInbounds.forEach { app ->
                            add(buildJsonObject {
                                put("tag", app.tag); put("port", app.port)
                                put("protocol", "socks"); put("listen", "127.0.0.1")
                                putJsonObject("settings") { put("auth", "noauth"); put("udp", true); put("userLevel", 8) }
                                put(
                                    "sniffing",
                                    sniffingBlock(
                                        options,
                                        routeOnlyOverride = true.takeIf {
                                            // v29: serverless lane too (assemble parity):
                                            // sniff for routing/adult only, keep IP dest.
                                            app.tag in mitmExtrasByAppTag || laneIsServerless(app)
                                        },
                                    ),
                                )
                            })
                        }
                        mitmExtrasByAppTag.values.forEach { extras ->
                            extras.inbounds.forEach { add(it) }
                        }
                        lanInbounds(options, taken = v).forEach { add(it) }
                    }

                    "outbounds" -> putJsonArray("outbounds") {
                        val outbounds = (v as? JsonArray).orEmpty()
                        val ordered = if (forSpeedtest) probeFirst(outbounds, root["routing"] as? JsonObject) else outbounds
                        ordered.forEach { ob ->
                            if (ob is JsonObject && tagOf(ob) == AdultBlock.XRAY_BLOCK_TAG) return@forEach
                            add(if (ob is JsonObject) sanitizeOutbound(ob, forSpeedtest) else ob)
                        }
                        laneOutboundLists.values.flatten().forEach { add(it) }
                        // Speedtest probes measure the config as-is
                        // (upstream dropped routing there): no adult
                        // blackhole either. Serverless gets no
                        // injected dns outbound — nothing hijacks
                        // port 53 into it any more.
                        if (!forSpeedtest) add(buildJsonObject {
                            put("tag", AdultBlock.XRAY_BLOCK_TAG)
                            put("protocol", "blackhole")
                        })
                        if (!forSpeedtest && !serverless && existingDnsOutTag == null) add(buildJsonObject {
                            put("tag", dnsOutTag)
                            put("protocol", "dns")
                        })
                    }

                    "routing" -> if (!forSpeedtest) put("routing", forcedRouting)
                    "dns" -> if (!forSpeedtest) {
                        // Serverless keeps its own dns (v14) — own
                        // resolver, no forced DoH — except adult
                        // dns.hosts pins, which would resolve an
                        // adult name around the routing block; those
                        // are stripped (a cloudflare-dns.com pin is
                        // its own bootstrap and stays). Other raw
                        // configs get normal Cloudflare DoH forced.
                        val baseDns = if (serverless) stripAdultHostPins(v) as? JsonObject
                        else forceCloudflareDns(v as? JsonObject, dnsTag, options)
                        if (baseDns != null) put("dns", withLaneDnsModuleServers(baseDns, options))
                        else put("dns", v)
                    }
                    "fakedns" -> if (!forSpeedtest) put(k, v)
                    "policy" -> if (!forSpeedtest) put("policy", withStatsPolicy(v as? JsonObject))
                    "stats" -> Unit
                    "api", "metrics" -> if (!forSpeedtest) put(k, v)

                    "log" -> put("log", if (laneInbounds.any { laneIsServerless(it) }) verboseLaneLog(v) else quietAccessLog(v))
                    else -> put(k, v)
                }
            }
            if (!forSpeedtest && root["inbounds"] == null) {
                putJsonArray("inbounds") {
                    add(socksInbound(socksPort))
                    laneInbounds.forEach { app ->
                        add(buildJsonObject {
                            put("tag", app.tag); put("port", app.port)
                            put("protocol", "socks"); put("listen", "127.0.0.1")
                            putJsonObject("settings") { put("auth", "noauth"); put("udp", true); put("userLevel", 8) }
                            put(
                                "sniffing",
                                sniffingBlock(
                                    options,
                                    routeOnlyOverride = true.takeIf {
                                        // v29: serverless lane too (assemble parity):
                                        // sniff for routing/adult only, keep IP dest.
                                        app.tag in mitmExtrasByAppTag || laneIsServerless(app)
                                    },
                                ),
                            )
                        })
                    }
                    mitmExtrasByAppTag.values.forEach { extras ->
                        extras.inbounds.forEach { add(it) }
                    }
                    lanInbounds(options).forEach { add(it) }
                }
            }
            if (forSpeedtest && root["inbounds"] == null) {
                putJsonArray("inbounds") {}
            }
            if (!forSpeedtest && root["routing"] == null) put("routing", forcedRouting)
            if (!forSpeedtest && !serverless && root["dns"] == null) {
                // No dns block: non-serverless raw gets the forced
                // Cloudflare resolver. Serverless/MITM gets no dns
                // block injected at all (upstream-verbatim; nothing
                // hijacks port 53 into a module any more).
                put("dns", withLaneDnsModuleServers(
                    forceCloudflareDns(null, dnsTag, options), options))
            }
            if (root["outbounds"] == null) putJsonArray("outbounds") {
                if (!forSpeedtest) add(buildJsonObject {
                    put("tag", AdultBlock.XRAY_BLOCK_TAG)
                    put("protocol", "blackhole")
                })
                if (!forSpeedtest && !serverless) add(buildJsonObject {
                    put("tag", dnsOutTag)
                    put("protocol", "dns")
                })
            }

            if (!forSpeedtest) {
                if (root["policy"] !is JsonObject) put("policy", statsPolicy())
                putJsonObject("stats") {}
            }
        }

        val encoded = if (forSpeedtest) leanJson.encodeToString(JsonObject.serializer(), patched)
        else prettyJson.encodeToString(JsonObject.serializer(), patched)
        // Domain/IP kill switch merged into raw routing too (the
        // hand-off when the main VPN starts). Not for speedtest
        // probes, which must measure the config as-is.
        return if (forSpeedtest) encoded
        else DomainKillSwitch.mergeIntoXray(encoded, options.killSwitchLists)
    }

    /** Drop dns.hosts pins for adult names only; everything else
     *  verbatim — including a cloudflare-dns.com pin, which on a
     *  Serverless/MITM config is the config's own resolver
     *  bootstrap, not our forced DoH (that forcing is off here). */
    private fun stripAdultHostPins(dns: JsonElement): JsonElement {
        val obj = dns as? JsonObject ?: return dns
        val hosts = obj["hosts"] as? JsonObject ?: return dns
        val kept = hosts.filterKeys { !AdultBlock.matches(it) }
        return if (kept.size == hosts.size) dns
        else JsonObject(obj + ("hosts" to JsonObject(kept)))
    }

    private fun withStatsPolicy(policy: JsonObject?): JsonObject {
        val base = statsPolicy()
        if (policy == null) return base
        return buildJsonObject {
            policy.forEach { (k, v) -> if (k != "levels" && k != "system") put(k, v) }
            putJsonObject("levels") {
                (policy["levels"] as? JsonObject)?.forEach { (k, v) -> put(k, v) }
                // Base levels last: a raw MITM policy must not
                // shrink the shared lane inbound (level 8)
                // handshake back to a few seconds.
                (base["levels"] as? JsonObject)?.forEach { (k, v) -> put(k, v) }
            }
            putJsonObject("system") {
                (policy["system"] as? JsonObject)?.forEach { (k, v) -> put(k, v) }
                put("statsOutboundUplink", true)
                put("statsOutboundDownlink", true)
            }
        }
    }

    private fun probeFirst(outbounds: List<JsonElement>, routing: JsonObject?): List<JsonElement> {
        fun protocolOf(o: JsonObject) = (o["protocol"] as? JsonPrimitive)?.content?.lowercase()
        val first = outbounds.firstOrNull() as? JsonObject ?: return outbounds
        if (protocolOf(first) !in NON_PROXY_PROTOCOLS) return outbounds
        val tag = routing?.let(::tlsRouteTag) ?: return outbounds
        val target = outbounds.firstOrNull { (it as? JsonObject)?.get("tag")?.let { t -> (t as? JsonPrimitive)?.content } == tag }
            as? JsonObject ?: return outbounds
        if (protocolOf(target) in DEAD_END_PROTOCOLS) return outbounds
        return listOf(target) + outbounds.filter { it !== target }
    }

    private fun tlsRouteTag(routing: JsonObject): String? {
        val rules = routing["rules"] as? JsonArray ?: return null
        for (element in rules) {
            val rule = element as? JsonObject ?: continue
            if (rule.keys.any { it in UNPROBEABLE_RULE_KEYS }) continue
            val network = rule["network"]
            if (network != null && "tcp" !in listValues(network)) continue
            val port = rule["port"]
            if (port != null && !portCovers(port, 443)) continue
            val protocol = rule["protocol"]
            if (protocol != null && "tls" !in listValues(protocol)) continue
            val ips = rule["ip"]
            if (ips != null && listValues(ips).none { it == "0.0.0.0/0" || it.startsWith("geoip:!") }) continue
            return (rule["outboundTag"] as? JsonPrimitive)?.content
        }
        return null
    }

    private fun listValues(value: JsonElement): List<String> = when (value) {
        is JsonArray -> value.mapNotNull { (it as? JsonPrimitive)?.content }
        is JsonPrimitive -> value.content.split(',')
        else -> emptyList()
    }.map { it.trim().lowercase() }.filter { it.isNotEmpty() }

    private fun portCovers(value: JsonElement, port: Int): Boolean = listValues(value).any { part ->
        val bounds = part.split('-').mapNotNull { it.trim().toIntOrNull() }
        when (bounds.size) {
            1 -> bounds[0] == port
            2 -> port in bounds[0]..bounds[1]
            else -> false
        }
    }

    fun referencesGeoData(rawJson: String): Boolean = runCatching {
        val root = leanJson.parseToJsonElement(Jsonc.strip(rawJson)) as JsonObject
        val rules = (root["routing"] as? JsonObject)?.get("rules") as? JsonArray ?: return false
        rules.any { rule ->
            val o = rule as? JsonObject ?: return@any false
            val domains = (o["domain"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.content }
            val ips = (o["ip"] as? JsonArray).orEmpty().mapNotNull { (it as? JsonPrimitive)?.content }
            domains.any { RuleValidation.isGeoDomain(it) } || ips.any { RuleValidation.isGeoIp(it) }
        }
    }.getOrDefault(false)

    private fun stripGeoFromRouting(routing: JsonObject): JsonObject = buildJsonObject {
        routing.forEach { (k, v) ->
            if (k != "rules" || v !is JsonArray) {
                put(k, v)
                return@forEach
            }
            putJsonArray("rules") {
                v.forEach inner@{ rule ->
                    val o = rule as? JsonObject ?: run { add(rule); return@inner }
                    val rawDomains = (o["domain"] as? JsonArray).orEmpty()
                        .mapNotNull { (it as? JsonPrimitive)?.content }
                    val rawIps = (o["ip"] as? JsonArray).orEmpty()
                        .mapNotNull { (it as? JsonPrimitive)?.content }
                    if (rawDomains.none { RuleValidation.isGeoDomain(it) } &&
                        rawIps.none { RuleValidation.isGeoIp(it) }
                    ) {
                        add(o)
                        return@inner
                    }
                    val domains = rawDomains.filterNot { RuleValidation.isGeoDomain(it) }
                    val ips = rawIps.filterNot { RuleValidation.isGeoIp(it) }
                    val stripped = rawDomains.filter { RuleValidation.isGeoDomain(it) } +
                        rawIps.filter { RuleValidation.isGeoIp(it) }
                    val wholeRule = (rawDomains.isNotEmpty() && domains.isEmpty()) ||
                        (rawIps.isNotEmpty() && ips.isEmpty())
                    warnGeoDropped(
                        "raw JSON rule ${if (wholeRule) "dropped" else "partially dropped"}: " +
                            "unusable geo ${stripped.joinToString(", ")} (geo files missing)",
                    )
                    if (wholeRule) return@inner
                    add(
                        buildJsonObject {
                            o.forEach { (key, value) ->
                                when (key) {
                                    "domain" -> if (domains.isNotEmpty()) {
                                        putJsonArray("domain") { domains.forEach { add(it) } }
                                    }
                                    "ip" -> if (ips.isNotEmpty()) {
                                        putJsonArray("ip") { ips.forEach { add(it) } }
                                    }
                                    else -> put(key, value)
                                }
                            }
                        },
                    )
                }
            }
        }
    }

    private fun sanitizeOutbound(ob: JsonObject, forSpeedtest: Boolean = false): JsonObject = buildJsonObject {
        val protocol = (ob["protocol"] as? JsonPrimitive)?.content?.lowercase()
        ob.forEach { (k, v) ->
            when {
                k == "mux" && forSpeedtest -> Unit
                k == "streamSettings" && v is JsonObject -> put("streamSettings", sanitizeStreamSettings(v))
                k == "settings" && v is JsonObject -> put("settings", sanitizeSettings(protocol, v))
                else -> put(k, v)
            }
        }
    }

    // xray 26.12.27 removed nested settings.vnext / settings.servers; flatten
    // legacy raw-JSON outbounds (first server + first user) into settings.
    private fun sanitizeSettings(protocol: String?, settings: JsonObject): JsonObject {
        val legacyKey = when (protocol) {
            "vless", "vmess" -> "vnext"
            "trojan", "shadowsocks", "socks", "http" -> "servers"
            else -> null
        }
        val legacy = legacyKey?.let { (settings[it] as? JsonArray)?.firstOrNull() as? JsonObject }
        if (legacy == null) {
            // Already flat: still validate SS cipher / drop trojan flow.
            if (protocol == "shadowsocks") {
                val method = (settings["method"] as? JsonPrimitive)?.content?.trim()?.lowercase()
                if (method != null && method in UNSUPPORTED_SS_CIPHERS) {
                    throw ConfigParseException(
                        "This config uses the Shadowsocks cipher \"$method\", which this core removed",
                        ConfigParseException.Reason.UnsupportedSsCipher,
                    )
                }
            }
            return if (protocol == "trojan" && settings.containsKey("flow")) {
                JsonObject(settings.filterKeys { it != "flow" })
            } else settings
        }
        return buildJsonObject {
            settings.forEach { (k, v) -> if (k != legacyKey) put(k, v) }
            legacy.forEach { (k, v) ->
                when {
                    k == "users" && v is JsonArray -> {
                        val user = v.firstOrNull() as? JsonObject
                        user?.forEach { (uk, uv) ->
                            when {
                                protocol == "socks" || protocol == "http" -> put(uk, uv)
                                uk == "alterId" -> Unit // removed from VMess outbound
                                else -> put(uk, uv)
                            }
                        }
                    }
                    protocol == "trojan" && k == "flow" -> Unit
                    protocol == "shadowsocks" && k == "method" -> {
                        val method = (v as? JsonPrimitive)?.content?.trim()?.lowercase()
                        if (method != null && method in UNSUPPORTED_SS_CIPHERS) {
                            throw ConfigParseException(
                                "This config uses the Shadowsocks cipher \"$method\", which this core removed",
                                ConfigParseException.Reason.UnsupportedSsCipher,
                            )
                        }
                        put(k, v)
                    }
                    else -> put(k, v)
                }
            }
        }
    }

    private fun sanitizeStreamSettings(ss: JsonObject): JsonObject = buildJsonObject {
        val network = (ss["network"] as? JsonPrimitive)?.content?.lowercase()

        if (network != null && network in REMOVED_NETWORKS) throw UnsupportedTransportException(network)
        ss.forEach { (k, v) ->
            if (k == "tlsSettings" && v is JsonObject) put("tlsSettings", sanitizeTlsSettings(v))
            else put(k, v)
        }
    }

    private fun sanitizeTlsSettings(tls: JsonObject): JsonObject = buildJsonObject {
        val insecure = (tls["allowInsecure"] as? JsonPrimitive)?.content == "true"
        val pinned = (tls["pinnedPeerCertSha256"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }
        val serverName = (tls["serverName"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }
        val hasVcn = (tls["verifyPeerCertByName"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() } != null
        tls.forEach { (k, v) ->
            // PattNG writes allowInsecure as a real tlsSettings flag; keep it
            // when true (the verifyPeerCertByName fallback below stays too,
            // for cores that ignore allowInsecure), drop a bare false.
            if (k == "allowInsecure" && !insecure) return@forEach
            put(k, v)
        }
        if (insecure && pinned == null && !hasVcn && serverName != null) {
            put("verifyPeerCertByName", serverName)
        }
    }

    private val UNSUPPORTED_SS_CIPHERS = setOf("none", "plain")

    private fun socksInbound(port: Int, options: BuildOptions = BuildOptions()) = buildJsonObject {
        put("tag", TAG_SOCKS_IN)
        put("port", port)
        put("protocol", "socks")

        put("listen", "127.0.0.1")
        putJsonObject("settings") {
            put("auth", "noauth")
            put("udp", true)
            put("userLevel", 8)
        }
        put("sniffing", sniffingBlock(options))
    }

    private fun sniffingBlock(
        options: BuildOptions,
        routeOnlyOverride: Boolean? = null,
    ): JsonObject = buildJsonObject {
        val fake = fakeDnsActive(options) || onionFakeDns(options)
        // Always on: without sniffing, a connection dialed by IP carries
        // no domain for the adult-block rule to match. options.sniffing
        // and carrier mode no longer switch it off.
        put("enabled", true)
        putJsonArray("destOverride") {
            add("http"); add("tls"); add("quic")
            if (fake) add("fakedns")
        }
        put("routeOnly", routeOnlyOverride ?: options.routeOnly)
    }

    private fun httpInbound(port: Int, options: BuildOptions = BuildOptions()) = buildJsonObject {
        put("tag", "http-in")
        put("port", port)
        put("protocol", "http")
        put("listen", "127.0.0.1")
        putJsonObject("settings") { put("userLevel", 8) }
    }

    private fun lanSocksInbound(lan: LanShare, options: BuildOptions) = buildJsonObject {
        put("tag", "socks-lan")
        put("port", lan.port)
        put("protocol", "socks")
        put("listen", "0.0.0.0")
        putJsonObject("settings") {
            if (lan.auth) {
                put("auth", "password")
                putJsonArray("accounts") {
                    addJsonObject {
                        put("user", lan.username)
                        put("pass", lan.password)
                    }
                }
            } else {
                put("auth", "noauth")
            }
            put("udp", lan.udp)
            put("userLevel", 8)
        }
        put("sniffing", sniffingBlock(options))
    }

    private fun lanHttpInbound(lan: LanShare) = buildJsonObject {
        put("tag", "http-lan")
        put("port", lan.port + 1)
        put("protocol", "http")
        put("listen", "0.0.0.0")
        putJsonObject("settings") {
            if (lan.auth) {
                putJsonArray("accounts") {
                    addJsonObject {
                        put("user", lan.username)
                        put("pass", lan.password)
                    }
                }
            }
            put("userLevel", 8)
        }
    }

    private fun dnsOutbound() = buildJsonObject {
        put("tag", TAG_DNS_OUT)
        put("protocol", "dns")
    }

    private fun directOutbound() = buildJsonObject {
        put("tag", "direct")
        put("protocol", "freedom")
        putJsonObject("streamSettings") {
            putJsonObject("sockopt") { put("domainStrategy", "UseIP") }
        }
    }

    private fun blockOutbound() = buildJsonObject {
        put("tag", "block")
        put("protocol", "blackhole")
    }

    /** The always-on adult block routing rule (see [AdultBlock]). */
    private fun adultBlockRule(outboundTag: String, geositeAvailable: Boolean) = buildJsonObject {
        put("type", "field")
        put("outboundTag", outboundTag)
        putJsonArray("domain") {
            AdultBlock.xrayDomains(geositeAvailable).forEach { add(it) }
        }
    }

private fun verboseLaneLog(value: JsonElement): JsonElement {
    val log = value as? JsonObject ?: buildJsonObject {}
    return JsonObject(log + ("loglevel" to JsonPrimitive("info")) + ("access" to JsonPrimitive("")))
}

private fun quietAccessLog(value: JsonElement): JsonElement {
    val log = value as? JsonObject ?: return value
    val level = (log.entries.firstOrNull { it.key.equals("loglevel", ignoreCase = true) }?.value as? JsonPrimitive)?.content
    if (level == "debug" || level == "info") return log
    return JsonObject(log + ("access" to JsonPrimitive("none")))
}

private fun statsPolicy(slowUpstream: Boolean = false) = buildJsonObject {
        putJsonObject("levels") {
            if (slowUpstream) putJsonObject("0") { put("handshake", ENGINE_HANDSHAKE_SEC) }
            putJsonObject("8") {
                put("connIdle", 300)
                put("downlinkOnly", 1)
                // 30s, not 4s: the shared per-app lane inbound
                // (userLevel 8) serves every paired app
                // concurrently; a MITM tls-decrypt + domain-front
                // dial (or a lazy lane engine still starting)
                // under multi-app load legitimately exceeds 4s,
                // and the old cap killed handshakes until the
                // lane "stopped responding".
                put("handshake", 30)
                put("uplinkOnly", 1)
                put("statsUserUplink", false)
                put("statsUserDownlink", false)
            }
        }
        putJsonObject("system") {
            put("statsOutboundUplink", true)
            put("statsOutboundDownlink", true)
        }
    }

    private fun serverOutbound(s: ServerConfig, options: BuildOptions, tag: String): JsonObject =
        if (s.runOnSingBox && SingBoxConvert.canRun(s)) {
            val carrier = SingBoxConvert.tagOf(s)
            singBoxOutbound(SingBoxConvert.fragment(s, carrier, options.pqTlsPreference), carrier, tag, entryDialer(options), options.singBox)
        } else {
            proxyOutbound(s, options, tag = tag)
        }

    // xray 26.12.27 removed outbound "mux"; VLESS/VMess multiplex lives in settings.
    private fun JsonObjectBuilder.putMultiplex(s: ServerConfig, options: BuildOptions, tag: String) {
        val xdrive = s.transport.network.equals("xdrive", ignoreCase = true)
        if (!xdrive && !(tag == "proxy" && options.muxEnabled && s.protocol.supportsMux)) return
        putJsonObject("multiplex") {
            put("maxInnerConns", if (xdrive) options.muxConcurrency.coerceAtLeast(1) else options.muxConcurrency)
            put("xudpMaxInnerConns", if (xdrive) options.muxXudpConcurrency.coerceAtLeast(1) else options.muxXudpConcurrency)
            put("xudpProxyUDP443", if (xdrive && options.muxXudpQuic == "skip") "reject" else options.muxXudpQuic)
        }
    }

    private fun proxyOutbound(
        s: ServerConfig,
        options: BuildOptions = BuildOptions(),
        tag: String = "proxy",

        dialerProxy: String? = entryDialer(options),
    ) = buildJsonObject {
        val address = dialAddress(s, options)
        put("tag", tag)
        put("protocol", s.protocol.id)
        s.targetStrategy?.trim()?.takeIf { it.isNotEmpty() && !it.equals("AsIs", ignoreCase = true) }
            ?.let { put("targetStrategy", it) }
        putJsonObject("settings") {
            when (s.protocol) {
                Protocol.VLESS -> {
                    put("address", address)
                    put("port", s.port)
                    put("id", s.userId)
                    put("encryption", s.encryption.ifBlank { "none" })
                    put("level", 8)
                    // Vision flow is TCP/raw-only (PattNG): a link
                    // carrying flow=xtls-rprx-vision with
                    // type=xhttp (panel default) never connects if
                    // the flow is emitted on the XHTTP outbound.
                    val flow = s.flow?.trim()?.lowercase()
                    val net = s.transport.network.trim().lowercase()
                    if (flow != null && flow in ALLOWED_VLESS_FLOWS &&
                        net in setOf("tcp", "raw", "")
                    ) put("flow", flow)
                    putMultiplex(s, options, tag)
                }
                Protocol.VMESS -> {
                    put("address", address)
                    put("port", s.port)
                    put("id", s.userId)
                    put("security", s.vmessSecurity.ifBlank { "auto" })
                    put("level", 8)
                    putMultiplex(s, options, tag)
                }
                Protocol.TROJAN -> {
                    put("address", address)
                    put("password", s.userId)
                    put("port", s.port)
                    put("level", 8)
                }
                Protocol.SHADOWSOCKS -> {
                    put("address", address)
                    put("method", s.shadowsocksMethod?.takeIf { it.isNotBlank() } ?: "aes-256-gcm")
                    put("password", s.userId)
                    put("port", s.port)
                    put("level", 8)
                }
                Protocol.SOCKS, Protocol.HTTP -> {
                    put("address", address)
                    put("port", s.port)
                    put("level", 8)
                    if (s.username.isNotBlank() || s.userId.isNotBlank()) {
                        put("user", s.username)
                        put("pass", s.userId)
                    }
                    if (s.protocol == Protocol.HTTP) masqueHeaders(s.transport.headers)?.let { put("headers", it) }
                }
                Protocol.WIREGUARD, Protocol.AMNEZIAWG -> {
                    put("secretKey", s.secretKey)
                    putJsonArray("address") {
                        val addresses = s.localAddresses.ifEmpty { listOf("172.16.0.2/32") }
                        addresses.forEach { add(it) }
                    }
                    val mtu = s.wireguardMtu ?: DEFAULT_WIREGUARD_MTU
                    put("mtu", if (insideTunnel(dialerProxy)) minOf(mtu, DEFAULT_WIREGUARD_MTU) else mtu)

                    s.reserved
                        ?.takeIf { it.isNotBlank() }
                        ?.let { SingBoxConvert.reservedOf(it) }
                        ?.takeIf { it.any { b -> b != 0 } }
                        ?.let { bytes -> putJsonArray("reserved") { bytes.forEach { add(it) } } }
                    putJsonArray("peers") {
                        addJsonObject {
                            put("publicKey", s.peerPublicKey)
                            s.preSharedKey?.takeIf { it.isNotBlank() }?.let { put("preSharedKey", it) }

                            val endpointHost =
                                if (address.contains(":") && !address.startsWith("[")) "[$address]" else address
                            put("endpoint", "$endpointHost:${s.port}")

                            s.wireguardKeepalive?.let { put("keepAlive", it) }
                            putJsonArray("allowedIPs") {
                                s.allowedIps.ifEmpty { listOf("0.0.0.0/0", "::/0") }.forEach { add(it) }
                            }
                        }
                    }

                    val wgDns = s.dnsServers.mapNotNull(::dnsServerAddress).filter { !it.contains("://") }
                    if (wgDns.isNotEmpty()) putJsonArray("remoteDNS") { wgDns.forEach { add(it) } }

                    val awgEntries = s.awg.entries
                    if (awgEntries.isNotEmpty()) {
                        putJsonObject("awg") {
                            awgEntries.forEach { (k, v) -> put(AwgConfig.CONF_NAME[k] ?: k, v) }
                        }
                    }
                }

                Protocol.HYSTERIA -> {
                    put("address", address)
                    put("port", s.port)
                    put("version", 2)
                }

                Protocol.MASQUE -> {
                    put("address", address)
                    put("port", s.port)
                    val dns = s.dnsServers.mapNotNull(::dnsServerAddress).filter { !it.contains("://") }
                    if (dns.isNotEmpty()) putJsonArray("remoteDNS") { dns.forEach { add(it) } }
                }
            }
        }

        if (s.protocol.supportsTransport || s.protocol == Protocol.SOCKS || s.protocol == Protocol.HTTP) {
            put("streamSettings", streamSettings(s, options, dialerProxy))

        } else if (s.protocol == Protocol.HYSTERIA) {
            put("streamSettings", applyFinalMask(hysteriaStreamSettings(s, options, dialerProxy), s.transport.finalMask))
        } else if (s.protocol == Protocol.MASQUE) {
            put("streamSettings", applyFinalMask(masqueStreamSettings(s, options, dialerProxy), s.transport.finalMask))
        } else if (s.protocol.isWireguardFamily) {
            val stream = applyFinalMask(buildJsonObject { putSockopt(s, options, dialerProxy) }, s.transport.finalMask)
            if (stream.isNotEmpty()) put("streamSettings", stream)
        }
    }

    private fun hysteriaStreamSettings(
        s: ServerConfig,
        options: BuildOptions = BuildOptions(),
        dialerProxy: String? = null,
    ) = buildJsonObject {
        put("network", "hysteria")
        put("security", "tls")
        val alpn = s.tls.alpn?.split(",")?.map(String::trim)?.filter(String::isNotEmpty)?.takeIf { it.isNotEmpty() }
        put("tlsSettings", tlsSettingsOf(s, s.tls.sni?.takeIf { it.isNotBlank() }, options, alpnOverride = alpn ?: listOf("h3"), fingerprint = false))
        putJsonObject("hysteriaSettings") {
            put("version", 2)
            val auth = s.secretKey.ifBlank { s.userId }
            if (auth.isNotBlank()) put("auth", auth)
        }
        val obfs = s.obfsPassword?.takeIf { it.isNotBlank() }
        val hop = s.portHopping?.takeIf { it.isNotBlank() }
        val up = s.bandwidthUp?.takeIf { it.isNotBlank() }
        val down = s.bandwidthDown?.takeIf { it.isNotBlank() }
        if (obfs != null || hop != null || up != null || down != null) {
            putJsonObject("finalmask") {
                if (obfs != null || hop != null) putJsonArray("udp") {
                    if (obfs != null) addJsonObject {
                        put("type", "salamander")
                        putJsonObject("settings") {
                            put("password", obfs)
                            if (s.isGeckoObfs) {
                                put("packetSize", "${s.minPacketSize ?: 512}-${s.maxPacketSize ?: 1200}")
                            }
                        }
                    }
                    if (hop != null) addJsonObject {
                        put("type", "udphop")
                        putJsonObject("settings") {
                            put("mode", "intervalLocal,intervalRemote")
                            put("interval", hopIntervalOf(s.hopInterval))
                            put("remotePorts", hop.replace(':', '-').replace(" ", ""))
                        }
                    }
                }
                if (up != null || down != null) putJsonObject("quicParams") {
                    put("congestion", "brutal")

                    up?.let { put("brutalUp", if (it.all(Char::isDigit)) "${it}mbps" else it) }
                    down?.let { put("brutalDown", if (it.all(Char::isDigit)) "${it}mbps" else it) }
                }
            }
        }

        putSockopt(s, options, dialerProxy)
    }

    fun hopIntervalOf(raw: String?): String {
        val text = raw?.trim()?.removeSuffix("s")?.takeIf { it.isNotEmpty() } ?: return "30"
        text.toIntOrNull()?.let { return if (it < 5) "30" else it.toString() }
        val parts = text.split('-').map { it.trim().toIntOrNull() }
        if (parts.size == 2 && parts[0] != null && parts[1] != null) {
            val from = maxOf(5, parts[0]!!)
            return "$from-${maxOf(from, parts[1]!!)}"
        }
        return "30"
    }

    private fun masqueStreamSettings(
        s: ServerConfig,
        options: BuildOptions,
        dialerProxy: String?,
    ) = buildJsonObject {
        put("network", "masque")
        put("security", "tls")
        val alpn = s.tls.alpn?.split(",")?.map(String::trim)?.filter(String::isNotEmpty)
            ?.firstOrNull { it == "h3" || it == "h2" } ?: "h3"
        val sni = s.tls.sni?.takeIf { it.isNotBlank() }
            ?: s.transport.host?.takeIf { it.isNotBlank() }
        put("tlsSettings", tlsSettingsOf(s, sni, options, alpnOverride = listOf(alpn), fingerprint = alpn == "h2"))
        putJsonObject("masqueSettings") {
            (runCatching { Json.parseToJsonElement(s.transport.xhttpExtra.orEmpty()) }.getOrNull() as? JsonObject)
                ?.forEach { (k, v) -> if (k !in MASQUE_TYPED_KEYS) put(k, v) }
            s.transport.host?.takeIf { it.isNotBlank() }?.let { put("host", it) }
            s.transport.path?.takeIf { it.isNotBlank() }?.let { put("path", it) }
            masqueHeaders(s.transport.headers)?.let { put("headers", it) }
            if (s.username.isNotBlank()) put("user", s.username)
            if (s.userId.isNotBlank()) put("pass", s.userId)
        }
        putSockopt(s, options, dialerProxy)
    }

    fun masqueHeaders(raw: String?): JsonObject? {
        val text = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        (runCatching { Json.parseToJsonElement(text) }.getOrNull() as? JsonObject)?.let { obj ->
            return JsonObject(obj.filterValues { it is JsonPrimitive })
        }
        val pairs = text.split('\n', ';').mapNotNull { line ->
            val name = line.substringBefore(':', "").trim()
            val value = line.substringAfter(':', "").trim()
            if (name.isEmpty() || name.equals("host", ignoreCase = true)) null else name to value
        }
        if (pairs.isEmpty()) return null
        return buildJsonObject { pairs.forEach { (k, v) -> put(k, v) } }
    }

    private fun tlsSettingsOf(
        s: ServerConfig,
        serverName: String?,
        options: BuildOptions,
        alpnOverride: List<String>? = null,
        fingerprint: Boolean = true,
    ) = buildJsonObject {
        if (serverName != null) put("serverName", serverName)
        if (fingerprint) {
            s.tls.fingerprint?.lowercase()?.takeIf { fp -> fp == "unsafe" || isPresetFingerprint(fp) || fp.startsWith("hello") }
                ?.let { put("fingerprint", it) }
        }
        val pinned = s.pinnedCertSha256?.takeIf { it.isNotBlank() }
        if (pinned != null) put("pinnedPeerCertSha256", pinned)
        val vcn = s.tls.verifyPeerCertByName?.takeIf { it.isNotBlank() }
        if (vcn != null) put("verifyPeerCertByName", vcn)
        else if (pinned == null && s.tls.allowInsecure && serverName != null) put("verifyPeerCertByName", serverName)
        s.tls.cipherSuites?.takeIf { it.isNotBlank() }?.let { put("cipherSuites", it) }
        putTlsExtras(s, pinned, options)
        val alpn = alpnOverride ?: s.tls.alpn?.split(",")?.map(String::trim)?.filter(String::isNotEmpty)
        if (!alpn.isNullOrEmpty()) putJsonArray("alpn") { alpn.forEach { add(it) } }
        s.tls.echConfigList?.takeIf { it.isNotBlank() }?.let { put("echConfigList", it) }
        if (options.useSystemCa) put("useSystemCA", true)
    }

    /**
     * PattNG tlsSettings extras, exact shapes: curvePreferences is a JSON
     * list of names (link cp is comma-joined), enableSessionResumption only
     * when on, allowInsecure=true only when set and unpinned (PattNG:
     * insecure && pinnedCA256 empty; the verifyPeerCertByName translation
     * the callers already emitted stays as a fallback for cores ignoring
     * allowInsecure), and echSockopt.dialerProxy for a valid echOutbound.
     */
    private fun JsonObjectBuilder.putTlsExtras(
        s: ServerConfig,
        pinned: String?,
        options: BuildOptions = BuildOptions(),
    ) {
        // allowInsecure only when the profile itself set it and no
        // pin overrides: PQ/lane paths never add an insecure fallback.
        if (s.tls.allowInsecure && pinned == null) put("allowInsecure", true)
        PqTls.curvePreferences(s.tls.curvePreferences, options.pqTlsPreference)
            ?.let { curves -> putJsonArray("curvePreferences") { curves.forEach { add(it) } } }
        if (s.tls.enableSessionResumption) put("enableSessionResumption", true)
        echDialerTag(s)?.let { tag ->
            putJsonObject("echSockopt") { put("dialerProxy", tag) }
        }
    }

    /**
     * The tag a profile's ECH outbound gets in the built config, or null
     * when it has none. PattNG validation, fail-closed: a set echOutbound
     * must be a JSON object next to an echConfigList, with a tag that is
     * non-blank, not direct/block and not starting with proxy — otherwise
     * the ECH query would silently go direct, so building throws instead.
     * The emitted tag carries a hash of the raw outbound so two different
     * ECH outbounds written under one tag (chain/groups) cannot collide;
     * identical ones share it. PattNG renames the later one instead.
     */
    private fun echDialerTag(s: ServerConfig): String? {
        val raw = s.tls.echOutbound?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        val outbound = runCatching { leanJson.parseToJsonElement(raw) as? JsonObject }.getOrNull()
            ?: throw IllegalArgumentException("echOutbound is not a JSON object")
        if (s.tls.echConfigList.isNullOrBlank()) {
            throw IllegalArgumentException("echOutbound needs an echConfigList (ech)")
        }
        val tag = (outbound["tag"] as? JsonPrimitive)?.takeIf { it.isString }?.content
        if (tag.isNullOrBlank() || tag == "direct" || tag == "block" || tag.startsWith("proxy")) {
            throw IllegalArgumentException("echOutbound tag must be non-blank, not direct/block, not proxy*")
        }
        return tag + "-" + (raw.hashCode().toUInt().toString(16))
    }

    /** Raw ECH outbounds referenced by [built], retagged to [echDialerTag]. */
    private fun echOutboundsOf(built: List<JsonElement>, sources: List<ServerConfig>): List<JsonObject> {
        val referenced = built.mapNotNull { element ->
            val tls = ((element as? JsonObject)?.get("streamSettings") as? JsonObject)
                ?.get("tlsSettings") as? JsonObject
            ((tls?.get("echSockopt") as? JsonObject)?.get("dialerProxy") as? JsonPrimitive)?.content
        }.toSet()
        if (referenced.isEmpty()) return emptyList()
        val byTag = LinkedHashMap<String, JsonObject>()
        for (s in sources) {
            val tag = runCatching { echDialerTag(s) }.getOrNull() ?: continue
            if (tag !in referenced || tag in byTag) continue
            val raw = s.tls.echOutbound!!.trim()
            val outbound = leanJson.parseToJsonElement(raw) as JsonObject
            byTag[tag] = JsonObject(outbound + ("tag" to JsonPrimitive(tag)))
        }
        return byTag.values.toList()
    }

    private fun streamSettings(
        s: ServerConfig,
        options: BuildOptions = BuildOptions(),
        dialerProxy: String? = entryDialer(options),
    ): JsonObject = applyFinalMask(streamSettingsBase(s, options, dialerProxy), s.transport.finalMask)

    private fun applyFinalMask(stream: JsonObject, raw: String?): JsonObject {
        val user = finalMaskOf(raw) ?: return stream
        val merged = mergeFinalMask(stream["finalmask"] as? JsonObject, user)
        return buildJsonObject {
            stream.forEach { (k, v) -> if (k != "finalmask") put(k, v) }
            put("finalmask", merged)
        }
    }

    fun finalMaskOf(raw: String?): JsonObject? {
        val text = raw?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return runCatching { Json.parseToJsonElement(Jsonc.strip(text)) as? JsonObject }.getOrNull()
    }

    private val DIAL_MASKS = setOf("udphop", "xicmp")

    private fun maskType(mask: JsonElement): String? =
        ((mask as? JsonObject)?.get("type") as? JsonPrimitive)?.content?.lowercase()

    fun mergeFinalMask(base: JsonObject?, user: JsonObject): JsonObject {
        fun masks(value: JsonElement?): List<JsonElement> = (value as? JsonArray)?.toList().orEmpty()
        fun dialLast(list: List<JsonElement>): List<JsonElement> =
            list.filterNot { maskType(it) in DIAL_MASKS } + list.filter { maskType(it) in DIAL_MASKS }
        val userUdp = masks(user["udp"])
        val userTypes = userUdp.mapNotNull { maskType(it) }.toSet()
        val baseUdp = masks(base?.get("udp")).filterNot { mask ->
            val type = maskType(mask)
            type in userTypes && type == "salamander" || type in DIAL_MASKS && userTypes.any { it in DIAL_MASKS }
        }
        val tcp = masks(base?.get("tcp")) + masks(user["tcp"])
        val udp = dialLast(baseUdp + userUdp)
        val baseQuic = base?.get("quicParams") as? JsonObject
        val userQuic = user["quicParams"] as? JsonObject
        return buildJsonObject {
            base?.forEach { (k, v) -> if (k !in setOf("tcp", "udp", "quicParams")) put(k, v) }
            user.forEach { (k, v) -> if (k !in setOf("tcp", "udp", "quicParams")) put(k, v) }
            if (tcp.isNotEmpty()) put("tcp", JsonArray(tcp))
            if (udp.isNotEmpty()) put("udp", JsonArray(udp))
            if (baseQuic != null || userQuic != null) put("quicParams", JsonObject(baseQuic.orEmpty() + userQuic.orEmpty()))
        }
    }

    private fun streamSettingsBase(
        s: ServerConfig,
        options: BuildOptions = BuildOptions(),
        dialerProxy: String? = entryDialer(options),
    ) = buildJsonObject {
        val t = s.transport
        val net = t.network.lowercase()
        val hostHeader = t.host?.takeIf { it.isNotBlank() }
        val path = t.path?.takeIf { it.isNotBlank() } ?: "/"

        // PattNG: h2 and http both build as network "h2" + httpSettings.
        put("network", if (net == "http") "h2" else net)

        when (net) {
            "tcp", "raw" -> putJsonObject(if (net == "raw") "rawSettings" else "tcpSettings") {
                putJsonObject("header") {
                    if (t.headerType == "http") {
                        put("type", "http")
                        putJsonObject("request") {
                            putJsonArray("path") { path.split(",").forEach { add(it) } }
                            putJsonObject("headers") {
                                putJsonArray("Host") {
                                    (hostHeader ?: "").split(",").forEach { add(it) }
                                }
                            }
                        }
                    } else {
                        put("type", "none")
                    }
                }
            }

            "kcp", "mkcp" -> putJsonObject("kcpSettings") {
                put("mtu", t.kcpMtu ?: 1350)
                put("tti", t.kcpTti ?: 50)
                put("uplinkCapacity", 12)
                put("downlinkCapacity", 100)
            }
            "ws", "websocket" -> putJsonObject("wsSettings") {
                put("path", path)
                if (hostHeader != null) put("host", hostHeader)
            }
            "httpupgrade" -> putJsonObject("httpupgradeSettings") {
                put("path", path)
                if (hostHeader != null) put("host", hostHeader)
            }
            "xhttp", "splithttp" -> putJsonObject("xhttpSettings") {
                put("path", if (path.startsWith("/")) path else "/$path")
                // Host header: explicit host, else the SNI (links
                // often carry only sni=; omitting host made Xray
                // present the dial address, which a Reality dest /
                // CDN front rejects). PattNG presents host||sni.
                val xhttpHost = hostHeader?.split(",")?.firstOrNull()?.trim()
                    ?.takeIf { it.isNotEmpty() }
                    ?: s.tls.sni?.takeIf { it.isNotBlank() }
                if (xhttpHost != null) put("host", xhttpHost)
                put(
                    "mode",
                    t.mode?.trim()?.lowercase()
                        ?.takeIf { it in setOf("auto", "packet-up", "stream-up", "stream-one") }
                        ?: "auto",
                )

                t.xhttpExtra?.takeIf { it.isNotBlank() }?.let { raw ->
                    (runCatching { Json.parseToJsonElement(raw) }.getOrNull() as? JsonObject)
                        ?.let { put("extra", it) }
                }
            }
            "h2", "http" -> putJsonObject("httpSettings") {
                putJsonArray("host") {
                    hostHeader?.split(",")?.map(String::trim)?.filter { it.isNotEmpty() }
                        ?.forEach { add(it) }
                }
                put("path", path)
            }
            "grpc" -> putJsonObject("grpcSettings") {
                put("serviceName", t.serviceName.orEmpty())
                put("multiMode", t.mode == "multi")
                (t.authority ?: hostHeader)?.let { put("authority", it) }
            }
            "xdrive" -> put(
                "xdriveSettings",
                runCatching { Json.parseToJsonElement(t.xdriveSettings.orEmpty()) }.getOrNull() as? JsonObject
                    ?: buildJsonObject {},
            )
        }

        if (net == "kcp" || net == "mkcp") {
            val header = t.headerType?.takeIf { it.isNotBlank() && it != "none" }
            val seed = t.seed?.takeIf { it.isNotBlank() }
            putJsonObject("finalmask") {
                putJsonArray("udp") {
                    addJsonObject {
                        put("type", "mkcp-legacy")
                        if (seed != null) putJsonObject("settings") { put("value", seed) }
                    }
                    if (header != null) addJsonObject {
                        put("type", "mkcp-legacy")
                        putJsonObject("settings") {
                            put("header", if (header == "wechat-video") "wechat" else header)
                            if (header == "dns" && hostHeader != null) put("value", hostHeader)
                        }
                    }
                }
            }
        }

        val sec = s.tls.security.lowercase()
        if (sec == "tls" || sec == "reality") {
            put("security", sec)
            val serverName = s.tls.sni?.trim()?.takeIf { it.isNotBlank() }
                ?: hostHeader?.split(",")?.firstOrNull()?.trim()?.takeIf { it.isNotBlank() }
                // Reality needs a serverName (dest SNI): fall back
                // to a domain dial address when the link has
                // neither sni nor host.
                ?: s.address.trim().takeIf { it.isNotBlank() && !isIpLiteral(it) }

            val fingerprint = s.tls.fingerprint?.trim()?.lowercase()?.takeIf { fp ->
                if (sec == "reality") {
                    fp != "unsafe" && fp != "hellogolang" && (isPresetFingerprint(fp) || fp.startsWith("hello"))
                } else {
                    fp == "unsafe" || isPresetFingerprint(fp) || fp.startsWith("hello")
                }
            } ?: if (sec == "reality") {
                // Reality is uTLS-only: no/invalid fp in the link
                // must still emit a fingerprint (PattNG/manual
                // default chrome), or the handshake never starts.
                "chrome"
            } else null
            val pinned = s.pinnedCertSha256?.takeIf { it.isNotBlank() }

            val settings = buildJsonObject {
                if (serverName != null) put("serverName", serverName)
                if (fingerprint != null) put("fingerprint", fingerprint)
                if (sec == "tls") {
                    if (pinned != null) put("pinnedPeerCertSha256", pinned)

                    val vcn = s.tls.verifyPeerCertByName?.takeIf { it.isNotBlank() }
                    if (vcn != null) put("verifyPeerCertByName", vcn)
                    else if (pinned == null && s.tls.allowInsecure && serverName != null) {
                        put("verifyPeerCertByName", serverName)
                    }

                    s.tls.cipherSuites?.takeIf { it.isNotBlank() }?.let { put("cipherSuites", it) }
                    putTlsExtras(s, pinned, options)
                    s.tls.alpn?.takeIf { it.isNotBlank() }?.let { alpn ->
                        putJsonArray("alpn") {
                            alpn.split(",").map(String::trim).filter(String::isNotEmpty)
                                .forEach { add(it) }
                        }
                    }

                    s.tls.echConfigList?.takeIf { it.isNotBlank() }?.let { put("echConfigList", it) }
                    if (options.useSystemCa) put("useSystemCA", true)
                } else {
                    s.tls.publicKey?.trim()?.takeIf { it.isNotBlank() }?.let { put("publicKey", it) }
                    s.tls.shortId?.trim()?.takeIf { it.isNotBlank() }?.let { put("shortId", it) }
                    put(
                        "spiderX",
                        s.tls.spiderX?.trim()?.takeIf { it.isNotBlank() } ?: "/",
                    )

                    s.tls.mldsa65Verify?.takeIf { it.isNotBlank() }?.let { put("mldsa65Verify", it) }
                    // PQ opt-in only; off = realitySettings unchanged.
                    if (options.pqTlsPreference) {
                        PqTls.curvePreferences(s.tls.curvePreferences, true)
                            ?.let { curves ->
                                putJsonArray("curvePreferences") { curves.forEach { add(it) } }
                            }
                    }
                }
            }
            put(if (sec == "reality") "realitySettings" else "tlsSettings", settings)
        }

        putSockopt(s, options, dialerProxy)
    }

    /**
     * Repoint a whole inner config at the carrier SOCKS on [carrierPort]
     * (Aether/cross-chain outer). Every proxy outbound that would
     * otherwise dial direct is patched, not just the first entry:
     * rule/group outbounds and auto-select members are independent
     * roots and leaked direct when only the entry was patched.
     * Chain hops (dialerProxy/proxySettings to another proxy outbound)
     * are left alone — their root is patched and steers them.
     * direct/block/dns (freedom/blackhole/dns/loopback) and the
     * autoselect group itself are left alone; its members are patched.
     * Fail closed: a config with no patchable proxy outbound, an
     * unconvertible WireGuard/sing-box root (see [carrierEntry]), a
     * protocol-less outbound or a dialer cycle throws instead of
     * running direct outside the carrier.
     */
    fun withCarrierProxy(configJson: String, carrierPort: Int): String {
        val root = leanJson.parseToJsonElement(Jsonc.strip(configJson)) as JsonObject

        val outbounds = root["outbounds"] as? JsonArray
            ?: throw IllegalArgumentException("config has no outbounds; cannot attach a carrier")
        if (outbounds.isEmpty()) {
            throw IllegalArgumentException("config has an empty outbounds list; cannot attach a carrier")
        }
        val objects = outbounds.map { element ->
            element as? JsonObject
                ?: throw IllegalArgumentException(
                    "config has a non-object outbound; cannot attach a carrier safely",
                )
        }
        fun tagOf(o: JsonObject): String? = o["tag"]?.jsonPrimitiveOrNull()?.content
        fun protocolOf(o: JsonObject): String? =
            (o["protocol"] as? JsonPrimitive)?.content?.lowercase()
        fun dialerTagOf(o: JsonObject): String? =
            (o["streamSettings"] as? JsonObject)?.let { it["sockopt"] as? JsonObject }
                ?.get("dialerProxy")?.jsonPrimitiveOrNull()?.content
        fun proxyTagOf(o: JsonObject): String? =
            (o["proxySettings"] as? JsonObject)?.get("tag")?.jsonPrimitiveOrNull()?.content
        val byTag = objects.mapNotNull { o -> tagOf(o)?.let { it to o } }.toMap()

        // True when [tag] names an existing outbound that itself dials
        // through a proxy (so following it reaches a patched root).
        fun steersToProxy(tag: String): Boolean {
            val target = byTag[tag] ?: return false
            val protocol = protocolOf(target) ?: return false
            return protocol !in NON_PROXY_PROTOCOLS
        }

        fun needsCarrier(o: JsonObject): Boolean {
            val tag = tagOf(o)
            if (tag == FRAGMENT_TAG || tag == CHAIN_OUT_TAG) return false
            val protocol = protocolOf(o)
                ?: throw IllegalStateException(
                    "outbound '${tag ?: "?"}' has no protocol; cannot steer it " +
                        "through the carrier, refusing to leave it direct",
                )
            if (protocol in NON_PROXY_PROTOCOLS || protocol == "autoselect") return false
            val dialer = dialerTagOf(o)?.takeIf { it.isNotBlank() }
            if (dialer != null) {
                // fragment/chain-out are replaced by this carrier (a
                // WireGuard/sing-box root still needs detour conversion
                // even if it already points at chain-out). A missing or
                // direct/block/dns dialer means this outbound currently
                // dials direct, so repoint it. A real proxy dialer is a
                // chain hop whose root is patched instead.
                return dialer == FRAGMENT_TAG || dialer == CHAIN_OUT_TAG || !steersToProxy(dialer)
            }
            val proxyTag = proxyTagOf(o)?.takeIf { it.isNotBlank() }
            if (proxyTag != null) return !steersToProxy(proxyTag)
            return true
        }

        val patchedIndices = objects.indices.filter { needsCarrier(objects[it]) }.toSet()
        if (patchedIndices.isEmpty()) {
            throw IllegalStateException(
                "config has no proxy outbound to attach the carrier to; " +
                    "refusing to run it direct outside the carrier",
            )
        }
        // A kept chain hop must terminate at a patched root; a dialer
        // cycle never reaches the carrier.
        objects.forEachIndexed { index, o ->
            if (index in patchedIndices) return@forEachIndexed
            val protocol = protocolOf(o)
            if (protocol == null || protocol in NON_PROXY_PROTOCOLS || protocol == "autoselect") {
                return@forEachIndexed
            }
            val seen = mutableSetOf<String>()
            var cursor: JsonObject? = o
            while (cursor != null) {
                val tag = tagOf(cursor)
                if (tag != null && !seen.add(tag)) {
                    throw IllegalStateException(
                        "outbound dialer chain cycles at '$tag'; " +
                            "cannot steer it through the carrier",
                    )
                }
                val next = dialerTagOf(cursor)?.takeIf { it.isNotBlank() }
                    ?: proxyTagOf(cursor)?.takeIf { it.isNotBlank() }
                cursor = next
                    ?.takeIf { it != FRAGMENT_TAG && it != CHAIN_OUT_TAG }
                    ?.let { byTag[it] }
                    ?.takeIf { protocolOf(it) !in NON_PROXY_PROTOCOLS }
            }
        }

        // The fragment outbound is dropped below, so a kept
        // direct/block/dns/group outbound must not keep pointing at it.
        fun stripFragmentDialer(o: JsonObject): JsonObject {
            if (dialerTagOf(o) != FRAGMENT_TAG) return o
            val stream = o["streamSettings"] as? JsonObject ?: return o
            val sockopt = (stream["sockopt"] as? JsonObject)?.filterKeys { it != "dialerProxy" }
            val keptStream = stream.filterKeys { it != "sockopt" }
            return buildJsonObject {
                o.forEach { (k, v) ->
                    when {
                        k != "streamSettings" -> put(k, v)
                        keptStream.isNotEmpty() || !sockopt.isNullOrEmpty() -> put(
                            k,
                            JsonObject(
                                keptStream + listOfNotNull(
                                    sockopt?.takeIf { it.isNotEmpty() }
                                        ?.let { "sockopt" to JsonObject(it) },
                                ).toMap(),
                            ),
                        )
                        else -> Unit
                    }
                }
            }
        }

        val patched = buildJsonObject {
            root.forEach { (k, v) ->
                if (k != "outbounds") { put(k, v); return@forEach }
                putJsonArray("outbounds") {
                    objects.forEachIndexed { index, ob ->
                        val tag = tagOf(ob)
                        // fragment is superseded by the carrier; an old
                        // chain-out is replaced by the fresh one below.
                        if (tag == FRAGMENT_TAG || tag == CHAIN_OUT_TAG) return@forEachIndexed
                        add(
                            if (index in patchedIndices) carrierEntry(ob, carrierPort)
                            else stripFragmentDialer(ob),
                        )
                    }
                    add(chainOutOutbound(carrierPort))
                }
            }
        }
        return prettyJson.encodeToString(JsonObject.serializer(), patched)
    }

    private fun withCarrierDialer(outbound: JsonObject): JsonObject {
        val stream = outbound["streamSettings"] as? JsonObject
        val sockopt = stream?.get("sockopt") as? JsonObject
        val newSockopt = buildJsonObject {
            var replaced = false
            sockopt?.forEach { (k, v) ->
                if (k == "dialerProxy") { put(k, JsonPrimitive(CHAIN_OUT_TAG)); replaced = true } else put(k, v)
            }
            if (!replaced) put("dialerProxy", CHAIN_OUT_TAG)
        }
        val newStream = buildJsonObject {
            var replaced = false
            stream?.forEach { (k, v) ->
                if (k == "sockopt") { put(k, newSockopt); replaced = true } else put(k, v)
            }
            if (!replaced) put("sockopt", newSockopt)
        }
        return buildJsonObject {
            var replaced = false
            outbound.forEach { (k, v) ->
                when (k) {
                    "streamSettings" -> { put(k, newStream); replaced = true }
                    // The carrier dialer replaces any proxySettings hop;
                    // leaving it could still steer this outbound direct.
                    "proxySettings" -> Unit
                    else -> put(k, v)
                }
            }
            if (!replaced) put("streamSettings", newStream)
        }
    }

    /**
     * The entry outbound repointed at the carrier on [carrierPort].
     *
     * TCP/stream protocols honour sockopt.dialerProxy, so they keep the
     * plain [withCarrierDialer] treatment. Two shapes do not:
     *
     * - An Xray `wireguard` outbound (Proton/Windscribe/manual WG) opens
     *   its own UDP socket straight to the peer endpoint and ignores
     *   dialerProxy entirely — the handshake went direct, never through
     *   Aether, which is why WG-over-Aether (and a hand-built WG cross
     *   chain) never connected on a filtered line. It is rebuilt as a
     *   sing-box WireGuard endpoint whose `detour` is a SOCKS5 outbound
     *   to the carrier, so the handshake rides the carrier's UDP relay
     *   (SOCKS5 UDP ASSOCIATE) and a hostname endpoint is handed to the
     *   carrier to resolve instead of being resolved locally/direct.
     * - A `singbox` outbound's inner dials likewise cannot be steered by
     *   the outer dialerProxy alone, so the carrier is injected into its
     *   fragment as a SOCKS detour on the last hop of its detour chain
     *   (OpenVPN/WG/other sing-box inners over Aether).
     *
     * Fail closed: when a WireGuard/sing-box root cannot be converted
     * to detour form (AmneziaWG — sing-box has no AWG obfs — missing
     * keys/peers, or an unparseable fragment), this throws instead of
     * falling back to a dialerProxy those outbounds ignore, which
     * dialed direct outside the carrier.
     */
    private fun carrierEntry(outbound: JsonObject, carrierPort: Int): JsonObject {
        val tag = (outbound["tag"] as? JsonPrimitive)?.content ?: "?"
        return when ((outbound["protocol"] as? JsonPrimitive)?.content?.lowercase()) {
            "wireguard" -> wireguardSingBoxOutbound(outbound, carrierPort, dialerProxy = null)
                ?: throw IllegalStateException(
                    "WireGuard outbound '$tag' cannot be converted to a sing-box detour " +
                        "(AmneziaWG or missing keys/peers); refusing to dial direct " +
                        "outside the carrier",
                )
            "singbox" -> singBoxWithCarrierDetour(outbound, carrierPort)
                ?: throw IllegalStateException(
                    "sing-box outbound '$tag' cannot take a carrier detour " +
                        "(unparseable or empty fragment); refusing to dial direct " +
                        "outside the carrier",
                )
            else -> withCarrierDialer(outbound)
        }
    }

    private const val CARRIER_SOCKS_TAG = "chain-out-socks"
    private const val CARRIER_WG_TAG = "chain-wg"

    private fun carrierSocksOutbound(port: Int) = buildJsonObject {
        put("type", "socks")
        put("tag", CARRIER_SOCKS_TAG)
        put("server", "127.0.0.1")
        put("server_port", port)
        put("version", "5")
    }

    /** Xray wireguard outbound -> singbox outbound wrapping a WG endpoint. Null when not convertible. */
    private fun wireguardSingBoxOutbound(
        outbound: JsonObject,
        carrierPort: Int?,
        dialerProxy: String?,
    ): JsonObject? {
        val settings = outbound["settings"] as? JsonObject ?: return null
        // AmneziaWG obfuscation cannot be carried into the plain
        // sing-box WireGuard endpoint. Over a carrier it is also
        // unnecessary — but only drop it when it is plain-compatible:
        // junk packets (jc/jmin/jmax) plus the identity defaults
        // (s1/s2 = 0, h1..h4 = 1..4) leave the wire format plain
        // WireGuard. Anything else (padding, magic headers, special
        // junk, ...) changes the protocol and stays unconvertible.
        val awg = settings["awg"] as? JsonObject
        if (awg != null && awg.isNotEmpty()) {
            val plainCompatible = carrierPort != null && awg.all { (k, v) ->
                val value = (v as? JsonPrimitive)?.content
                when (AwgConfig.canonicalKey(k)) {
                    "jc", "jmin", "jmax" -> true
                    "s1", "s2" -> value == "0"
                    "h1" -> value == "1"
                    "h2" -> value == "2"
                    "h3" -> value == "3"
                    "h4" -> value == "4"
                    else -> false
                }
            }
            if (!plainCompatible) return null
        }
        val secretKey = (settings["secretKey"] as? JsonPrimitive)?.content?.trim().orEmpty()
        if (secretKey.isEmpty()) return null
        val peers = (settings["peers"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        if (peers.isEmpty()) return null
        fun prefixed(value: String): String {
            val v = value.trim()
            return if ('/' in v) v else v + if (':' in v) "/128" else "/32"
        }
        fun strings(key: String, from: JsonObject): List<String> =
            (from[key] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }
                ?.map { it.trim() }?.filter { it.isNotEmpty() }.orEmpty()
        val endpoint = buildJsonObject {
            put("type", "wireguard")
            put("tag", CARRIER_WG_TAG)
            val mtu = (settings["mtu"] as? JsonPrimitive)?.content?.toIntOrNull() ?: DEFAULT_WIREGUARD_MTU
            // Over a carrier (WARP, MTU ~1280) this WireGuard rides
            // inside another tunnel: its own 60-80 byte overhead no
            // longer fits at 1280 — the handshake passes but data
            // stalls. Cap at 1200 so inner packets fit the carrier.
            put("mtu", minOf(mtu, if (carrierPort != null) 1200 else DEFAULT_WIREGUARD_MTU))
            putJsonArray("address") {
                strings("address", settings).ifEmpty { listOf("172.16.0.2/32") }
                    .forEach { add(prefixed(it)) }
            }
            put("private_key", secretKey)
            putJsonArray("peers") {
                peers.forEach { peer ->
                    val rawEndpoint = (peer["endpoint"] as? JsonPrimitive)?.content?.trim().orEmpty()
                    val host: String
                    val port: Int
                    if (rawEndpoint.startsWith("[")) {
                        host = rawEndpoint.substringAfter('[').substringBefore(']')
                        port = rawEndpoint.substringAfter("]:", "").toIntOrNull() ?: 51820
                    } else {
                        host = rawEndpoint.substringBeforeLast(':', rawEndpoint)
                        port = rawEndpoint.substringAfterLast(':', "").toIntOrNull() ?: 51820
                    }
                    addJsonObject {
                        put("address", host)
                        put("port", port)
                        put("public_key", (peer["publicKey"] as? JsonPrimitive)?.content?.trim().orEmpty())
                        (peer["preSharedKey"] as? JsonPrimitive)?.content?.trim()
                            ?.takeIf { it.isNotEmpty() }?.let { put("pre_shared_key", it) }
                        putJsonArray("allowed_ips") {
                            strings("allowedIPs", peer).ifEmpty { listOf("0.0.0.0/0", "::/0") }
                                .forEach { add(prefixed(it)) }
                        }
                        // A keepalive keeps the carrier's SOCKS UDP mapping
                        // (and the WG session over it) from expiring idle.
                        val keepAlive = (peer["keepAlive"] as? JsonPrimitive)?.content?.toIntOrNull()
                        put("persistent_keepalive_interval", keepAlive?.takeIf { it > 0 } ?: 25)
                    }
                }
            }
            (settings["reserved"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.content?.toIntOrNull() }
                ?.takeIf { bytes -> bytes.isNotEmpty() && bytes.any { it != 0 } }
                ?.let { bytes -> putJsonArray("reserved") { bytes.forEach { add(it) } } }
            if (carrierPort != null) put("detour", CARRIER_SOCKS_TAG)
        }
        val fragment = buildJsonObject {
            putJsonArray("endpoints") { add(endpoint) }
            if (carrierPort != null) putJsonArray("outbounds") { add(carrierSocksOutbound(carrierPort)) }
        }
        return buildJsonObject {
            put("tag", (outbound["tag"] as? JsonPrimitive)?.content ?: "proxy")
            put("protocol", "singbox")
            putJsonObject("settings") {
                put("config", fragment)
                put("use", CARRIER_WG_TAG)
                put("viaXray", true)
            }
            if (dialerProxy != null) {
                putJsonObject("streamSettings") {
                    putJsonObject("sockopt") { put("dialerProxy", dialerProxy) }
                }
            }
        }
    }

    /** Injects a SOCKS detour to the carrier into a singbox outbound's fragment. Null when unparseable. */
    private fun singBoxWithCarrierDetour(outbound: JsonObject, carrierPort: Int): JsonObject? {
        val settings = outbound["settings"] as? JsonObject ?: return null
        val fragment = settings["config"] as? JsonObject ?: return null
        val use = (settings["use"] as? JsonPrimitive)?.content
        val endpoints = (fragment["endpoints"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val outbounds = (fragment["outbounds"] as? JsonArray)?.mapNotNull { it as? JsonObject }.orEmpty()
        val all = endpoints + outbounds
        if (all.isEmpty()) return null
        fun tagOf(o: JsonObject) = (o["tag"] as? JsonPrimitive)?.content
        val entry = all.firstOrNull { use != null && tagOf(it) == use } ?: all.first()
        // Tags that must gain the carrier detour: the last hop of the
        // entry's detour chain; a selector/urltest group fans out to its
        // members instead (groups themselves take no detour).
        val targets = mutableSetOf<String>()
        fun collect(item: JsonObject, seen: MutableSet<String>) {
            val tag = tagOf(item) ?: return
            if (!seen.add(tag)) return
            val detour = (item["detour"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }
            val next = detour?.let { d -> all.firstOrNull { tagOf(it) == d } }
            when {
                next != null -> collect(next, seen)
                (item["type"] as? JsonPrimitive)?.content in SingBoxJson.GROUP_TYPES ->
                    stringsOf(item, "outbounds").forEach { member ->
                        all.firstOrNull { tagOf(it) == member }?.let { collect(it, seen) }
                    }
                else -> targets += tag
            }
        }
        collect(entry, mutableSetOf())
        if (targets.isEmpty()) return null
        fun patched(items: List<JsonObject>): JsonArray = buildJsonArray {
            items.forEach { item ->
                if (tagOf(item) in targets) {
                    var next = item + ("detour" to JsonPrimitive(CARRIER_SOCKS_TAG))
                    // Same carrier MTU cap as wireguardSingBoxOutbound:
                    // WireGuard inside the WARP carrier must leave room
                    // for its own overhead or data stalls after handshake.
                    if ((item["type"] as? JsonPrimitive)?.content == "wireguard") {
                        val m = (item["mtu"] as? JsonPrimitive)?.content?.toIntOrNull() ?: 1280
                        next = next + ("mtu" to JsonPrimitive(minOf(m, 1200)))
                    }
                    add(JsonObject(next))
                } else {
                    add(item)
                }
            }
        }
        val newFragment = buildJsonObject {
            fragment.forEach { (k, v) ->
                when (k) {
                    "endpoints" -> put(k, patched(endpoints))
                    "outbounds" -> putJsonArray(k) {
                        patched(outbounds.filterNot { tagOf(it) == CARRIER_SOCKS_TAG })
                            .forEach { add(it) }
                        add(carrierSocksOutbound(carrierPort))
                    }
                    else -> put(k, v)
                }
            }
            if ("outbounds" !in fragment) {
                putJsonArray("outbounds") { add(carrierSocksOutbound(carrierPort)) }
            }
        }
        // The detour inside the fragment is the steering now; an outer
        // dialerProxy would chain the carrier twice where honoured, and
        // a stale proxySettings could still steer this outbound direct.
        val stream = outbound["streamSettings"] as? JsonObject
        val sockopt = (stream?.get("sockopt") as? JsonObject)?.filterKeys { it != "dialerProxy" }
        return buildJsonObject {
            outbound.forEach { (k, v) ->
                when (k) {
                    "proxySettings" -> Unit
                    "settings" -> put(k, JsonObject(settings + ("config" to newFragment)))
                    "streamSettings" -> {
                        val kept = (stream ?: JsonObject(emptyMap())).filterKeys { it != "sockopt" }
                        if (kept.isNotEmpty() || !sockopt.isNullOrEmpty()) {
                            put(k, JsonObject(kept + listOfNotNull(
                                sockopt?.takeIf { it.isNotEmpty() }?.let { "sockopt" to JsonObject(it) },
                            ).toMap()))
                        }
                    }
                    else -> put(k, v)
                }
            }
        }
    }

    private fun stringsOf(obj: JsonObject, key: String): List<String> =
        (obj[key] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }.orEmpty()

    private fun kotlinx.serialization.json.JsonElement.jsonPrimitiveOrNull(): JsonPrimitive? =
        this as? JsonPrimitive

    private fun insideTunnel(dialerProxy: String?): Boolean = dialerProxy != null && dialerProxy != FRAGMENT_TAG

    private fun entryDialer(options: BuildOptions): String? = when {
        options.dialerSocksPort != null -> CHAIN_OUT_TAG
        options.fragmentEnabled -> FRAGMENT_TAG
        else -> null
    }

    private fun chainOutOutbound(port: Int) = buildJsonObject {
        put("tag", CHAIN_OUT_TAG)
        put("protocol", "socks")
        putJsonObject("settings") {
            put("address", "127.0.0.1")
            put("port", port)
        }
    }

    private fun fragmentOutbound(options: BuildOptions) = buildJsonObject {
        put("tag", "fragment")
        put("protocol", "freedom")
        putJsonObject("settings") {
            putJsonObject("fragment") {
                put("packets", options.fragmentPackets)
                put("length", options.fragmentLength)
                put("interval", options.fragmentInterval)

                if (options.fragmentMaxSplit > 0) put("maxSplit", options.fragmentMaxSplit)
            }
        }
    }
}
