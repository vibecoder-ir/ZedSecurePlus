package dev.cluvex.zedsecure.domain.config

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Per-app config routing front, wired in ZedVpnService.startXrayWithPerAppFront.
 *
 * Why sing-box in front: hev-socks5-tunnel is a prebuilt .so whose FlowCheck
 * callback only answers allow/deny for the single SOCKS upstream, so it can
 * never pick a different config per app. libbox already runs in this app
 * (SingBoxEngine) with PlatformInterface.findConnectionOwner implemented, and
 * sing-box route rules match `package_name` natively (already used for the
 * BLOCKED_APP guard in SingBoxConfigs.guardForDevice).
 *
 * Shape: sing-box owns the TUN. Each assigned profile gets a loopback SOCKS
 * outbound to a dedicated Xray inbound (XrayJsonBuilder.BuildOptions
 * .appInbounds, pinned by an inboundTag routing rule to that profile's
 * ruleOutbounds entry). Unassigned apps go to the default Xray SOCKS
 * inbound: for a plain Xray main that is the main config itself; for an
 * engine main (Aether/Firefox/Lantern/Geph/Psiphon/Tor/SSH/DNS-tunnel/
 * Apps Script/MasterDNS/Rakhsh, and cross-chain inners) it is the
 * Xray engine front whose proxy outbound dials the main engine's local
 * SOCKS, with the same lane inbounds baked in. SNI-spoof/WStunnel mains
 * are Xray configs with lane inbounds already baked. A sing-box main
 * instead gets the lane outbounds/rules merged into its own config
 * ([mergeIntoSingBoxMain]) and a lane-only Xray front beside it.
 * Only system-VPN-only mains (OpenConnect, system IKEv2 — no local
 * SOCKS to route the default lane through) cannot host lanes.
 *
 * DNS: deliberately no hijack-dns route rule, and no
 * cloudflare-dns DoH in the front at all. But the TUN stack
 * still intercepts app DNS packets itself (v23 A54 log: 243
 * "inbound DNS packet" + dns exchanged/strategy-rejected, zero
 * package route matches for DNS) and answers them from the
 * front's dns module — package route rules never see DNS. So
 * each lane gets its own plain DNS server detouring through
 * its lane outbound plus a package_name DNS rule; without it
 * every lane app resolved through the DEFAULT lane (dead when
 * the main is MHR-403, a leak/mismatch besides). Unassigned
 * apps keep the default detour. No DoH anywhere: that dial
 * died EOF 1.1.1.1:443 through a Serverless main/lane.
 */
object PerAppFront {

    /** One assigned profile: packages that use it + its Xray inbound port.
     *  [serverless] = the lane profile is a Serverless/MITM raw
     *  config, which keeps its own DNS like a Serverless main:
     *  no DoH hijack may claim its apps' DNS (see build/merge).
     *  [rawInjected] = link/custom-JSON lane with NO engine of its
     *  own: it is registered eager and routed via the lane inbound
     *  injected into the main/front Xray config at [xrayPort].
     *  It must never be treated as an unregistered lazy engine
     *  (A54 log: youtube/instagram flow for raw lanes b1492/8aa8
     *  warned "no lazy engine registered" while the front routed
     *  them at the lane SOCKS port) — registration + an injected-
     *  inbound check before core start are what keep that port
     *  from being dead. Engine lanes leave this false and are
     *  registered/started as lazy/eager engines instead.
     *  [degraded] = this lane alone could not run (same-engine
     *  clash with no separate instance, duplicate lane engine, or
     *  an unresolvable/deleted profile): its inbound is still
     *  baked and routed to block, so its apps fail closed while
     *  the main config and every other lane keep working. It
     *  never kills the whole per-app plan and never falls back
     *  to the main config. [degradedReason] is the log/status
     *  reason (kind/reason only, no profile secrets). */
    data class Lane(
        val profileId: String,
        val packages: List<String>,
        val xrayPort: Int,
        val enginePort: Int = 0,
        val serverless: Boolean = false,
        val rawInjected: Boolean = false,
        val degraded: Boolean = false,
        val degradedReason: String = "",
        /** Pure Serverless (not MITM): lane DNS is DoH/443
         *  through the lane (v31), see laneDnsServer. */
        val pureServerless: Boolean = false,
        val dohHost: String? = null,
        val dohIp: String? = null,
    ) {
        val outboundTag: String get() = "app-$profileId"
        val inboundTag: String get() = "app-in-$profileId"
    }

    const val DEFAULT_TAG = "app-default"

    /** Per-lane plain DNS server tag prefix (see build DNS). */
    const val LANE_DNS_PREFIX = "dns-lane-"

    fun laneDnsTag(profileId: String): String = LANE_DNS_PREFIX + profileId

    /** v35: sing-box supports ONE fakeip DNS server total
     *  (A54 v34: YouTube+Instagram both Serverless peers ->
     *  "multiple fakeip server are not supported", front
     *  failed). All pure Serverless lanes share this server;
     *  each lane's package rule routes to it, and the lane
     *  outbound still separates traffic by package. */
    const val FAKEIP_DNS_TAG = LANE_DNS_PREFIX + "fakeip"

    fun laneDnsServerTag(lane: Lane): String =
        if (lane.pureServerless) FAKEIP_DNS_TAG else laneDnsTag(lane.profileId)

    /** Lane DNS servers, shared fakeip emitted exactly once. */
    internal fun laneDnsServers(lanes: List<Lane>, plain: String): List<JsonObject> =
        lanes.map { laneDnsServer(it, plain) }
            .distinctBy { (it["tag"] as? JsonPrimitive)?.content }

    /**
     * Lane inbound ports live in 24100..25099: clear of every
     * [LocalPorts] slot (<=10961) and below the ephemeral range, so a
     * lane port never collides with another engine's loopback port.
     */
    const val LANE_PORT_BASE = 24100
    const val LANE_PORT_SPAN = 1000

    /**
     * Deterministic lane port for [profileId]: FNV-1a over the id, so
     * StartPlanner (building the Xray config with the lane inbounds),
     * ZedVpnService (rebuilding the lanes on CMD_START, where the UI
     * start path never handed them over) and a network-change rebuild
     * all derive the SAME port for the same profile — the sing-box
     * front can never point at a stale port after a core swap.
     * Collisions between lanes probe forward (wrapping inside the
     * range) past [taken]; allocation order is profileId-sorted in
     * [lanes], so the result is stable for a given assignment set.
     */
    fun lanePort(profileId: String, taken: Set<Int> = emptySet()): Int {
        var hash = 0x811c9dc5.toInt()
        for (ch in profileId) {
            hash = hash xor ch.code
            hash *= 0x01000193
        }
        val start = (hash and Int.MAX_VALUE) % LANE_PORT_SPAN
        for (step in 0 until LANE_PORT_SPAN) {
            val port = LANE_PORT_BASE + (start + step) % LANE_PORT_SPAN
            if (port !in taken) return port
        }
        return LANE_PORT_BASE + start
    }

    /**
     * Group package->profileId assignments into lanes, each with its
     * deterministic [lanePort]. Profiles the caller could not resolve
     * to a standard link / custom JSON are NOT filtered out: the
     * caller marks them in [degradedReasons] so they stay as
     * fail-closed blocked lanes (see [Lane.degraded]) instead of
     * dropping the assignment or failing the whole plan.
     */
    fun lanes(
        assignments: Map<String, String>,
        serverlessProfileIds: Set<String> = emptySet(),
        rawInjectedProfileIds: Set<String> = emptySet(),
        degradedReasons: Map<String, String> = emptyMap(),
        pureServerlessProfileIds: Set<String> = emptySet(),
        dohByProfileId: Map<String, Pair<String, String>> = emptyMap(),
    ): List<Lane> {
        val taken = mutableSetOf<Int>()
        val takenEngine = mutableSetOf<Int>()
        return assignments.entries
            .filter { it.key.isNotBlank() && it.value.isNotBlank() }
            .groupBy({ it.value }, { it.key })
            .entries
            .sortedBy { it.key }
            .map { (profileId, packages) ->
                val port = lanePort(profileId, taken)
                taken += port
                val engine = enginePort(profileId, takenEngine)
                takenEngine += engine
                Lane(
                    profileId, packages.sorted(), port, engine,
                    serverless = profileId in serverlessProfileIds,
                    rawInjected = profileId in rawInjectedProfileIds &&
                        profileId !in degradedReasons,
                    degraded = profileId in degradedReasons,
                    degradedReason = degradedReasons[profileId].orEmpty(),
                    pureServerless = profileId in pureServerlessProfileIds,
                    dohHost = dohByProfileId[profileId]?.first,
                    dohIp = dohByProfileId[profileId]?.second,
                )
            }
    }

    /** Deterministic local SOCKS port for a lane ENGINE profile
     *  (Aether/Firefox/Lantern/... running beside the main Xray):
     *  25100..26099, same FNV scheme as [lanePort]. Planner bakes it
     *  into the lane socks outbound; the service starts the engine
     *  on exactly this port. */
    fun enginePort(profileId: String, taken: Set<Int> = emptySet()): Int {
        var hash = 0x811c9dc5.toInt()
        for (ch in profileId) {
            hash = hash xor ch.code
            hash *= 0x01000193
        }
        val start = (hash and Int.MAX_VALUE) % LANE_PORT_SPAN
        for (step in 0 until LANE_PORT_SPAN) {
            val port = 25100 + (start + step) % LANE_PORT_SPAN
            if (port !in taken) return port
        }
        return 25100 + start
    }

    /**
     * sing-box config JSON for the front. [defaultXrayPort] is the main
     * SOCKS inbound. [auth] is presented on every SOCKS outbound
     * (default + lanes): LocalProxyAuth.secureXray password-auths all
     * loopback Xray socks inbounds, lane inbounds included, so the
     * front must authenticate or every assigned app breaks. Defaults
     * to the live session credentials; the caller must have begun
     * LocalProxyAuth before building (ZedVpnService.startTunnel does).
     * [ipv6] false still captures IPv6 (address + auto_route ::/0)
     * and rejects it in routing — fail-closed instead of bypassing
     * the VPN on a v6 network.
     */
    /** mhrv-rs front options when the main is MasterHttpRelay. */
    data class MhrFront(
        val splitMode: String = AppsScriptProfile.SPLIT_ALL,
        val splitPackages: List<String> = emptyList(),
        val blockQuic: Boolean = true,
        val blockStunTurn: Boolean = true,
        val blockDoh: Boolean = true,
        val bypassDoh: Boolean = false,
    )

    const val DIRECT_TAG = "mhr-direct"

    /**
     * DNS server object for one lane (v31 root cause): a pure
     * Serverless lane's outbound is masked freedom — direct
     * egress whose finalmask only fragments TLS ClientHellos.
     * Plain DNS to 1.1.1.1:53 (UDP in v29, TCP in v30) has no
     * ClientHello, leaves direct from Iran and is selectively
     * poisoned (A54 v30 log: youtubei/redirector -> 10.10.34.36
     * TTL418, suggestqueries real). v31 dialed DoH to the
     * resolver's well-known IP (1.1.1.1:443, SNI
     * cloudflare-dns.com) through the lane dialer and died EOF
     * every exchange (A54 v31 log): Serverless-as-main never
     * dials that pair — its dns-module DoH (h2c+one://) is
     * routed to tls-repack-dns, which fragments the ClientHello
     * and redirects to a clean Cloudflare IP from dns.hosts.
     * v32 replicates that: [Lane.dohIp] is the repack redirect
     * IP and XrayJsonBuilder clones the repack outbound beside
     * the lane, claiming only this dial. MITM lanes keep the
     * v30 tcp server byte-identical; other lanes keep udp/plain.
     */
    internal fun laneDnsServer(lane: Lane, plain: String): JsonObject =
        if (lane.pureServerless) {
            // v33: FakeIP, no DNS dial at all. Plain lane DNS was
            // poisoned (v29/v30), sing-box DoH through the lane
            // died EOF at 1.1.1.1 (v31) and at the repack IP
            // (v32, slow EOF: tls-repack-dns is a TLS-repack
            // outbound, not a plain fragment freedom, so a
            // sing-box DoH ClientHello inside it is garbage).
            // The proven standalone config answers youtube
            // domains from Xray fakedns and lets the dns-module
            // repack chain resolve the DOMAIN. Mirror that:
            // front returns FakeIP, sing-box reverse-maps the
            // connection to its domain and dials the lane SOCKS
            // by domain; Xray resolves via the cloned repack
            // dns-module server (XrayJsonBuilder).
            buildJsonObject {
                put("type", "fakeip")
                put("tag", FAKEIP_DNS_TAG)
                put("inet4_range", "198.18.0.0/15")
            }
        } else {
            buildJsonObject {
                put("type", if (lane.serverless) "tcp" else "udp")
                put("tag", laneDnsTag(lane.profileId))
                put(
                    "server",
                    if (lane.serverless) AdultBlock.CLOUDFLARE_DNS_IPS.first() else plain,
                )
                put("detour", lane.outboundTag)
            }
        }

    fun build(
        lanes: List<Lane>,
        defaultXrayPort: Int,
        ipv6: Boolean = true,
        auth: LocalProxyAuth.Credentials? = LocalProxyAuth.current,
        mhr: MhrFront? = null,
        // Raw MITM/Serverless main: its own plain DNS servers.
        // They become the TUN DNS address and detour through the
        // default route into the raw main's injected inbound,
        // where its own port-53 rule handles them — no hijack,
        // no substituted 1.1.1.1 (browser DNS died with lanes).
        dnsServers: List<String> = emptyList(),
    ): String {
        val root = buildJsonObject {
            putJsonObject("log") { put("level", "info") }
            // v36: persist fakeip records across front restarts
            // (v35 log: missing fakeip record after restart).
            putJsonObject("experimental") { putJsonObject("cache_file") { put("enabled", true); put("store_fakeip", true) } }
            putJsonObject("dns") {
                // The TUN stack intercepts app DNS and this module
                // answers it (see header): plain UDP DNS only, NOT
                // cloudflare-dns DoH (died EOF 1.1.1.1:443 through
                // a Serverless main/lane). Default server detours
                // through the default lane; each assigned lane
                // gets its own server detouring through ITS lane
                // outbound, claimed by a package_name DNS rule —
                // a Serverless lane's DNS then rides the lane
                // itself, never the (possibly dead) main.
                putJsonArray("servers") {
                    SingBoxConfigs.plainDnsServers(
                        detour = DEFAULT_TAG,
                        servers = dnsServers,
                    ).forEach { add(it) }
                    val plain = dnsServers.map { it.trim() }
                        .firstOrNull { it.isNotEmpty() }
                        ?: AdultBlock.CLOUDFLARE_DNS_IPS.first()
                    laneDnsServers(lanes, plain).forEach { add(it) }
                }
                if (lanes.isNotEmpty()) putJsonArray("rules") {
                    lanes.forEach { lane ->
                        addJsonObject {
                            putJsonArray("package_name") {
                                lane.packages.forEach { add(it) }
                            }
                            put("action", "route")
                            put("server", laneDnsServerTag(lane))
                        }
                    }
                }
                put("final", AdultBlock.SINGBOX_DNS_TAG)
                // IPv6 off: sing-box's own resolution must not hand
                // back AAAA either. Hijacked app queries get an empty
                // NODATA for AAAA/HTTPS/SVCB from applyAdultBlock.
                if (!ipv6 || lanes.any { it.serverless }) put("strategy", "ipv4_only")
            }
            putJsonArray("inbounds") {
                addJsonObject {
                    put("type", "tun")
                    put("tag", SingBoxConfigs.TUN_TAG)
                    putJsonArray("address") {
                        add(JsonPrimitive("172.19.0.1/30"))
                        // Always: with auto_route this captures ::/0
                        // even when IPv6 is off in settings; the
                        // ip_version reject rule below then drops it
                        // instead of letting it bypass the VPN.
                        add(JsonPrimitive("fdfe:dcba:9876::1/126"))
                    }
                    put("auto_route", true)
                    put("strict_route", true)
                }
            }
            putJsonArray("outbounds") {
                lanes.forEach { lane -> add(socksOutbound(lane.outboundTag, lane.xrayPort, auth)) }
                add(socksOutbound(DEFAULT_TAG, defaultXrayPort, auth))
                if (mhr != null) addJsonObject {
                    put("type", "direct"); put("tag", DIRECT_TAG)
                }
            }
            putJsonObject("route") {
                putJsonArray("rules") {
                    addJsonObject {
                        put("inbound", SingBoxConfigs.TUN_TAG)
                        put("action", "sniff")
                    }
                    // Adult block (always on): reject before any per-app
                    // lane can claim the flow. The Xray lane behind it
                    // applies the same rule again as its first rule.
                    add(SingBoxConfigs.adultRule())
                    // Lane rules BEFORE the MHR front blocks/split
                    // below: an assigned app always takes its lane.
                    // MHR's global QUIC/STUN/DoH rejects and its
                    // app-split used to claim lane packages first
                    // (split -> default/direct, never the lane).
                    // Serverless lanes are TCP-only raw configs: YouTube
                    // QUIC (UDP/443) routed into the lane blackholes and
                    // the app never loads (A54 log: sniffed quic
                    // youtubei/ytimg/googlevideo -> serverless lane).
                    // Reject UDP/443 for those packages only so the app
                    // falls back to TCP/TLS through the lane.
                    lanes.filter { it.serverless }.forEach { lane ->
                        addJsonObject {
                            putJsonArray("package_name") { lane.packages.forEach { add(it) } }
                            put("network", "udp"); put("port", 443); put("action", "reject")
                        }
                    }
                    lanes.forEach { lane ->
                        addJsonObject {
                            putJsonArray("package_name") { lane.packages.forEach { add(it) } }
                            put("outbound", lane.outboundTag)
                        }
                    }
                    if (mhr != null) {
                        if (mhr.blockQuic) addJsonObject {
                            put("network", "udp"); put("port", 443); put("action", "reject")
                        }
                        if (mhr.blockStunTurn) addJsonObject {
                            putJsonArray("port") { add(3478); add(5349); add(19302) }
                            put("action", "reject")
                        }
                        if (mhr.bypassDoh && !mhr.blockDoh) {
                            addJsonObject {
                                putJsonArray("domain") {
                                    listOf("cloudflare-dns.com", "dns.google", "dns.quad9.net",
                                        "doh.opendns.com", "dns.adguard-dns.com",
                                        "mozilla.cloudflare-dns.com")
                                        .forEach { add(it) }
                                }
                                put("outbound", DIRECT_TAG)
                            }
                            addJsonObject { put("port", 853); put("outbound", DIRECT_TAG) }
                        } else if (mhr.blockDoh) {
                            addJsonObject {
                                putJsonArray("domain") {
                                    listOf("cloudflare-dns.com", "dns.google", "dns.quad9.net",
                                        "doh.opendns.com", "dns.adguard-dns.com",
                                        "mozilla.cloudflare-dns.com")
                                        .forEach { add(it) }
                                }
                                put("action", "reject")
                            }
                            addJsonObject { put("port", 853); put("action", "reject") }
                        }
                        // App splitting (after adult/blocks, before lanes):
                        // only-selected -> others direct; all-except -> selected direct.
                        if (mhr.splitPackages.isNotEmpty()) {
                            when (mhr.splitMode) {
                                AppsScriptProfile.SPLIT_ONLY -> addJsonObject {
                                    putJsonArray("package_name") {
                                        // sing-box has no not-package; handled by
                                        // final=direct below + selected->default rule.
                                        mhr.splitPackages.forEach { add(it) }
                                    }
                                    put("outbound", DEFAULT_TAG)
                                }
                                AppsScriptProfile.SPLIT_EXCEPT -> addJsonObject {
                                    putJsonArray("package_name") {
                                        mhr.splitPackages.forEach { add(it) }
                                    }
                                    put("outbound", DIRECT_TAG)
                                }
                            }
                        }
                    }
                    if (!ipv6) {
                        // IPv6 off: AAAA is suppressed at DNS, so apps
                        // dial v4 into their lane. This reject is only
                        // the backstop for literal/cached v6 from
                        // unassigned apps — it must sit AFTER the lane
                        // rules, or it kills assigned browsers before
                        // their lane can claim the flow (v9 regression).
                        addJsonObject {
                            put("ip_version", 6)
                            put("action", "reject")
                        }
                    }
                }
                put(
                    "final",
                    if (mhr?.splitMode == AppsScriptProfile.SPLIT_ONLY &&
                        mhr.splitPackages.isNotEmpty()
                    ) DIRECT_TAG else DEFAULT_TAG,
                )
                put("auto_detect_interface", true)
            }
        }
        return SingBoxJson.encode(root)
    }

    /** Main kinds that can never host lanes: system-VPN-only engines
     *  with no local SOCKS endpoint for the default lane. Every other
     *  kind (xray link/custom/chain/autoselect/doh-only, aether,
     *  firefox, lantern, geph, psiphon, tor, ssh, dns_tunnel,
     *  apps_script, master_dns, sni_spoof, ws_tunnel, sing_box,
     *  cross_chain, rakhsh) reaches a local SOCKS/Xray front. */
    val UNSUPPORTED_MAIN_KINDS = setOf("openconnect", "ikev2")

    fun supportsMainKind(kind: String): Boolean = kind !in UNSUPPORTED_MAIN_KINDS

    /**
     * Sing-box main + lanes: merge lane SOCKS outbounds (to the lane
     * Xray inbounds of the lane front running beside it) and package
     * rules into the main sing-box config. Lane rules go right after
     * the sniff/hijack-dns/package-guard prelude; guardForDevice then
     * inserts the adult reject ahead of them. DNS stays hijacked into
     * the main config's Cloudflare resolver — UNLESS a lane is
     * Serverless: then hijack-dns is stripped here and the caller
     * starts the engine with hijackDns=false, so the Serverless
     * lane's apps keep their own DNS through the lane (no
     * cloudflare-dns DoH to die EOF 1.1.1.1:443), exactly like the
     * per-app front. Idempotent: existing lane outbounds/rules are
     * replaced, never duplicated.
     */
    fun mergeIntoSingBoxMain(
        json: String,
        lanes: List<Lane>,
        auth: LocalProxyAuth.Credentials? = LocalProxyAuth.current,
    ): String {
        if (lanes.isEmpty()) return json
        val root = SingBoxJson.parse(json) as? JsonObject ?: return json
        val laneTags = lanes.map { it.outboundTag }.toSet()
        val outbounds = (root["outbounds"] as? JsonArray).orEmpty()
            .filterNot { (it as? JsonObject)?.string("tag") in laneTags }
        val route = root["route"] as? JsonObject
        val serverlessLane = lanes.any { it.serverless }
        val rules = (route?.get("rules") as? JsonArray).orEmpty()
            .filterNot { rule ->
                val o = rule as? JsonObject ?: return@filterNot false
                // Serverless lane: no hijack-dns may survive, or
                // its apps' DNS never reaches the lane.
                (serverlessLane && o.string("action") == "hijack-dns") ||
                    (o.string("outbound") in laneTags && o["package_name"] != null)
            }
        fun isPrelude(rule: JsonElement): Boolean {
            val o = rule as? JsonObject ?: return false
            if (o.string("action") == "sniff" || o.string("action") == "hijack-dns") return true
            val packages = (o["package_name"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull }.orEmpty()
            return packages == listOf(SingBoxConfigs.BLOCKED_APP) &&
                o.string("action") == "reject"
        }
        val prelude = rules.takeWhile(::isPrelude)
        val rest = rules.drop(prelude.size)
        val quicReject = lanes.filter { it.serverless }.map { lane ->
            buildJsonObject {
                putJsonArray("package_name") { lane.packages.forEach { add(it) } }
                put("network", "udp"); put("port", 443); put("action", "reject")
            }
        }
        val laneRules = quicReject + lanes.map { lane ->
            buildJsonObject {
                putJsonArray("package_name") { lane.packages.forEach { add(it) } }
                put("outbound", lane.outboundTag)
            }
        }
        // Lane DNS (same as build): the TUN stack answers app DNS
        // from the dns module, so lane packages need a DNS rule
        // to a plain server detouring through their lane outbound
        // or they resolve through the main config. Existing lane
        // servers/rules are replaced, never duplicated.
        val dns = root["dns"] as? JsonObject
        val dnsServers = (dns?.get("servers") as? JsonArray).orEmpty()
            .filterNot {
                ((it as? JsonObject)?.string("tag") ?: "")
                    .startsWith(LANE_DNS_PREFIX)
            }
        val plainDns = dnsServers.mapNotNull { it as? JsonObject }
            .firstOrNull { it.string("type") in setOf("udp", "tcp", null) }
            ?.string("server")?.trim()?.takeIf { it.isNotEmpty() }
            ?: AdultBlock.CLOUDFLARE_DNS_IPS.first()
        val dnsRules = (dns?.get("rules") as? JsonArray).orEmpty()
            .filterNot { rule ->
                val o = rule as? JsonObject ?: return@filterNot false
                (o.string("server") ?: "").startsWith(LANE_DNS_PREFIX)
            }
        val mergedDns = JsonObject(buildMap<String, JsonElement> {
            dns?.let { putAll(it) }
            put("servers", JsonArray(dnsServers + laneDnsServers(lanes, plainDns)))
            put("rules", JsonArray(dnsRules + lanes.map { lane ->
                buildJsonObject {
                    putJsonArray("package_name") { lane.packages.forEach { add(it) } }
                    put("action", "route")
                    put("server", laneDnsServerTag(lane))
                }
            }))
            if (serverlessLane) put("strategy", JsonPrimitive("ipv4_only"))
        })
        val merged = JsonObject(buildMap<String, JsonElement> {
            putAll(root)
            if (root["experimental"] == null) put("experimental", buildJsonObject { putJsonObject("cache_file") { put("enabled", true); put("store_fakeip", true) } })
            put("dns", mergedDns)
            put(
                "outbounds",
                JsonArray(outbounds + lanes.map { socksOutbound(it.outboundTag, it.xrayPort, auth) }),
            )
            put("route", JsonObject(buildMap<String, JsonElement> {
                route?.let { putAll(it) }
                put("rules", JsonArray(prelude + laneRules + rest))
            }))
        })
        return SingBoxJson.encode(merged)
    }

    private fun JsonObject.string(key: String): String? =
        (this[key] as? JsonPrimitive)?.contentOrNull

    private fun socksOutbound(tag: String, port: Int, auth: LocalProxyAuth.Credentials?) = buildJsonObject {
        put("type", "socks")
        put("tag", tag)
        put("server", "127.0.0.1")
        put("server_port", port)
        put("version", "5")
        if (auth != null) {
            put("username", auth.user)
            put("password", auth.pass)
        }
    }
}
